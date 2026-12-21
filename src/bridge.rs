use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, sleep_until},
};

use crate::limits::DEFAULT_BRIDGE_IDLE_TIMEOUT;

const BUFFER_BYTES: usize = 16 * 1024;

/// Copies data in both directions until both sides reach EOF, using the default idle timeout.
pub async fn bridge<A, B>(left: &mut A, right: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    bridge_with_idle_timeout(left, right, DEFAULT_BRIDGE_IDLE_TIMEOUT).await
}

/// Copies data in both directions until both sides reach EOF.
///
/// EOF in one direction is propagated with `shutdown()` while the other direction keeps
/// flowing (TCP half-close). Any successful read or write in either direction resets the
/// idle deadline; if neither direction makes progress for `idle_timeout`, the bridge
/// fails with [`io::ErrorKind::TimedOut`].
///
/// Returns the byte counts copied from `left` to `right` and from `right` to `left`.
pub async fn bridge_with_idle_timeout<A, B>(
    left: &mut A,
    right: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let activity = Activity::new();
    let (mut left_read, mut left_write) = tokio::io::split(left);
    let (mut right_read, mut right_write) = tokio::io::split(right);

    let copies = async {
        tokio::try_join!(
            copy_half(&mut left_read, &mut right_write, &activity),
            copy_half(&mut right_read, &mut left_write, &activity),
        )
    };
    let watchdog = async {
        loop {
            let deadline = activity.last() + idle_timeout;
            if Instant::now() >= deadline {
                return io::Error::new(io::ErrorKind::TimedOut, "bridge idle timeout elapsed");
            }
            sleep_until(deadline).await;
        }
    };

    tokio::select! {
        result = copies => result,
        error = watchdog => Err(error),
    }
}

/// Records the most recent activity as an offset from a fixed origin.
struct Activity {
    origin: Instant,
    last_millis: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_millis: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_millis.fetch_max(elapsed, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.origin + Duration::from_millis(self.last_millis.load(Ordering::Relaxed))
    }
}

async fn copy_half<R, W>(reader: &mut R, writer: &mut W, activity: &Activity) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buffer = vec![0_u8; BUFFER_BYTES];
    let mut total = 0_u64;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(total);
        }
        activity.touch();
        writer.write_all(&buffer[..read]).await?;
        writer.flush().await?;
        activity.touch();
        total += read as u64;
    }
}

#[cfg(test)]
mod tests {
    use tokio::{io::duplex, time::timeout};

    use super::*;

    #[tokio::test]
    async fn propagates_half_close_in_both_directions() {
        let (mut client, mut left) = duplex(64);
        let (mut right, mut server) = duplex(64);
        let task = tokio::spawn(async move {
            bridge_with_idle_timeout(&mut left, &mut right, Duration::from_secs(5)).await
        });

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"request");

        // The reverse direction still works after the client half-closed.
        server.write_all(b"late response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"late response");

        let counts = timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(counts, (7, 13));
    }

    #[tokio::test]
    async fn idle_connection_times_out() {
        let (_client, mut left) = duplex(64);
        let (mut right, _server) = duplex(64);
        let started = Instant::now();
        let error = timeout(
            Duration::from_secs(2),
            bridge_with_idle_timeout(&mut left, &mut right, Duration::from_millis(100)),
        )
        .await
        .expect("bridge must time out on its own")
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn traffic_in_either_direction_resets_the_idle_deadline() {
        let (mut client, mut left) = duplex(1024);
        let (mut right, mut server) = duplex(1024);
        let task = tokio::spawn(async move {
            bridge_with_idle_timeout(&mut left, &mut right, Duration::from_millis(300)).await
        });

        let mut byte = [0_u8; 1];
        for round in 0..6 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if round % 2 == 0 {
                client.write_all(b"x").await.unwrap();
                server.read_exact(&mut byte).await.unwrap();
            } else {
                server.write_all(b"y").await.unwrap();
                client.read_exact(&mut byte).await.unwrap();
            }
        }
        assert!(!task.is_finished(), "active bridge must not time out");

        let error = timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
