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
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::{
        io::{ReadBuf, duplex},
        time::timeout,
    };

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

    /// Yields `data`, then fails with `ConnectionReset`; writes are swallowed.
    struct DataThenReset(Option<&'static [u8]>);

    impl AsyncRead for DataThenReset {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(match self.0.take() {
                Some(data) => {
                    buffer.put_slice(data);
                    Ok(())
                }
                None => Err(io::ErrorKind::ConnectionReset.into()),
            })
        }
    }

    impl AsyncWrite for DataThenReset {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // U8
    #[tokio::test]
    async fn data_before_a_reset_is_delivered_and_the_reset_is_reported() {
        let (mut client, mut left) = duplex(64);
        let mut right = DataThenReset(Some(b"partial answer"));
        let error = bridge(&mut left, &mut right).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

        drop(left);
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"partial answer");
    }

    // U9
    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_after_half_close_times_out() {
        let idle = Duration::from_secs(30);
        let (mut client, mut left) = duplex(64);
        let (mut right, mut server) = duplex(64);
        let task =
            tokio::spawn(
                async move { bridge_with_idle_timeout(&mut left, &mut right, idle).await },
            );

        client.shutdown().await.unwrap();
        // The EOF has been passed on once the server sees it.
        assert_eq!(server.read(&mut [0_u8; 1]).await.unwrap(), 0);

        tokio::time::advance(idle - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "timed out early");

        tokio::time::advance(Duration::from_secs(2)).await;
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// Accepts 1 to 7 bytes per write and is not ready before every write.
    #[derive(Default)]
    struct Dribble {
        received: Vec<u8>,
        ready: bool,
        writes: usize,
        closed: bool,
        /// Accept nothing: every write returns `Ok(0)`.
        full: bool,
    }

    impl AsyncWrite for Dribble {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.full {
                return Poll::Ready(Ok(0));
            }
            self.ready = !self.ready;
            if self.ready {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.writes += 1;
            let count = (1 + self.writes % 7).min(buffer.len());
            self.received.extend_from_slice(&buffer[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closed = true;
            Poll::Ready(Ok(()))
        }
    }

    // U10
    #[tokio::test]
    async fn partial_and_pending_writes_lose_nothing() {
        let data: Vec<u8> = (0..1024 * 1024)
            .map(|index| (index * 31 + index / 251) as u8)
            .collect();
        let mut reader = data.as_slice();
        let mut writer = Dribble::default();
        let copied = copy_half(&mut reader, &mut writer, &Activity::new())
            .await
            .unwrap();
        assert_eq!(copied, data.len() as u64);
        assert!(writer.received == data, "bytes were lost or reordered");
        assert!(writer.closed);

        let mut full = Dribble {
            full: true,
            ..Dribble::default()
        };
        let error = copy_half(&mut data.as_slice(), &mut full, &Activity::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }
}
