use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    Target, TargetError,
    bridge::bridge_with_idle_timeout,
    limits::{AcceptBackoff, Admission, ClientLimits, DropReporter, accept_resilient},
    transport::{OpenContext, StreamOpener},
};

const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
enum SocksError {
    #[error("SOCKS request was already answered")]
    Answered,
    #[error("SOCKS protocol error")]
    Protocol,
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Serves SOCKS5 with [`ClientLimits::default`].
pub async fn serve<T>(listener: TcpListener, transport: Arc<T>) -> std::io::Result<()>
where
    T: StreamOpener,
{
    serve_with_limits(listener, transport, ClientLimits::default()).await
}

/// Accepts SOCKS5 clients until a non-transient listener error occurs.
///
/// Connections beyond `max_inbound_connections` are closed immediately; transient
/// accept failures are retried with bounded backoff.
pub async fn serve_with_limits<T>(
    listener: TcpListener,
    transport: Arc<T>,
    limits: ClientLimits,
) -> std::io::Result<()>
where
    T: StreamOpener,
{
    serve_counted(
        listener,
        transport,
        limits,
        Arc::default(),
        DropReporter::default(),
    )
    .await
}

/// Like [`serve_with_limits`], but keeps `active` equal to the number of SOCKS5
/// clients currently being served (shared counters add up across listeners) and reports
/// connections beyond the limit to `drops`.
pub async fn serve_counted<T>(
    listener: TcpListener,
    transport: Arc<T>,
    limits: ClientLimits,
    active: Arc<AtomicUsize>,
    mut drops: DropReporter,
) -> std::io::Result<()>
where
    T: StreamOpener,
{
    limits
        .validate()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let inbound = Admission::new("inbound connections", limits.max_inbound_connections);
    let idle_timeout = limits.bridge_idle_timeout;
    let open_timeout = limits.stream_open_timeout;
    let mut backoff = AcceptBackoff::new();
    loop {
        let (stream, _) = accept_resilient(&listener, &mut backoff).await?;
        let Ok(permit) = inbound.try_acquire() else {
            drop(stream);
            drops.record(limits.max_inbound_connections);
            continue;
        };
        let transport = transport.clone();
        let active = ActiveGuard::new(active.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _active = active;
            handle_client(stream, transport, idle_timeout, open_timeout).await;
        });
    }
}

/// Counts one served client until dropped.
pub(crate) struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    pub(crate) fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_client<T>(
    mut stream: TcpStream,
    transport: Arc<T>,
    idle_timeout: Duration,
    open_timeout: Duration,
) where
    T: StreamOpener,
{
    let _ = stream.set_nodelay(true);
    let target = match timeout(NEGOTIATION_TIMEOUT, negotiate(&mut stream)).await {
        Ok(Ok(target)) => target,
        Ok(Err(SocksError::Answered)) => return,
        _ => {
            let _ = send_reply(&mut stream, 0x01).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let ctx = OpenContext {
        source_ip: stream.peer_addr().ok().map(|peer| peer.ip()),
        ..OpenContext::with_timeout(open_timeout)
    };
    let mut upstream = match transport.open_tcp(target, &ctx).await {
        Ok(upstream) => upstream,
        Err(error) => {
            let _ = send_reply(&mut stream, error.to_socks5_reply()).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    if send_reply(&mut stream, 0x00).await.is_err() {
        return;
    }
    let _ = bridge_with_idle_timeout(&mut stream, upstream.as_mut(), idle_timeout).await;
}

async fn negotiate(stream: &mut TcpStream) -> Result<Target, SocksError> {
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 || greeting[1] == 0 {
        return Err(SocksError::Protocol);
    }

    let mut methods = vec![0_u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?;
        stream.shutdown().await?;
        return Err(SocksError::Answered);
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut request = [0_u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 0x05 || request[2] != 0x00 {
        return Err(SocksError::Protocol);
    }
    if request[1] != 0x01 {
        send_reply(stream, 0x07).await?;
        stream.shutdown().await?;
        return Err(SocksError::Answered);
    }

    enum Host {
        Ip(IpAddr),
        Name(String),
    }
    let host = match request[3] {
        0x01 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).await?;
            Host::Ip(IpAddr::V4(Ipv4Addr::from(address)))
        }
        0x03 => {
            let length = stream.read_u8().await? as usize;
            if length == 0 {
                return Err(SocksError::Protocol);
            }
            let mut domain = vec![0_u8; length];
            stream.read_exact(&mut domain).await?;
            if !domain.iter().all(u8::is_ascii) {
                return Err(SocksError::Protocol);
            }
            Host::Name(String::from_utf8(domain).map_err(|_| SocksError::Protocol)?)
        }
        0x04 => {
            let mut address = [0_u8; 16];
            stream.read_exact(&mut address).await?;
            Host::Ip(IpAddr::V6(Ipv6Addr::from(address)))
        }
        _ => {
            send_reply(stream, 0x08).await?;
            stream.shutdown().await?;
            return Err(SocksError::Answered);
        }
    };

    let port = NonZeroU16::new(stream.read_u16().await?).ok_or(TargetError::InvalidPort)?;
    match host {
        Host::Ip(ip) => Ok(Target::from_ip(ip, port)),
        // Some clients send IP literals as names; `Target::new` classifies them.
        Host::Name(name) => Target::new(name, port.get()).map_err(Into::into),
    }
}

async fn send_reply(stream: &mut TcpStream, code: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

#[cfg(test)]
mod tests {
    use crate::{error::TransportError, transport::BoxedStream};

    use super::*;
    use crate::status::RingLog;

    struct RefusingTransport;

    impl StreamOpener for RefusingTransport {
        async fn open_tcp(
            &self,
            _target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            Err(TransportError::RelayConnectFailed("refused".into()))
        }
    }

    struct FailingWith(TransportError);

    impl StreamOpener for FailingWith {
        async fn open_tcp(
            &self,
            _target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            Err(self.0.clone())
        }
    }

    #[tokio::test]
    async fn replies_with_the_mapped_error_code() {
        for (error, code) in [
            (TransportError::PolicyDenied, 0x02),
            (TransportError::TargetDnsFailed, 0x04),
            (TransportError::TargetConnectFailed, 0x05),
            (TransportError::RelayConnectFailed("down".into()), 0x01),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(serve(listener, Arc::new(FailingWith(error))));
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greeting = [0_u8; 2];
            client.read_exact(&mut greeting).await.unwrap();
            client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x01, 0xbb])
                .await
                .unwrap();
            let mut reply = [0_u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], code);
            server.abort();
        }
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_inbound_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let log = Arc::new(RingLog::new(8));
        let server = tokio::spawn(serve_counted(
            listener,
            Arc::new(RefusingTransport),
            ClientLimits {
                max_inbound_connections: 1,
                ..ClientLimits::default()
            },
            Arc::default(),
            DropReporter::new("local", Some(log.clone())),
        ));

        // The first client holds the only slot while negotiation is pending.
        let first = TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut second = TcpStream::connect(address).await.unwrap();
        let _ = second.write_all(&[0x05, 0x01, 0x00]).await;
        let mut buffer = [0_u8; 2];
        let read = timeout(Duration::from_secs(2), second.read(&mut buffer))
            .await
            .expect("overloaded connection must be closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert!(!server.is_finished());
        let entries = log.entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].message.starts_with("inbound local: dropped 1 "));

        // Releasing the slot lets new clients in again.
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut third = TcpStream::connect(address).await.unwrap();
        third.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        third.read_exact(&mut buffer).await.unwrap();
        assert_eq!(buffer, [0x05, 0x00]);
        server.abort();
    }

    #[tokio::test]
    async fn rejects_invalid_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let result = serve_with_limits(
            listener,
            Arc::new(RefusingTransport),
            ClientLimits {
                max_inbound_connections: 0,
                ..ClientLimits::default()
            },
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }
}
