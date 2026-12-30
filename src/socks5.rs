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
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    Target, TargetError,
    bridge::bridge_with_idle_timeout,
    limits::{AcceptBackoff, Admission, ClientLimits, DropReporter, accept_resilient},
    socket::abort_on_close,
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
    if bridge_with_idle_timeout(&mut stream, upstream.as_mut(), idle_timeout)
        .await
        .is_err()
    {
        abort_on_close(&stream);
        upstream.abort_on_close();
    }
}

async fn negotiate<S>(stream: &mut S) -> Result<Target, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
        // Closing with unread request bytes resets the connection, which can destroy
        // the reply. A request that stops short is refused all the same.
        let _ = discard_destination(stream, request[3]).await;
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

/// Consumes the address and port of a request that is going to be refused. An unknown
/// address type has no known length, so nothing is read for it.
async fn discard_destination<S>(stream: &mut S, address_type: u8) -> std::io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let address_bytes = match address_type {
        0x01 => 4,
        0x03 => usize::from(stream.read_u8().await?),
        0x04 => 16,
        _ => return Ok(()),
    };
    let mut discarded = [0_u8; u8::MAX as usize + 2];
    stream
        .read_exact(&mut discarded[..address_bytes + 2])
        .await?;
    Ok(())
}

async fn send_reply<S>(stream: &mut S, code: u8) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll, ready},
    };

    use tokio::{io::ReadBuf, sync::oneshot};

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

    /// An upstream whose read side fails with `ConnectionReset` once the test says so.
    struct ResetOnSignal(Option<oneshot::Receiver<()>>);

    impl crate::transport::AsyncStream for ResetOnSignal {}

    impl AsyncRead for ResetOnSignal {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(signal) = self.0.as_mut() {
                let _ = ready!(Pin::new(signal).poll(cx));
                self.0 = None;
            }
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for ResetOnSignal {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ResettingOpener(Mutex<Option<oneshot::Receiver<()>>>);

    impl StreamOpener for ResettingOpener {
        async fn open_tcp(
            &self,
            _target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            let signal = self.0.lock().unwrap().take().expect("opened once");
            Ok(Box::new(ResetOnSignal(Some(signal))))
        }
    }

    // U17: a reset upstream must not look like a complete response to the local client.
    #[tokio::test]
    async fn upstream_reset_reaches_the_local_client_as_a_reset() {
        let (reset, signal) = oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let opener = Arc::new(ResettingOpener(Mutex::new(Some(signal))));
        let server = tokio::spawn(serve(listener, opener));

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
        assert_eq!(reply[1], 0x00);

        reset.send(()).unwrap();
        let mut buffer = [0_u8; 1];
        let read = client.read(&mut buffer).await;
        assert_eq!(
            read.as_ref().map_err(std::io::Error::kind),
            Err(std::io::ErrorKind::ConnectionReset),
            "{read:?}"
        );
        server.abort();
    }

    /// Records every target it is asked to open, and refuses them all.
    #[derive(Default)]
    struct Recording(Mutex<Vec<Target>>);

    impl Recording {
        fn take(&self) -> Vec<Target> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    impl StreamOpener for Recording {
        async fn open_tcp(
            &self,
            target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            self.0.lock().unwrap().push(target);
            Err(TransportError::TargetConnectFailed)
        }
    }

    async fn recording_server() -> (std::net::SocketAddr, Arc<Recording>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let opener = Arc::new(Recording::default());
        tokio::spawn(serve(listener, opener.clone()));
        (address, opener)
    }

    const NO_AUTH: [u8; 3] = [0x05, 0x01, 0x00];

    fn refusal(code: u8) -> [u8; 10] {
        [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
    }

    /// Sends the greeting, waits for the method choice, sends `request`, and returns
    /// everything up to the server's EOF.
    async fn answer_to(address: std::net::SocketAddr, request: &[u8]) -> Vec<u8> {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&NO_AUTH).await.unwrap();
        let mut choice = [0_u8; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [0x05, 0x00]);
        client.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut answer))
            .await
            .unwrap()
            .expect("the connection must end cleanly");
        answer
    }

    // U14
    #[tokio::test]
    async fn rejects_bad_greetings_and_reserved_bytes_without_opening() {
        let (address, opener) = recording_server().await;
        for (greeting, expected) in [
            // Only username/password is offered.
            (&[0x05, 0x01, 0x02][..], vec![0x05, 0xff]),
            // SOCKS4, and no methods at all.
            (&[0x04, 0x01], refusal(0x01).to_vec()),
            (&[0x05, 0x00], refusal(0x01).to_vec()),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(greeting).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, expected, "{greeting:?}");
        }
        assert_eq!(
            answer_to(address, &[0x05, 0x01, 0x01, 0x01]).await,
            refusal(0x01)
        );
        assert!(opener.take().is_empty());
    }

    // U15
    #[tokio::test]
    async fn refuses_other_commands_and_address_types_with_one_reply_then_eof() {
        let (address, opener) = recording_server().await;
        let ipv4: &[u8] = &[0x01, 192, 0, 2, 1, 0x01, 0xbb];
        let domain: &[u8] = b"\x03\x0bexample.com\x01\xbb";
        let mut ipv6 = vec![0x04];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&[0x01, 0xbb]);
        for command in [0x02, 0x03] {
            for destination in [ipv4, domain, &ipv6] {
                let request = [&[0x05, command, 0x00][..], destination].concat();
                assert_eq!(
                    answer_to(address, &request).await,
                    refusal(0x07),
                    "{request:?}"
                );
            }
        }
        assert_eq!(
            answer_to(address, &[0x05, 0x01, 0x00, 0x09]).await,
            refusal(0x08)
        );
        assert!(opener.take().is_empty());
    }

    // Unread bytes at close would reset the connection and put the reply at risk.
    #[tokio::test]
    async fn a_refused_command_consumes_the_whole_request() {
        let mut ipv6 = vec![0x04];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&[0x01, 0xbb]);
        for destination in [
            &[0x01, 192, 0, 2, 1, 0x01, 0xbb][..],
            b"\x03\x0bexample.com\x01\xbb",
            &ipv6,
        ] {
            let bytes = [&NO_AUTH[..], &[0x05, 0x02, 0x00], destination].concat();
            let mut stream = tokio::io::join(bytes.as_slice(), Vec::new());
            assert!(matches!(
                negotiate(&mut stream).await,
                Err(SocksError::Answered)
            ));
            let (unread, written) = stream.into_inner();
            assert!(unread.is_empty(), "{unread:?}");
            assert_eq!(written, [&[0x05, 0x00][..], &refusal(0x07)].concat());
        }
    }

    fn connect_request(address_type: u8, address: &[u8], port: u16) -> Vec<u8> {
        let mut request = vec![0x05, 0x01, 0x00, address_type];
        if address_type == 0x03 {
            request.push(address.len() as u8);
        }
        request.extend_from_slice(address);
        request.extend_from_slice(&port.to_be_bytes());
        request
    }

    /// Runs the negotiation over a pipe that delivers one byte at a time.
    async fn negotiate_trickled(request: &[u8]) -> Result<Target, SocksError> {
        let (mut client, mut server) = tokio::io::duplex(1);
        let bytes = [&NO_AUTH[..], request].concat();
        let client = async {
            let mut choice = [0_u8; 2];
            let (mut reader, mut writer) = tokio::io::split(&mut client);
            let _ = tokio::join!(writer.write_all(&bytes), reader.read_exact(&mut choice));
        };
        let negotiation = async {
            let result = negotiate(&mut server).await;
            drop(server);
            result
        };
        tokio::join!(client, negotiation).1
    }

    // U16
    #[tokio::test]
    async fn fragmented_requests_yield_exact_targets_and_reject_bad_ones() {
        let ipv6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let accepted = [
            (
                connect_request(0x01, &[192, 0, 2, 7], 443),
                Target::new("192.0.2.7", 443).unwrap(),
            ),
            (
                connect_request(0x04, &ipv6.octets(), 8443),
                Target::new("2001:db8::7", 8443).unwrap(),
            ),
            (
                connect_request(0x03, b"Example.COM", 80),
                Target::new("example.com", 80).unwrap(),
            ),
            // An IP literal sent as a name becomes an IP target.
            (
                connect_request(0x03, b"192.0.2.9", 80),
                Target::new("192.0.2.9", 80).unwrap(),
            ),
        ];
        let rejected = [
            connect_request(0x01, &[192, 0, 2, 7], 0),
            connect_request(0x03, b"example.com", 0),
            connect_request(0x03, b"exa\0mple.com", 80),
            connect_request(0x03, b"example.com\r\nX: y", 80),
        ];

        let (address, opener) = recording_server().await;
        for (request, target) in &accepted {
            assert_eq!(&negotiate_trickled(request).await.unwrap(), target);

            // The same through a served connection, byte by byte.
            let mut client = TcpStream::connect(address).await.unwrap();
            client.set_nodelay(true).unwrap();
            for byte in [&NO_AUTH[..], request].concat() {
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, [&[0x05, 0x00][..], &refusal(0x05)].concat());
            assert_eq!(opener.take(), std::slice::from_ref(target));
        }
        for request in &rejected {
            assert!(negotiate_trickled(request).await.is_err(), "{request:?}");
            assert_eq!(
                answer_to(address, request).await,
                refusal(0x01),
                "{request:?}"
            );
        }
        assert!(opener.take().is_empty());
    }

    // U6. A zero-length name is refused at its length byte. 255 bytes, the most the field
    // can announce, are read with their port and then refused for exceeding a DNS name.
    #[tokio::test]
    async fn domain_length_bounds_consume_exactly_what_they_parse() {
        const SENTINEL: &[u8] = b"after";
        // 253 bytes, the longest DNS name.
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let run = async |name: &[u8]| {
            let bytes = [&NO_AUTH[..], &connect_request(0x03, name, 443), SENTINEL].concat();
            let mut stream = tokio::io::join(bytes.as_slice(), Vec::new());
            let result = negotiate(&mut stream).await;
            let (unread, written) = stream.into_inner();
            // Only the method choice: the caller owns the refusal reply.
            assert_eq!(written, [0x05, 0x00]);
            (result, unread.to_vec())
        };

        let (result, unread) = run(b"").await;
        assert!(matches!(result, Err(SocksError::Protocol)), "{result:?}");
        assert_eq!(unread, [&443_u16.to_be_bytes()[..], SENTINEL].concat());

        let (result, unread) = run(&[b'a'; 255]).await;
        assert!(matches!(result, Err(SocksError::Target(_))), "{result:?}");
        assert_eq!(unread, SENTINEL);

        let (result, unread) = run(longest.as_bytes()).await;
        assert_eq!(result.unwrap(), Target::new(longest, 443).unwrap());
        assert_eq!(unread, SENTINEL);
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
