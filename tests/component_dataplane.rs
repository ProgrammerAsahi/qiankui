//! Data-plane component tests (C1 to C10): local client -> SOCKS5 -> carrier -> relay ->
//! target, all in process.
//!
//! Sequencing relies on observable events (bytes, EOF, resets, status replies) and on a
//! paused clock for timeouts, never on real-time sleeps. Limits and flow-control windows
//! are explicit, so the default and `router` feature profiles behave the same.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use qiankui::{
    Target, TransportError,
    auth::Token,
    bridge::bridge,
    limits::{ClientLimits, RelayLimits},
    policy::Policy,
    protocol::{Command, StreamStatus, encode_preamble, read_dns_frame, write_dns_frame},
    relay::{self, RelayConfig},
    socks5,
    transport::{
        BoxedStream, Carrier, DEFAULT_PATH, H2StreamOptions, H2StreamTransport, H2TunnelStream,
        HttpConnectTransport, OpenContext, StreamOpener,
    },
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    },
};

const TOKEN: &str = "a-component-test-token-0123456789";
const SECRET_PATH: &str = "/assets/4f1c9a7e/sync";
/// Guard against hangs; no assertion depends on how long anything takes.
const STEP: Duration = Duration::from_secs(30);
const MIB: usize = 1024 * 1024;
/// The relay's fixed TLS handshake and HTTP/1.1 header timeouts.
const RELAY_STAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// A relay dial deadline that outlasts [`STEP`], so that only giving up the dial can
/// release its permits in time.
#[cfg(target_os = "linux")]
const ABANDONED_DIAL_TIMEOUT: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// Fixtures

struct Pki {
    _directory: tempfile::TempDir,
    certificate: PathBuf,
    key: PathBuf,
}

fn pki() -> Pki {
    let directory = tempfile::tempdir().unwrap();
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&certificate, cert.pem()).unwrap();
    std::fs::write(&key, signing_key.serialize_pem()).unwrap();
    Pki {
        _directory: directory,
        certificate,
        key,
    }
}

fn limits() -> RelayLimits {
    RelayLimits {
        max_accepted_connections: 64,
        max_tls_handshakes: 32,
        max_authenticated_connections: 64,
        max_active_streams: 64,
        max_pending_dials: 32,
        max_dns_lookups: 16,
        bridge_idle_timeout: Duration::from_secs(120),
        h2_unauthenticated_idle_timeout: Duration::from_secs(20),
        h2_idle_timeout: Duration::from_secs(120),
    }
}

fn policy(ports: &[u16], allow_private: bool, connect_timeout: Duration) -> Policy {
    Policy::new(
        ports.iter().copied().collect::<HashSet<_>>(),
        allow_private,
        connect_timeout,
    )
    .unwrap()
}

fn open_policy(ports: &[u16]) -> Policy {
    policy(ports, true, Duration::from_secs(10))
}

fn tls_config(pki: &Pki, policy: Policy, limits: RelayLimits) -> RelayConfig {
    RelayConfig::new(
        &pki.certificate,
        &pki.key,
        Token::parse(TOKEN).unwrap(),
        policy,
    )
    .unwrap()
    .with_limits(limits)
    .unwrap()
}

fn h2c_config(policy: Policy, limits: RelayLimits) -> RelayConfig {
    RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy)
        .with_limits(limits)
        .unwrap()
        .with_path(SECRET_PATH)
        .unwrap()
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(STEP, listener.accept()).await.unwrap().unwrap().0
}

/// A target that must never be dialed. Nothing accepts on it, so any completed
/// connection is still waiting in its backlog when it is inspected.
struct Untouched(std::net::TcpListener);

impl Untouched {
    fn new() -> (Self, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (Self(listener), port)
    }

    fn assert_no_connection(&self) {
        match self.0.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("the target was dialed: {other:?}"),
        }
    }
}

/// A target whose accept queue is full, so that Linux drops further SYNs and a dial
/// stays in progress until its deadline.
#[cfg(target_os = "linux")]
struct Stalled {
    port: u16,
    _listener: TcpListener,
    _queued: TcpStream,
}

#[cfg(target_os = "linux")]
async fn stalled_target() -> Stalled {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let address = listener.local_addr().unwrap();
    let queued = TcpStream::connect(address).await.unwrap();
    Stalled {
        port: address.port(),
        _listener: listener,
        _queued: queued,
    }
}

async fn serve_relay(config: RelayConfig) -> u16 {
    let (listener, port) = listen().await;
    tokio::spawn(relay::serve(listener, Arc::new(config)));
    port
}

async fn start_socks<T: StreamOpener>(opener: Arc<T>) -> SocketAddr {
    let (listener, port) = listen().await;
    tokio::spawn(socks5::serve_with_limits(
        listener,
        opener,
        ClientLimits {
            max_inbound_connections: 32,
            bridge_idle_timeout: Duration::from_secs(120),
            stream_open_timeout: Duration::from_secs(30),
        },
    ));
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn h1_transport(port: u16, pki: &Pki) -> HttpConnectTransport {
    HttpConnectTransport::new(
        &format!("https://127.0.0.1:{port}"),
        Token::parse(TOKEN).unwrap(),
        Some(&pki.certificate),
        false,
        Duration::from_secs(10),
    )
    .unwrap()
}

fn h2_transport(port: u16, pki: &Pki, path: &str) -> H2StreamTransport {
    let mut options = H2StreamOptions::new(
        format!("https://127.0.0.1:{port}"),
        Token::parse(TOKEN).unwrap(),
    );
    options.ca_path = Some(pki.certificate.clone());
    options.path = path.to_owned();
    options.connect_timeout = Duration::from_secs(10);
    options.max_connections = 1;
    options.max_concurrent_streams = 16;
    options.initial_stream_window = 128 * 1024;
    options.initial_connection_window = 2 * 1024 * 1024;
    // Keepalives stay out of the way of tests that move the paused clock.
    options.ping_interval = Duration::from_secs(3600);
    options.ping_timeout = Duration::from_secs(3600);
    H2StreamTransport::from_options(options).unwrap()
}

fn ctx() -> OpenContext {
    OpenContext::with_timeout(Duration::from_secs(60))
}

fn target(port: u16) -> Target {
    Target::new("127.0.0.1", port).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Path {
    H1,
    H2,
    H2Only,
    FrontDoor,
}

const EVERY_PATH: [Path; 4] = [Path::H1, Path::H2, Path::H2Only, Path::FrontDoor];

struct Stack {
    socks: SocketAddr,
    _pki: Pki,
}

async fn stack(path: Path, policy: Policy, limits: RelayLimits) -> Stack {
    let pki = pki();
    let carrier: Carrier = match path {
        Path::H1 => {
            let port = serve_relay(tls_config(&pki, policy, limits)).await;
            h1_transport(port, &pki).into()
        }
        Path::H2 => {
            let port = serve_relay(tls_config(&pki, policy, limits)).await;
            h2_transport(port, &pki, DEFAULT_PATH).into()
        }
        Path::H2Only => {
            let config = tls_config(&pki, policy, limits).with_h2_only(true).unwrap();
            let port = serve_relay(config).await;
            h2_transport(port, &pki, DEFAULT_PATH).into()
        }
        Path::FrontDoor => {
            let port = serve_relay(h2c_config(policy, limits)).await;
            let front = front_door(&pki, port).await;
            h2_transport(front.port, &pki, SECRET_PATH).into()
        }
    };
    Stack {
        socks: start_socks(Arc::new(carrier)).await,
        _pki: pki,
    }
}

/// Sends a SOCKS5 CONNECT and returns the connection with the reply code.
async fn socks_open(socks: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    timeout(STEP, async {
        let mut client = TcpStream::connect(socks).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0_u8; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let mut request = vec![0x05, 0x01, 0x00];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(0x01);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(0x04);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                request.extend_from_slice(&[0x03, host.len() as u8]);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        (client, reply[1])
    })
    .await
    .unwrap()
}

/// Opens a tunnel to a local target and returns both of its ends.
async fn tunnel(socks: SocketAddr, listener: &TcpListener) -> (TcpStream, TcpStream) {
    let port = listener.local_addr().unwrap().port();
    let (client, reply) = socks_open(socks, "127.0.0.1", port).await;
    assert_eq!(reply, 0x00);
    (client, accept(listener).await)
}

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index * 31 + index / 251 + seed * 97) as u8)
        .collect()
}

/// Writes `payload` on one end and checks that exactly those bytes reach the other.
async fn send<W, R>(from: &mut W, to: &mut R, payload: &[u8])
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut received = vec![0_u8; payload.len()];
    timeout(STEP, async {
        let (written, read) = tokio::join!(
            async {
                from.write_all(payload).await?;
                from.flush().await
            },
            to.read_exact(&mut received),
        );
        written.unwrap();
        read.unwrap();
    })
    .await
    .unwrap();
    assert!(received == payload, "payload was corrupted");
}

/// Writes `tail`, half-closes, and checks that the peer receives it followed by EOF.
async fn finish<W, R>(from: &mut W, to: &mut R, tail: &[u8])
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut received = Vec::new();
    timeout(STEP, async {
        let (written, read) = tokio::join!(
            async {
                from.write_all(tail).await?;
                from.shutdown().await
            },
            to.read_to_end(&mut received),
        );
        written.unwrap();
        read.unwrap();
    })
    .await
    .unwrap();
    assert!(received == tail, "tail was corrupted or cut short");
}

async fn assert_reset<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut byte = [0_u8; 1];
    let read = timeout(STEP, reader.read(&mut byte)).await.unwrap();
    assert_eq!(
        read.as_ref().map_err(std::io::Error::kind),
        Err(std::io::ErrorKind::ConnectionReset),
        "{read:?}"
    );
}

/// Waits until the peer has closed, cleanly or not.
async fn assert_closed<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut byte = [0_u8; 1];
    let read = timeout(STEP, reader.read(&mut byte)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

/// Lets every task that is ready run, including ones woken by socket events.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

async fn assert_still_open<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut byte = [0_u8; 1];
    tokio::select! {
        biased;
        read = reader.read(&mut byte) => panic!("closed too early: {read:?}"),
        () = settle() => {}
    }
}

/// A paused clock that only moves through `tokio::time::advance`.
///
/// Tokio does not auto-advance while a blocking task runs, so awaiting real socket I/O
/// cannot fire a timer by accident. Dropping the guard resumes the clock.
struct FrozenClock(Option<std::sync::mpsc::Sender<()>>);

fn freeze_clock() -> FrozenClock {
    tokio::time::pause();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = hold.recv_timeout(Duration::from_secs(60));
    });
    FrozenClock(Some(release))
}

impl Drop for FrozenClock {
    fn drop(&mut self) {
        self.0.take();
        tokio::time::resume();
    }
}

fn server_tls(pki: &Pki, alpn: &[u8]) -> TlsAcceptor {
    let certificates = CertificateDer::pem_file_iter(&pki.certificate)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                certificates,
                PrivateKeyDer::from_pem_file(&pki.key).unwrap(),
            )
            .unwrap();
    config.alpn_protocols = vec![alpn.to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

async fn client_tls(
    port: u16,
    pki: &Pki,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(&pki.certificate).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
}

/// A raw HTTP/2 client on `io`, with the task that drives its connection.
async fn raw_h2<T>(
    io: T,
) -> (
    h2::client::SendRequest<Bytes>,
    h2::PingPong,
    tokio::task::JoinHandle<()>,
)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, mut connection) = h2::client::Builder::new()
        .initial_window_size(128 * 1024)
        .initial_connection_window_size(2 * 1024 * 1024)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();
    let ping_pong = connection.ping_pong().unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    (sender, ping_pong, driver)
}

struct FrontDoorHandle {
    port: u16,
    goaway: watch::Sender<()>,
}

/// A TLS-terminating reverse proxy in front of an `h2c` relay, as Caddy would be: the
/// secret path is forwarded, everything else is the web site's own 404. It can be told
/// to send `GOAWAY` on its current connections.
async fn front_door(pki: &Pki, backend: u16) -> FrontDoorHandle {
    let acceptor = server_tls(pki, b"h2");
    let (listener, port) = listen().await;
    let (goaway, _) = watch::channel(());
    let signals = goaway.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let mut signal = signals.subscribe();
            tokio::spawn(async move {
                let tls = acceptor.accept(stream).await.ok()?;
                let mut downstream = h2::server::Builder::new()
                    .initial_window_size(128 * 1024)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .handshake::<_, Bytes>(tls)
                    .await
                    .ok()?;
                let tcp = TcpStream::connect(("127.0.0.1", backend)).await.ok()?;
                let (upstream, _, _) = raw_h2(tcp).await;
                loop {
                    tokio::select! {
                        request = downstream.accept() => {
                            let (request, respond) = request?.ok()?;
                            tokio::spawn(forward(request, respond, upstream.clone(), backend));
                        }
                        Ok(()) = signal.changed() => downstream.graceful_shutdown(),
                    }
                }
                #[allow(unreachable_code)]
                Some(())
            });
        }
    });
    FrontDoorHandle { port, goaway }
}

async fn forward(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    upstream: h2::client::SendRequest<Bytes>,
    backend: u16,
) -> Option<()> {
    let (mut parts, body) = request.into_parts();
    if parts.uri.path() != SECRET_PATH {
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::NOT_FOUND;
        respond.send_response(response, true).ok()?;
        return Some(());
    }
    parts.uri = format!("http://127.0.0.1:{backend}{SECRET_PATH}")
        .parse()
        .unwrap();
    let mut upstream = upstream.ready().await.ok()?;
    let (response, up_send) = upstream
        .send_request(Request::from_parts(parts, ()), false)
        .ok()?;
    // The relay answers with its headers before it reads the request body.
    let (parts, up_body) = response.await.ok()?.into_parts();
    let down_send = respond
        .send_response(Response::from_parts(parts, ()), false)
        .ok()?;
    let mut down = H2TunnelStream::new(down_send, body);
    let mut up = H2TunnelStream::new(up_send, up_body);
    if bridge(&mut down, &mut up).await.is_err() {
        down.reset();
        up.reset();
    }
    Some(())
}

/// A TCP forwarder that moves one byte per read and write, and can reset both of its
/// sides on demand.
async fn slicing_proxy(backend: u16) -> (u16, watch::Sender<bool>) {
    async fn pump<R, W>(mut from: R, mut to: W)
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut byte = [0_u8; 1];
        while let Ok(1) = from.read(&mut byte).await {
            if to.write_all(&byte).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = to.shutdown().await;
    }

    let (listener, port) = listen().await;
    let (cut, _) = watch::channel(false);
    let cuts = cut.clone();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            let mut cut = cuts.subscribe();
            tokio::spawn(async move {
                let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", backend)).await else {
                    return;
                };
                let _ = inbound.set_nodelay(true);
                let _ = outbound.set_nodelay(true);
                let aborted = {
                    let (inbound_read, inbound_write) = inbound.split();
                    let (outbound_read, outbound_write) = outbound.split();
                    tokio::select! {
                        _ = async {
                            tokio::join!(
                                pump(inbound_read, outbound_write),
                                pump(outbound_read, inbound_write),
                            )
                        } => false,
                        _ = cut.wait_for(|cut| *cut) => true,
                    }
                };
                if aborted {
                    let _ = inbound.set_zero_linger();
                    let _ = outbound.set_zero_linger();
                }
            });
        }
    });
    (port, cut)
}

// ---------------------------------------------------------------------------
// C1

#[tokio::test]
async fn c1_large_transfers_and_half_close_work_on_every_path() {
    for path in EVERY_PATH {
        let (listener, port) = listen().await;
        let stack = stack(path, open_policy(&[port]), limits()).await;

        for client_closes_first in [true, false] {
            let (mut client, mut server) = tunnel(stack.socks, &listener).await;
            {
                let (mut client_read, mut client_write) = client.split();
                let (mut server_read, mut server_write) = server.split();
                let upload = pattern(1, MIB);
                let download = pattern(2, MIB);
                tokio::join!(
                    send(&mut client_write, &mut server_read, &upload),
                    send(&mut server_write, &mut client_read, &download),
                );
            }
            let (first, second) = if client_closes_first {
                (&mut client, &mut server)
            } else {
                (&mut server, &mut client)
            };
            finish(first, second, &pattern(3, 100_000)).await;
            // The other direction still carries data after the first half-close.
            finish(second, first, &pattern(4, MIB)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// C2

#[tokio::test]
async fn c2_resets_stay_resets_and_release_the_only_stream_slot() {
    for path in EVERY_PATH {
        let (listener, port) = listen().await;
        let one_at_a_time = RelayLimits {
            max_active_streams: 1,
            max_pending_dials: 1,
            ..limits()
        };
        let stack = stack(path, open_policy(&[port]), one_at_a_time).await;

        // The target resets mid-stream: the local client must not see a clean EOF.
        let (mut client, mut server) = tunnel(stack.socks, &listener).await;
        send(&mut server, &mut client, b"partial response").await;
        send(&mut client, &mut server, b"more").await;
        server.set_zero_linger().unwrap();
        drop(server);
        eprintln!("{path:?}: target reset");
        assert_reset(&mut client).await;

        // The slot is free again, and the reverse direction propagates as well.
        let (mut client, mut server) = tunnel(stack.socks, &listener).await;
        send(&mut client, &mut server, b"request").await;
        send(&mut server, &mut client, b"response").await;
        client.set_zero_linger().unwrap();
        drop(client);
        eprintln!("{path:?}: client reset");
        assert_reset(&mut server).await;

        let (mut client, mut server) = tunnel(stack.socks, &listener).await;
        finish(&mut client, &mut server, b"last request").await;
        finish(&mut server, &mut client, b"last response").await;
    }
}

#[tokio::test]
async fn c2_direct_routes_propagate_resets_both_ways() {
    use std::collections::HashMap;

    use qiankui::{
        inbound::{DirectDialer, RoutedOpener, SelfListeners, TransparentHandler},
        routing::{RouteAction, Router, RoutingTable, SourceRule},
    };

    let (listener, port) = listen().await;
    let table = RoutingTable::new("unused").with_source_rules(vec![SourceRule {
        cidr: "0.0.0.0/0".parse().unwrap(),
        action: RouteAction::Direct,
    }]);
    let router = Router::new(table);
    let direct = Arc::new(
        DirectDialer::new(Duration::from_secs(5), SelfListeners::default()).with_loopback_allowed(),
    );
    let groups: Arc<HashMap<String, Arc<H2StreamTransport>>> = Arc::new(HashMap::new());

    // Direct SOCKS5 route: both client->target and target->client resets propagate as RST.
    let socks_opener = Arc::new(RoutedOpener::new(
        "socks-direct",
        router.clone(),
        groups.clone(),
        direct.clone(),
    ));
    let socks = start_socks(socks_opener).await;

    let (mut client, mut server) = tunnel(socks, &listener).await;
    send(&mut client, &mut server, b"socks-direct-req").await;
    send(&mut server, &mut client, b"socks-direct-resp").await;
    client.set_zero_linger().unwrap();
    drop(client);
    assert_reset(&mut server).await;

    let (mut client, mut server) = tunnel(socks, &listener).await;
    send(&mut client, &mut server, b"socks-direct-req-2").await;
    server.set_zero_linger().unwrap();
    drop(server);
    assert_reset(&mut client).await;

    // Direct transparent route: both client->target and target->client resets propagate as RST.
    let transparent_opener = RoutedOpener::new("tproxy-direct", router, groups, direct);
    let handler = Arc::new(TransparentHandler::new(
        transparent_opener,
        SelfListeners::default(),
        None,
        ClientLimits::default(),
    ));
    let (inbound_listener, inbound_port) = listen().await;
    let dst = SocketAddr::from(([127, 0, 0, 1], port));
    let handler_task = handler.clone();
    tokio::spawn(async move {
        while let Ok((stream, source)) = inbound_listener.accept().await {
            let h = handler_task.clone();
            tokio::spawn(async move {
                h.handle(stream, source.ip(), dst).await;
            });
        }
    });

    // Client reset reaches direct target as RST.
    let mut client = TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: direct.test\r\n\r\n")
        .await
        .unwrap();
    let (mut server, _) = timeout(STEP, listener.accept()).await.unwrap().unwrap();
    let mut head = vec![0_u8; 37];
    timeout(STEP, server.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"GET / HTTP/1.1\r\nHost: direct.test\r\n\r\n");
    send(&mut server, &mut client, b"HTTP/1.1 200 OK\r\n\r\n").await;
    client.set_zero_linger().unwrap();
    drop(client);
    assert_reset(&mut server).await;

    // Target reset reaches transparent client as RST.
    let mut client = TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: direct.test\r\n\r\n")
        .await
        .unwrap();
    let (mut server, _) = timeout(STEP, listener.accept()).await.unwrap().unwrap();
    timeout(STEP, server.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    server.set_zero_linger().unwrap();
    drop(server);
    assert_reset(&mut client).await;
}

// ---------------------------------------------------------------------------
// C3

/// A round trip, a status reply for a denied port, and a link reset.
async fn exercise_sliced(
    socks: SocketAddr,
    listener: &TcpListener,
    cut: &watch::Sender<bool>,
    denied_port: u16,
) {
    let (mut client, mut server) = tunnel(socks, listener).await;
    send(&mut client, &mut server, &pattern(5, 4096)).await;
    send(&mut server, &mut client, &pattern(6, 4096)).await;

    let (_, reply) = socks_open(socks, "127.0.0.1", denied_port).await;
    assert_eq!(reply, 0x02, "the relay's status byte must arrive intact");

    cut.send(true).unwrap();
    assert_reset(&mut client).await;
}

#[tokio::test]
async fn c3_one_byte_tcp_segments_keep_every_frame_intact() {
    let (_denied, denied_port) = Untouched::new();

    // Between the local client and SOCKS5, as far as the handshake and data go.
    {
        let (listener, port) = listen().await;
        let stack = stack(Path::H2, open_policy(&[port]), limits()).await;
        let (proxy, _cut) = slicing_proxy(stack.socks.port()).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], proxy));
        let (mut client, mut server) = tunnel(socks, &listener).await;
        send(&mut client, &mut server, &pattern(7, 4096)).await;
        finish(&mut server, &mut client, &pattern(8, 4096)).await;
    }

    // Between the carrier and a TLS relay.
    for h2 in [false, true] {
        let pki = pki();
        let (listener, port) = listen().await;
        let relay = serve_relay(tls_config(&pki, open_policy(&[port]), limits())).await;
        let (proxy, cut) = slicing_proxy(relay).await;
        let carrier: Carrier = if h2 {
            h2_transport(proxy, &pki, DEFAULT_PATH).into()
        } else {
            h1_transport(proxy, &pki).into()
        };
        let socks = start_socks(Arc::new(carrier)).await;
        exercise_sliced(socks, &listener, &cut, denied_port).await;
    }

    // Between the front door and the h2c relay, in plaintext HTTP/2.
    {
        let pki = pki();
        let (listener, port) = listen().await;
        let relay = serve_relay(h2c_config(open_policy(&[port]), limits())).await;
        let (proxy, cut) = slicing_proxy(relay).await;
        let front = front_door(&pki, proxy).await;
        let carrier: Carrier = h2_transport(front.port, &pki, SECRET_PATH).into();
        let socks = start_socks(Arc::new(carrier)).await;
        exercise_sliced(socks, &listener, &cut, denied_port).await;
    }
}

#[tokio::test]
async fn c3_a_preamble_sent_one_byte_per_data_frame_is_reassembled() {
    let (listener, port) = listen().await;
    let relay = serve_relay(h2c_config(open_policy(&[port]), limits())).await;
    let tcp = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
    let (sender, _, _driver) = raw_h2(tcp).await;
    let mut sender = sender.ready().await.unwrap();
    let (response, mut body) = sender
        .send_request(raw_request(SECRET_PATH), false)
        .unwrap();

    let mut bytes = encode_preamble(&Command::Tcp(target(port)), 16).to_vec();
    bytes.extend_from_slice(b"early payload");
    for byte in bytes {
        body.send_data(Bytes::copy_from_slice(&[byte]), false)
            .unwrap();
        settle().await;
    }
    let mut server = accept(&listener).await;
    let mut early = [0_u8; 13];
    timeout(STEP, server.read_exact(&mut early))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early, b"early payload");

    let response = timeout(STEP, response).await.unwrap().unwrap();
    let mut client = H2TunnelStream::new(body, response.into_body());
    let mut status = [0_u8; 1];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(status[0], StreamStatus::Ok.as_u8());
    finish(&mut server, &mut client, b"reply").await;
}

// ---------------------------------------------------------------------------
// C4

fn single_connection() -> RelayLimits {
    RelayLimits {
        max_accepted_connections: 1,
        max_tls_handshakes: 1,
        h2_unauthenticated_idle_timeout: Duration::from_secs(5),
        h2_idle_timeout: Duration::from_secs(5),
        ..limits()
    }
}

/// The only connection slot is taken: a further connection is dropped unanswered.
async fn assert_slot_taken(relay: u16) {
    let mut probe = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
    assert_closed(&mut probe).await;
}

async fn assert_new_client_succeeds(carrier: &impl StreamOpener, listener: &TcpListener) {
    let port = listener.local_addr().unwrap().port();
    let mut client = timeout(STEP, carrier.open_tcp(target(port), &ctx()))
        .await
        .unwrap()
        .unwrap();
    let mut server = accept(listener).await;
    send(&mut client, &mut server, b"hello").await;
    send(&mut server, &mut client, b"world").await;
}

/// Like [`assert_new_client_succeeds`], while the relay may still be releasing what an
/// abandoned dial held.
#[cfg(target_os = "linux")]
async fn assert_new_client_is_admitted(carrier: &impl StreamOpener, listener: &TcpListener) {
    let port = listener.local_addr().unwrap().port();
    let mut client = timeout(STEP, async {
        loop {
            match carrier.open_tcp(target(port), &ctx()).await {
                Ok(client) => break client,
                Err(TransportError::RelayOverloaded) => tokio::task::yield_now().await,
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .expect("the relay kept the permits of an abandoned dial");
    let mut server = accept(listener).await;
    send(&mut client, &mut server, b"hello").await;
    send(&mut server, &mut client, b"world").await;
}

#[tokio::test]
async fn c4_a_stalled_tls_handshake_is_dropped_at_its_deadline() {
    let pki = pki();
    let (listener, port) = listen().await;
    let relay = serve_relay(tls_config(&pki, open_policy(&[port]), single_connection())).await;

    let mut stalled = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
    assert_slot_taken(relay).await;
    settle().await;
    {
        let _clock = freeze_clock();
        tokio::time::advance(RELAY_STAGE_TIMEOUT - Duration::from_secs(1)).await;
        assert_still_open(&mut stalled).await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_closed(&mut stalled).await;
    }
    assert_new_client_succeeds(&h1_transport(relay, &pki), &listener).await;
}

#[tokio::test]
async fn c4_trickled_http1_headers_do_not_extend_the_deadline() {
    let pki = pki();
    let (listener, port) = listen().await;
    let relay = serve_relay(tls_config(&pki, open_policy(&[port]), single_connection())).await;

    let mut slow = client_tls(relay, &pki, &[b"http/1.1"]).await.unwrap();
    slow.write_all(b"CONNECT exa").await.unwrap();
    slow.flush().await.unwrap();
    assert_slot_taken(relay).await;
    settle().await;
    {
        let _clock = freeze_clock();
        for piece in [b"mple.com:443" as &[u8], b" HTTP/1.1\r\n"] {
            tokio::time::advance(Duration::from_millis(4500)).await;
            slow.write_all(piece).await.unwrap();
            slow.flush().await.unwrap();
            assert_still_open(&mut slow).await;
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        let mut answer = Vec::new();
        timeout(STEP, slow.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 400 "), "{answer:?}");
    }
    drop(slow);
    settle().await;
    assert_new_client_succeeds(&h1_transport(relay, &pki), &listener).await;
}

#[tokio::test]
async fn c4_an_h2_connection_without_streams_is_closed_when_idle() {
    let pki = pki();
    let (listener, port) = listen().await;
    let relay = serve_relay(tls_config(&pki, open_policy(&[port]), single_connection())).await;

    let tls = client_tls(relay, &pki, &[b"h2"]).await.unwrap();
    let (sender, mut ping_pong, driver) = raw_h2(tls).await;
    timeout(STEP, ping_pong.ping(h2::Ping::opaque()))
        .await
        .unwrap()
        .unwrap();
    assert_slot_taken(relay).await;
    {
        let _clock = freeze_clock();
        tokio::time::advance(Duration::from_secs(4)).await;
        timeout(STEP, ping_pong.ping(h2::Ping::opaque()))
            .await
            .unwrap()
            .expect("the connection must still be open before the deadline");
        assert!(!driver.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        timeout(STEP, driver).await.unwrap().unwrap();
    }
    drop(sender);
    assert_new_client_succeeds(&h2_transport(relay, &pki, DEFAULT_PATH), &listener).await;
}

// ---------------------------------------------------------------------------
// C5

fn raw_request(path: &str) -> Request<()> {
    let mut request = Request::new(());
    *request.method_mut() = Method::POST;
    *request.uri_mut() = format!("https://127.0.0.1{path}").parse().unwrap();
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {TOKEN}").parse().unwrap(),
    );
    request
}

/// Everything a client can observe of one HTTP/2 response.
async fn observe<T>(
    io: T,
    request: Request<()>,
    body: Bytes,
) -> (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    timeout(STEP, async {
        let (sender, _, _driver) = raw_h2(io).await;
        let mut sender = sender.ready().await.unwrap();
        let (response, mut send) = sender.send_request(request, false).unwrap();
        let _ = send.send_data(body, true);
        let (parts, mut stream) = response.await.unwrap().into_parts();
        let mut received = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.unwrap();
            let _ = stream.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect();
        (parts.status, headers, received)
    })
    .await
    .unwrap()
}

/// Sends `request` and returns every byte the peer answers with before closing.
async fn raw_exchange<T>(mut io: T, request: &[u8]) -> Vec<u8>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let _ = io.write_all(request).await;
    let _ = io.flush().await;
    let mut answer = Vec::new();
    let _ = timeout(STEP, io.read_to_end(&mut answer))
        .await
        .expect("the relay must close the connection");
    answer
}

fn assert_no_http1(answer: &[u8]) {
    assert!(
        !answer.windows(5).any(|window| window == b"HTTP/"),
        "an HTTP/1.x status line leaked: {:?}",
        String::from_utf8_lossy(answer)
    );
}

#[tokio::test]
async fn c5_probes_learn_nothing_from_h2_only_and_h2c_relays() {
    for h2c in [false, true] {
        let pki = pki();
        let (untouched, port) = Untouched::new();
        let config = if h2c {
            h2c_config(open_policy(&[port]), limits())
        } else {
            tls_config(&pki, open_policy(&[port]), limits())
                .with_path(SECRET_PATH)
                .unwrap()
                .with_h2_only(true)
                .unwrap()
        };
        let relay = serve_relay(config).await;
        let connect =
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n");

        for request in [connect.as_bytes(), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"] {
            let plain = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
            assert_no_http1(&raw_exchange(plain, request).await);
            if !h2c {
                // No ALPN at all: the handshake completes, the answer is silence.
                let tls = client_tls(relay, &pki, &[]).await.unwrap();
                assert_eq!(raw_exchange(tls, request).await, b"");
            }
        }
        if !h2c {
            assert!(client_tls(relay, &pki, &[b"http/1.1"]).await.is_err());
        }

        let preamble = encode_preamble(&Command::Tcp(target(port)), 0);
        let wrong_path = raw_request("/somewhere-else");
        let mut wrong_credential = raw_request(SECRET_PATH);
        wrong_credential.headers_mut().insert(
            http::header::AUTHORIZATION,
            "Bearer not-the-right-token-0123456789".parse().unwrap(),
        );
        let mut no_credential = raw_request(SECRET_PATH);
        no_credential.headers_mut().clear();

        let mut answers = Vec::new();
        for request in [wrong_path, wrong_credential, no_credential] {
            let answer = if h2c {
                let tcp = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
                observe(tcp, request, preamble.clone()).await
            } else {
                let tls = client_tls(relay, &pki, &[b"h2"]).await.unwrap();
                observe(tls, request, preamble.clone()).await
            };
            answers.push(answer);
        }
        assert_eq!(answers[0].0, StatusCode::NOT_FOUND);
        assert!(!answers[0].2.is_empty());
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], answers[2]);
        untouched.assert_no_connection();
    }
}

// ---------------------------------------------------------------------------
// C6

#[tokio::test]
async fn c6_goaway_drains_the_active_stream_and_moves_new_ones_to_a_new_session() {
    let pki = pki();
    let (listener, port) = listen().await;
    let relay = serve_relay(h2c_config(open_policy(&[port]), limits())).await;
    let front = front_door(&pki, relay).await;
    let transport = h2_transport(front.port, &pki, SECRET_PATH);

    let mut first = transport.open_tcp(target(port), &ctx()).await.unwrap();
    let mut first_server = accept(&listener).await;
    send(&mut first, &mut first_server, b"before").await;
    let epoch = transport.sessions().await[0].epoch;

    front.goaway.send(()).unwrap();
    // Round trips on the open stream carry the GOAWAY exchange to completion.
    for _ in 0..3 {
        send(&mut first, &mut first_server, b"during").await;
        send(&mut first_server, &mut first, b"during").await;
    }

    let mut second = timeout(STEP, transport.open_tcp(target(port), &ctx()))
        .await
        .unwrap()
        .unwrap();
    let mut second_server = accept(&listener).await;
    send(&mut second, &mut second_server, b"fresh").await;
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].epoch, epoch + 1);

    // The stream on the draining session is still intact in both directions.
    send(&mut first, &mut first_server, &pattern(9, MIB)).await;
    send(&mut first_server, &mut first, &pattern(10, MIB)).await;
    finish(&mut first, &mut first_server, b"tail up").await;
    finish(&mut first_server, &mut first, b"tail down").await;
    finish(&mut second, &mut second_server, b"tail up").await;
    finish(&mut second_server, &mut second, b"tail down").await;
}

/// An `A` query for `example.com`.
fn dns_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    query
}

/// The answer to a [`dns_query`], under whatever ID it arrived with.
fn dns_answer(query: &[u8]) -> Vec<u8> {
    let mut answer = query[..dns_query(0).len()].to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]);
    answer
}

/// Sends a query on a DNS stream and returns once the relay's resolver has it, together
/// with the address to answer.
async fn ask(stream: &mut BoxedStream, resolver: &UdpSocket, id: u16) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0_u8; 512];
    timeout(STEP, async {
        write_dns_frame(stream, &dns_query(id)).await.unwrap();
        let (length, relay) = resolver.recv_from(&mut buffer).await.unwrap();
        (buffer[..length].to_vec(), relay)
    })
    .await
    .unwrap()
}

/// Answers `asked` and checks that the answer arrives under the client's own ID.
async fn answer(
    stream: &mut BoxedStream,
    resolver: &UdpSocket,
    asked: (Vec<u8>, SocketAddr),
    id: u16,
) {
    let (query, relay) = asked;
    resolver.send_to(&dns_answer(&query), relay).await.unwrap();
    let received = timeout(STEP, read_dns_frame(stream))
        .await
        .unwrap()
        .unwrap()
        .expect("the stream ended without an answer");
    assert_eq!(received, dns_answer(&dns_query(id)));
}

/// Half-closes a DNS stream and checks that the relay ends its side cleanly.
async fn hang_up(mut stream: BoxedStream) {
    timeout(STEP, async {
        stream.shutdown().await.unwrap();
        assert_eq!(read_dns_frame(&mut stream).await.unwrap(), None);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn c6_goaway_drains_a_shared_tcp_and_dns_session_before_replacing_it() {
    let pki = pki();
    let (listener, port) = listen().await;
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = h2c_config(open_policy(&[port]), limits())
        .with_dns_upstream(resolver.local_addr().unwrap());
    let relay = serve_relay(config).await;
    let front = front_door(&pki, relay).await;
    let transport = h2_transport(front.port, &pki, SECRET_PATH);

    let mut tcp = transport.open_tcp(target(port), &ctx()).await.unwrap();
    let mut server = accept(&listener).await;
    send(&mut tcp, &mut server, &pattern(1, MIB)).await;
    let mut dns = transport.open_dns(&ctx()).await.unwrap();
    let in_flight = ask(&mut dns, &resolver, 0x1111).await;
    let sessions = transport.sessions().await;
    assert_eq!((sessions.len(), sessions[0].active_streams), (1, 2));
    let epoch = sessions[0].epoch;

    front.goaway.send(()).unwrap();
    // Round trips on an open stream carry the GOAWAY exchange to completion.
    for _ in 0..3 {
        send(&mut tcp, &mut server, b"during").await;
        send(&mut server, &mut tcp, b"during").await;
    }

    let mut new_tcp = timeout(STEP, transport.open_tcp(target(port), &ctx()))
        .await
        .unwrap()
        .unwrap();
    let mut new_server = accept(&listener).await;
    let mut new_dns = timeout(STEP, transport.open_dns(&ctx()))
        .await
        .unwrap()
        .unwrap();
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        (sessions[0].epoch, sessions[0].active_streams),
        (epoch + 1, 2)
    );

    // Both streams admitted before the GOAWAY still finish on the draining session.
    answer(&mut dns, &resolver, in_flight, 0x1111).await;
    hang_up(dns).await;
    send(&mut server, &mut tcp, &pattern(2, MIB)).await;
    finish(&mut tcp, &mut server, b"tail up").await;
    finish(&mut server, &mut tcp, b"tail down").await;

    send(&mut new_tcp, &mut new_server, b"fresh").await;
    let asked = ask(&mut new_dns, &resolver, 0x2222).await;
    answer(&mut new_dns, &resolver, asked, 0x2222).await;
    hang_up(new_dns).await;
    finish(&mut new_tcp, &mut new_server, b"tail up").await;
    finish(&mut new_server, &mut new_tcp, b"tail down").await;
}

// ---------------------------------------------------------------------------
// C7 and C10

async fn open_error(transport: &H2StreamTransport, port: u16) -> TransportError {
    match timeout(STEP, transport.open_tcp(target(port), &ctx()))
        .await
        .unwrap()
    {
        Ok(_) => panic!("the stream must be refused"),
        Err(error) => error,
    }
}

#[tokio::test]
async fn c7_the_stream_limit_rejects_and_canceling_releases_it() {
    let pki = pki();
    let (listener, port) = listen().await;
    let one_at_a_time = RelayLimits {
        max_active_streams: 1,
        max_pending_dials: 1,
        ..limits()
    };
    let relay = serve_relay(tls_config(&pki, open_policy(&[port]), one_at_a_time)).await;
    let transport = h2_transport(relay, &pki, DEFAULT_PATH);

    let first = transport.open_tcp(target(port), &ctx()).await.unwrap();
    let mut first_server = accept(&listener).await;
    assert_eq!(
        open_error(&transport, port).await,
        TransportError::RelayOverloaded
    );
    drop(first);
    // The relay closes its outbound side as it releases the permit.
    assert_closed(&mut first_server).await;
    assert_new_client_succeeds(&transport, &listener).await;
}

/// Starts opening a stream whose dial cannot finish, and returns once the request is
/// queued on the established session.
#[cfg(target_os = "linux")]
async fn open_stalled(
    transport: &H2StreamTransport,
    stalled: &Stalled,
) -> tokio::task::JoinHandle<()> {
    let opener = transport.clone();
    let port = stalled.port;
    let pending = tokio::spawn(async move {
        let _ = opener.open_tcp(target(port), &ctx()).await;
    });
    timeout(STEP, async {
        while transport.sessions().await[0].active_streams != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    pending
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn c7_the_pending_dial_limit_rejects_and_recovers() {
    let pki = pki();
    let (listener, port) = listen().await;
    let stalled = stalled_target().await;
    let one_dial = RelayLimits {
        max_pending_dials: 1,
        ..limits()
    };
    let dial_timeout = ABANDONED_DIAL_TIMEOUT;
    let policy = policy(&[port, stalled.port], true, dial_timeout);
    let relay = serve_relay(tls_config(&pki, policy, one_dial)).await;
    let transport = h2_transport(relay, &pki, DEFAULT_PATH);
    transport.ping(&ctx()).await.unwrap();

    let pending = open_stalled(&transport, &stalled).await;
    // Frames of one session are handled in order: after this echo the dial is running.
    transport.ping(&ctx()).await.unwrap();
    assert_eq!(
        open_error(&transport, port).await,
        TransportError::RelayOverloaded
    );

    pending.abort();
    let _ = pending.await;
    assert_new_client_is_admitted(&transport, &listener).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn c10_canceling_mid_dial_frees_the_client_slot_and_the_relay_permits() {
    let pki = pki();
    let (listener, port) = listen().await;
    let stalled = stalled_target().await;
    let one_at_a_time = RelayLimits {
        max_active_streams: 1,
        max_pending_dials: 1,
        ..limits()
    };
    let dial_timeout = ABANDONED_DIAL_TIMEOUT;
    let policy = policy(&[port, stalled.port], true, dial_timeout);
    let relay = serve_relay(tls_config(&pki, policy, one_at_a_time)).await;
    let transport = h2_transport(relay, &pki, DEFAULT_PATH);
    transport.ping(&ctx()).await.unwrap();
    let epoch = transport.sessions().await[0].epoch;

    let pending = open_stalled(&transport, &stalled).await;
    // The relay's only stream permit is held by the dialing stream.
    assert_eq!(
        transport.ping(&ctx()).await,
        Err(TransportError::RelayOverloaded)
    );

    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(transport.sessions().await[0].active_streams, 0);

    // The relay gives up the dial with the client, long before its own deadline.
    assert_new_client_is_admitted(&transport, &listener).await;
    assert_eq!(transport.sessions().await[0].epoch, epoch);
}

/// The HTTP/1.1 carrier has no stream to reset: closing the connection is how it
/// gives up.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn c10_closing_an_http1_connect_mid_dial_frees_the_relay_permits() {
    let pki = pki();
    let (listener, port) = listen().await;
    let (_probed, probe_port) = listen().await;
    let stalled = stalled_target().await;
    let one_dial = RelayLimits {
        max_pending_dials: 1,
        ..limits()
    };
    let policy = policy(
        &[port, probe_port, stalled.port],
        true,
        ABANDONED_DIAL_TIMEOUT,
    );
    let relay = serve_relay(tls_config(&pki, policy, one_dial)).await;
    let transport = Arc::new(h1_transport(relay, &pki));

    let opener = transport.clone();
    let stalled_port = stalled.port;
    let pending = tokio::spawn(async move {
        // A probe below may hold the only permit for a moment.
        while matches!(
            opener.open_tcp(target(stalled_port), &ctx()).await,
            Err(TransportError::RelayOverloaded)
        ) {}
    });
    // Refused probes show that the stalled dial is running.
    timeout(STEP, async {
        while !matches!(
            transport.open_tcp(target(probe_port), &ctx()).await,
            Err(TransportError::RelayOverloaded)
        ) {}
    })
    .await
    .unwrap();
    assert!(!pending.is_finished());

    pending.abort();
    let _ = pending.await;
    assert_new_client_is_admitted(transport.as_ref(), &listener).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn c10_half_closed_h2_stream_reset_mid_dial_frees_relay_permits() {
    let (listener, port) = listen().await;
    let stalled = stalled_target().await;
    let one_at_a_time = RelayLimits {
        max_active_streams: 1,
        max_pending_dials: 1,
        ..limits()
    };
    let policy = policy(&[port, stalled.port], true, ABANDONED_DIAL_TIMEOUT);
    let relay = serve_relay(h2c_config(policy, one_at_a_time)).await;
    let tcp = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
    let (sender, _, _driver) = raw_h2(tcp).await;

    let mut ready = sender.clone().ready().await.unwrap();
    let (_response, mut send) = ready.send_request(raw_request(SECRET_PATH), false).unwrap();
    let preamble = encode_preamble(&Command::Tcp(target(stalled.port)), 0);
    // Half-close the request stream before the relay finishes dialing.
    send.send_data(preamble, true).unwrap();

    // Confirm the relay's single stream/dial permit is now held by the half-closed stream.
    let ping = encode_preamble(&Command::Ping(*b"busy-chk"), 0).to_vec();
    timeout(STEP, async {
        loop {
            let mut probe = sender.clone().ready().await.unwrap();
            let (resp, mut probe_send) =
                probe.send_request(raw_request(SECRET_PATH), false).unwrap();
            probe_send
                .send_data(Bytes::from(ping.clone()), true)
                .unwrap();
            let resp = resp.await.unwrap();
            if resp.status() == StatusCode::OK {
                let mut body = resp.into_body();
                if let Some(Ok(chunk)) = body.data().await
                    && chunk.first() == Some(&StreamStatus::Overloaded.as_u8())
                {
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Reset after half-close; relay must immediately abort the dial and free BOTH
    // its active-stream permit AND its pending-dial permit (verified by a real TCP dial).
    send.send_reset(h2::Reason::CANCEL);

    let tcp_preamble = encode_preamble(&Command::Tcp(target(port)), 0);
    timeout(STEP, async {
        loop {
            let mut ready = sender.clone().ready().await.unwrap();
            let (resp, mut req_send) = ready.send_request(raw_request(SECRET_PATH), false).unwrap();
            req_send.send_data(tcp_preamble.clone(), false).unwrap();
            let resp = resp.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = H2TunnelStream::new(req_send, resp.into_body());
            let mut status = [0_u8; 1];
            stream.read_exact(&mut status).await.unwrap();
            if status[0] == StreamStatus::Overloaded.as_u8() {
                drop(stream);
                tokio::task::yield_now().await;
                continue;
            }
            assert_eq!(status[0], StreamStatus::Ok.as_u8());
            let (mut target_conn, _) = listener.accept().await.unwrap();
            stream.write_all(b"dial-freed").await.unwrap();
            let mut received = [0_u8; 10];
            target_conn.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"dial-freed");
            target_conn.write_all(b"ack-ok").await.unwrap();
            let mut reply = [0_u8; 6];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ack-ok");
            break;
        }
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// C8

#[tokio::test]
async fn c8_blocked_targets_are_denied_without_a_dial_and_leave_the_session_healthy() {
    let pki = pki();
    let (allowed, port) = Untouched::new();
    let (disallowed, other_port) = Untouched::new();
    let policy = policy(&[port], false, Duration::from_secs(10));
    let relay = serve_relay(tls_config(&pki, policy, limits())).await;
    let transport = h2_transport(relay, &pki, DEFAULT_PATH);
    let socks = start_socks(Arc::new(transport.clone())).await;
    transport.ping(&ctx()).await.unwrap();
    let epoch = transport.sessions().await[0].epoch;

    for (host, port) in [
        ("::ffff:127.0.0.1", port),
        ("169.254.169.254", port),
        ("localhost", port),
        ("127.0.0.1", other_port),
    ] {
        let (mut client, reply) = socks_open(socks, host, port).await;
        assert_eq!(reply, 0x02, "{host}:{port}");
        assert_closed(&mut client).await;
        transport.ping(&ctx()).await.unwrap();
    }
    allowed.assert_no_connection();
    disallowed.assert_no_connection();
    assert_eq!(transport.sessions().await[0].epoch, epoch);
}

// ---------------------------------------------------------------------------
// C9

#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    Reset(Option<h2::Reason>),
    Body(Vec<u8>),
}

/// Sends `request_body` as one complete request stream and reports how it ended.
async fn frame(sender: &h2::client::SendRequest<Bytes>, request_body: Vec<u8>) -> Outcome {
    timeout(STEP, async {
        let mut sender = sender.clone().ready().await.unwrap();
        let (response, mut send) = sender
            .send_request(raw_request(SECRET_PATH), false)
            .unwrap();
        send.send_data(Bytes::from(request_body), true).unwrap();
        let response = match response.await {
            Ok(response) => response,
            Err(error) => return Outcome::Reset(error.reason()),
        };
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(chunk) => received.extend_from_slice(&chunk),
                Err(error) => return Outcome::Reset(error.reason()),
            }
        }
        Outcome::Body(received)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn c9_malformed_frames_fail_their_stream_only() {
    let (untouched, port) = Untouched::new();
    let relay = serve_relay(h2c_config(open_policy(&[port]), limits())).await;
    let tcp = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
    let (sender, _, driver) = raw_h2(tcp).await;

    let [high, low] = port.to_be_bytes();
    let address = [1, 127, 0, 0, 1, high, low];
    let mut oversized = vec![2, 1, 0x04, 0x01];
    oversized.extend(std::iter::repeat_n(0, 1025));
    oversized.extend_from_slice(&address);
    let wrong_version = [&[1, 1, 0, 0][..], &address].concat();
    let unknown_command = [&[2, 9, 0, 0][..], &address].concat();
    let truncated = vec![2, 1, 0, 0, 1, 127, 0];
    let reset = Outcome::Reset(Some(h2::Reason::CANCEL));

    assert_eq!(frame(&sender, oversized).await, reset);
    assert_eq!(frame(&sender, wrong_version).await, reset);
    assert_eq!(
        frame(&sender, unknown_command).await,
        Outcome::Body(vec![StreamStatus::UnsupportedCommand.as_u8()])
    );
    assert_eq!(frame(&sender, truncated).await, reset);
    untouched.assert_no_connection();

    let ping = encode_preamble(&Command::Ping(*b"still-ok"), 0).to_vec();
    assert_eq!(
        frame(&sender, ping).await,
        Outcome::Body(b"\0still-ok".to_vec())
    );
    assert!(!driver.is_finished());
}
