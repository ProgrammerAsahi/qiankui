//! Component tests of the VLESS-over-WebSocket compatibility listener.
//!
//! The client below writes and reads raw bytes. It deliberately shares no code with
//! `qiankui::compat`, so that an encoding mistake there cannot cancel itself out here.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use qiankui::{
    Target,
    auth::Token,
    compat::CompatCredentials,
    limits::RelayLimits,
    policy::Policy,
    relay::{self, CompatRelayConfig, RelayConfig},
    transport::{
        BoxedStream, CaMode, H2StreamOptions, H2StreamTransport, HttpConnectOptions,
        HttpConnectTransport, OpenContext,
    },
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};

const TOKEN: &str = "a-compat-component-token-0123456789";
const PATH: &str = "/compat-component/8f2c41d9";
const UUID_TEXT: &str = "c3a1f0d2-5b6e-4789-9abc-def012345678";
const UUID: [u8; 16] = [
    0xc3, 0xa1, 0xf0, 0xd2, 0x5b, 0x6e, 0x47, 0x89, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78,
];
/// The sample key and accept value of RFC 6455, section 1.3.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
/// Guard against hangs.
const STEP: Duration = Duration::from_secs(30);
const MIB: usize = 1024 * 1024;

const TCP: u8 = 0x01;
const UDP: u8 = 0x02;
const MUX: u8 = 0x03;

const FIN_BINARY: u8 = 0x82;
const FIN_CLOSE: u8 = 0x88;
const FIN_PING: u8 = 0x89;
const FIN_PONG: u8 = 0x8a;

// ---------------------------------------------------------------------------------------
// The raw client
// ---------------------------------------------------------------------------------------

enum Addr<'a> {
    V4([u8; 4]),
    Domain(&'a str),
    V6([u8; 16]),
}

const LOOPBACK: Addr<'static> = Addr::V4([127, 0, 0, 1]);

/// A VLESS v0 request header: version, UUID, no addons, command, port, address.
fn vless(uuid: [u8; 16], command: u8, address: &Addr<'_>, port: u16) -> Vec<u8> {
    let mut request = vec![0];
    request.extend_from_slice(&uuid);
    request.push(0);
    request.push(command);
    if command == MUX {
        return request;
    }
    request.extend_from_slice(&port.to_be_bytes());
    match address {
        Addr::V4(octets) => {
            request.push(1);
            request.extend_from_slice(octets);
        }
        Addr::Domain(name) => {
            request.extend_from_slice(&[2, name.len() as u8]);
            request.extend_from_slice(name.as_bytes());
        }
        Addr::V6(octets) => {
            request.push(3);
            request.extend_from_slice(octets);
        }
    }
    request
}

fn tcp_to(port: u16) -> Vec<u8> {
    vless(UUID, TCP, &LOOPBACK, port)
}

/// One masked client frame.
fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x5a, 0xc3, 0x0f, 0x96];
    let mut bytes = vec![first];
    if payload.len() < 126 {
        bytes.push(0x80 | payload.len() as u8);
    } else if payload.len() <= usize::from(u16::MAX) {
        bytes.push(0x80 | 126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        bytes.push(0x80 | 127);
        bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    bytes.extend_from_slice(&mask);
    bytes.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    bytes
}

/// One unmasked server frame: its first byte and payload.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0_u8; 2];
    reader.read_exact(&mut head).await?;
    assert_eq!(head[1] & 0x80, 0, "a server frame is masked");
    let length = match head[1] {
        126 => usize::from(reader.read_u16().await?),
        127 => usize::try_from(reader.read_u64().await?).unwrap(),
        short => usize::from(short),
    };
    assert!(length <= MIB, "implausible frame of {length} bytes");
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok((head[0], payload))
}

/// What the relay sent until its Close: the data and the close code.
async fn read_to_close<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(Vec<u8>, u16)> {
    let mut data = Vec::new();
    loop {
        let (first, payload) = read_frame(reader).await?;
        match first {
            FIN_BINARY => data.extend_from_slice(&payload),
            FIN_CLOSE => {
                return Ok((data, u16::from_be_bytes([payload[0], payload[1]])));
            }
            FIN_PONG => {}
            other => panic!("unexpected frame {other:#x}"),
        }
    }
}

fn upgrade_request(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: relay.example.com\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n\r\n"
    )
}

struct Ws {
    stream: TcpStream,
}

impl Ws {
    /// Upgrades a new connection.
    async fn open(address: SocketAddr) -> Self {
        Self::upgrade(TcpStream::connect(address).await.unwrap()).await
    }

    /// Upgrades an established connection.
    async fn upgrade(mut stream: TcpStream) -> Self {
        stream
            .write_all(upgrade_request(PATH).as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        timeout(STEP, async {
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
        })
        .await
        .unwrap();
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert!(
            head.contains(&format!("\r\nSec-WebSocket-Accept: {ACCEPT}\r\n")),
            "{head}"
        );
        Self { stream }
    }

    /// Upgrades and sends `request` in one binary message.
    async fn request(address: SocketAddr, request: &[u8]) -> Self {
        let mut client = Self::open(address).await;
        client.send(request).await;
        client
    }

    async fn send(&mut self, payload: &[u8]) {
        self.send_frame(FIN_BINARY, payload).await;
    }

    async fn send_frame(&mut self, first: u8, payload: &[u8]) {
        timeout(STEP, self.stream.write_all(&frame(first, payload)))
            .await
            .unwrap()
            .unwrap();
    }

    async fn close(&mut self) {
        self.send_frame(FIN_CLOSE, &1000_u16.to_be_bytes()).await;
    }

    /// The next frame of any kind.
    async fn frame(&mut self) -> (u8, Vec<u8>) {
        timeout(STEP, read_frame(&mut self.stream))
            .await
            .unwrap()
            .unwrap()
    }

    /// Reads binary data until at least `length` bytes have arrived.
    async fn data(&mut self, length: usize) -> Vec<u8> {
        let mut data = Vec::new();
        while data.len() < length {
            let (first, payload) = self.frame().await;
            assert_eq!(first, FIN_BINARY, "after {} bytes", data.len());
            data.extend_from_slice(&payload);
        }
        data
    }

    async fn closing(&mut self) -> (Vec<u8>, u16) {
        timeout(STEP, read_to_close(&mut self.stream))
            .await
            .unwrap()
            .expect("a Close frame")
    }
}

/// Closed with Close 1000 and nothing before it: not served.
async fn assert_refused(client: &mut Ws) {
    let (data, code) = client.closing().await;
    assert_eq!((data.as_slice(), code), (&[][..], 1000));
    client.close().await;
}

/// A round trip through an echo target, ending in a clean close.
async fn assert_served(address: SocketAddr, port: u16) {
    let mut client = Ws::request(address, &[tcp_to(port), b"ping".to_vec()].concat()).await;
    assert_eq!(client.data(6).await, b"\0\0ping");
    client.close().await;
    let (data, code) = client.closing().await;
    assert_eq!((data.len(), code), (0, 1000));
}

// ---------------------------------------------------------------------------------------
// The relay and its targets
// ---------------------------------------------------------------------------------------

struct Relay {
    native: SocketAddr,
    compat: SocketAddr,
    certificate: PathBuf,
    stop: watch::Sender<bool>,
    servers: [JoinHandle<io::Result<()>>; 2],
    _directory: tempfile::TempDir,
}

impl Drop for Relay {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

struct Setup {
    allow_private: bool,
    ports: Vec<u16>,
    limits: RelayLimits,
    connect_timeout: Duration,
    handshake_timeout: Duration,
    max_handshakes: Option<usize>,
    drain_timeout: Duration,
    peer_close_timeout: Option<Duration>,
    /// Kernel buffer sizes of the compat listener's connections.
    compat_send_buffer: Option<u32>,
    compat_receive_buffer: Option<u32>,
    dns_upstream: Option<SocketAddr>,
    /// The compat clients; by default the single [`UUID`].
    credentials: Option<CompatCredentials>,
}

fn setup(ports: &[u16]) -> Setup {
    Setup {
        allow_private: true,
        ports: ports.to_vec(),
        limits: RelayLimits::default(),
        connect_timeout: Duration::from_secs(10),
        handshake_timeout: Duration::from_secs(10),
        max_handshakes: None,
        drain_timeout: relay::DEFAULT_DRAIN_TIMEOUT,
        peer_close_timeout: None,
        compat_send_buffer: None,
        compat_receive_buffer: None,
        dns_upstream: None,
        credentials: None,
    }
}

async fn start(setup: Setup) -> Relay {
    let directory = tempfile::tempdir().unwrap();
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&certificate, cert.pem()).unwrap();
    std::fs::write(&key, signing_key.serialize_pem()).unwrap();

    let policy = Policy::new(
        setup.ports.into_iter().collect(),
        setup.allow_private,
        setup.connect_timeout,
    )
    .unwrap();
    let mut config = RelayConfig::new(&certificate, &key, Token::parse(TOKEN).unwrap(), policy)
        .unwrap()
        .with_limits(setup.limits)
        .unwrap()
        .with_drain_timeout(setup.drain_timeout);
    if let Some(upstream) = setup.dns_upstream {
        config = config.with_dns_upstream(upstream);
    }
    let config = Arc::new(config);
    let mut compat = CompatRelayConfig::new(
        config.clone(),
        PATH,
        setup
            .credentials
            .unwrap_or_else(|| CompatCredentials::single(UUID_TEXT).unwrap()),
    )
    .unwrap()
    .with_handshake_timeout(setup.handshake_timeout);
    if let Some(peer_close_timeout) = setup.peer_close_timeout {
        compat = compat.with_peer_close_timeout(peer_close_timeout);
    }
    if let Some(max_handshakes) = setup.max_handshakes {
        compat = compat.with_max_handshakes(max_handshakes);
    }
    let compat = Arc::new(compat);

    let native_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    if let Some(bytes) = setup.compat_send_buffer {
        socket.set_send_buffer_size(bytes).unwrap();
    }
    if let Some(bytes) = setup.compat_receive_buffer {
        socket.set_recv_buffer_size(bytes).unwrap();
    }
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let compat_listener = socket.listen(1024).unwrap();
    let (stop, stopped) = watch::channel(false);
    Relay {
        native: native_listener.local_addr().unwrap(),
        compat: compat_listener.local_addr().unwrap(),
        certificate,
        stop,
        servers: [
            tokio::spawn(relay::serve_with_shutdown(
                native_listener,
                config,
                stopped.clone(),
            )),
            tokio::spawn(relay::serve_compat_with_shutdown(
                compat_listener,
                compat,
                stopped,
            )),
        ],
        _directory: directory,
    }
}

impl Relay {
    /// A stream of the native protocol to a local port.
    async fn native_stream(&self, port: u16) -> BoxedStream {
        let mut options = H2StreamOptions::new(
            format!("https://{}", self.native),
            Token::parse(TOKEN).unwrap(),
        );
        options.ca_path = Some(self.certificate.clone());
        options.ca_mode = Some(CaMode::CustomOnly);
        let transport = H2StreamTransport::from_options(options).unwrap();
        timeout(
            STEP,
            transport.open_tcp(
                Target::new("127.0.0.1", port).unwrap(),
                &OpenContext::with_timeout(STEP),
            ),
        )
        .await
        .unwrap()
        .expect("a native stream")
    }

    /// A stream of the legacy HTTP/1.1 `CONNECT` protocol to a local port.
    async fn connect_stream(&self, port: u16) -> BoxedStream {
        let mut options = HttpConnectOptions::new(
            format!("https://{}", self.native),
            Token::parse(TOKEN).unwrap(),
        );
        options.ca_path = Some(self.certificate.clone());
        options.ca_mode = Some(CaMode::CustomOnly);
        let transport = HttpConnectTransport::from_options(options).unwrap();
        timeout(
            STEP,
            transport.open_tcp(
                Target::new("127.0.0.1", port).unwrap(),
                &OpenContext::with_timeout(STEP),
            ),
        )
        .await
        .unwrap()
        .expect("a CONNECT stream")
    }
}

async fn echo_round_trip<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) {
    let mut echoed = vec![0_u8; data.len()];
    timeout(STEP, async {
        stream.write_all(data).await.unwrap();
        stream.flush().await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(echoed, data);
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(STEP, listener.accept()).await.unwrap().unwrap().0
}

/// An echo target that counts the connections it receives.
async fn echo() -> (u16, Arc<AtomicUsize>) {
    let (listener, port) = listen().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                if tokio::io::copy(&mut reader, &mut writer).await.is_ok() {
                    let _ = writer.shutdown().await;
                }
            });
        }
    });
    (port, accepted)
}

/// A target that must never be dialed: nothing accepts, so a completed connection is
/// still waiting in its backlog when it is inspected.
fn untouched() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn assert_untouched(listener: &std::net::TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        other => panic!("the target was dialed: {other:?}"),
    }
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index * 31 + index / 251) as u8)
        .collect()
}

/// Retries until the echo target is served, which needs the permits to be free.
async fn wait_until_served(address: SocketAddr, port: u16, within: Duration) {
    let started = Instant::now();
    loop {
        let mut client = Ws::request(address, &[tcp_to(port), b"x".to_vec()].concat()).await;
        let (first, payload) = client.frame().await;
        if first == FIN_BINARY {
            assert_eq!(payload, b"\0\0x");
            client.close().await;
            client.closing().await;
            return;
        }
        assert_eq!(first, FIN_CLOSE);
        assert!(started.elapsed() < within, "never served");
        sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Upgrade and authentication
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn everything_but_the_upgrade_gets_one_404() {
    let relay = start(setup(&[443])).await;
    let good = upgrade_request(PATH);
    let exchange = |request: String| async move {
        let mut stream = TcpStream::connect(relay.compat).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        timeout(STEP, stream.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8(answer).unwrap()
    };

    let ordinary = exchange("GET / HTTP/1.1\r\nHost: relay.example.com\r\n\r\n".to_owned()).await;
    assert!(
        ordinary.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{ordinary}"
    );
    assert!(ordinary.contains("<h1>Not Found</h1>"), "{ordinary}");
    for request in [
        upgrade_request("/another/path"),
        upgrade_request(&format!("{PATH}?ed=2048")),
        upgrade_request(&format!("{PATH}x")),
        good.replace("Host: relay.example.com\r\n", ""),
        good.replacen(
            "Host: relay.example.com\r\n",
            "Host: relay.example.com\r\nHost: other.example.com\r\n",
            1,
        ),
        good.replace("Upgrade: websocket\r\n", ""),
        good.replace("GET ", "POST "),
        good.replace(KEY, "c2hvcnQ="),
        good.replace("Version: 13", "Version: 8"),
        good.replacen("\r\n\r\n", "\r\nContent-Length: 4\r\n\r\nbody", 1),
        "nonsense\n\n".to_owned(),
    ] {
        assert_eq!(exchange(request.clone()).await, ordinary, "{request:?}");
    }
    let head = exchange(good.replace("GET ", "HEAD ")).await;
    let (headers, _) = ordinary.split_once("\r\n\r\n").unwrap();
    assert_eq!(head, format!("{headers}\r\n\r\n"));
    // The control: the unchanged request upgrades.
    Ws::open(relay.compat).await;
}

#[tokio::test]
async fn out_of_range_protobuf_addon_field_never_dials_target() {
    let (target, port) = untouched();
    let relay = start(Setup {
        handshake_timeout: Duration::from_millis(250),
        ..setup(&[port])
    })
    .await;

    // Valid UUID + addons containing field 2^29 (tag varint 0x80 0x80 0x80 0x80 0x10, value 0).
    let mut bad_addons = vec![0];
    bad_addons.extend_from_slice(&UUID);
    bad_addons.push(6);
    bad_addons.extend_from_slice(b"\x80\x80\x80\x80\x10\x00");
    bad_addons.push(1);
    bad_addons.extend_from_slice(&port.to_be_bytes());
    bad_addons.push(1);
    bad_addons.extend_from_slice(&[127, 0, 0, 1]);

    let mut client = Ws::request(relay.compat, &bad_addons).await;
    assert_eq!(client.closing().await, (Vec::new(), 1000));
    assert_untouched(&target);
}

#[tokio::test]
async fn unauthenticated_clients_are_closed_at_the_deadline_and_never_dial() {
    const DEADLINE: Duration = Duration::from_secs(2);
    let (port, accepted) = echo().await;
    let relay = start(Setup {
        handshake_timeout: DEADLINE,
        ..setup(&[port])
    })
    .await;

    let mut wrong_uuid = UUID;
    wrong_uuid[15] ^= 1;
    let mut long = vless(wrong_uuid, TCP, &LOOPBACK, port);
    long.resize(100, b'x');
    let mut wrong_version = tcp_to(port);
    wrong_version[0] = 1;
    let mut bad_address_type = tcp_to(port);
    bad_address_type[21] = 9;
    assert_eq!(bad_address_type.len(), 26);

    let probes = [vec![0_u8], long, wrong_version, bad_address_type]
        .into_iter()
        .map(|request| {
            tokio::spawn(async move {
                let started = Instant::now();
                let mut client = Ws::request(relay.compat, &request).await;
                // Nothing tells the client early that it was found out.
                let early = timeout(DEADLINE * 3 / 4, client.stream.read_u8()).await;
                assert!(early.is_err(), "answered early: {early:?}");
                assert_refused(&mut client).await;
                started.elapsed()
            })
        })
        .collect::<Vec<_>>();
    let mut elapsed = Vec::new();
    for probe in probes {
        elapsed.push(probe.await.unwrap());
    }
    for took in &elapsed {
        assert!(
            (DEADLINE..DEADLINE + Duration::from_millis(1500)).contains(took),
            "{elapsed:?}"
        );
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    assert_served(relay.compat, port).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------------------
// Policy and admission
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn the_policy_applies_to_compat_targets() {
    let (port, accepted) = echo().await;
    let (denied, denied_port) = untouched();
    let public_only = start(Setup {
        allow_private: false,
        ..setup(&[port])
    })
    .await;
    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
    for address in [
        LOOPBACK,
        Addr::V6(mapped),
        Addr::V6(Ipv6Addr::LOCALHOST.octets()),
        Addr::V4([10, 0, 0, 1]),
        Addr::Domain("10.0.0.1"),
        Addr::Domain("127.0.0.1"),
        Addr::Domain("::ffff:127.0.0.1"),
        Addr::Domain("localhost"),
    ] {
        let started = Instant::now();
        let request = [vless(UUID, TCP, &address, port), b"x".to_vec()].concat();
        assert_refused(&mut Ws::request(public_only.compat, &request).await).await;
        // Refused outright, not held like an unauthenticated client.
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // The control: the same target is reachable where the policy allows it, and there the
    // port list still applies.
    let private_too = start(setup(&[port])).await;
    let mut refused = Ws::request(private_too.compat, &tcp_to(denied_port)).await;
    assert_refused(&mut refused).await;
    assert_untouched(&denied);
    assert_served(private_too.compat, port).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn compat_shares_the_stream_limit_with_native_clients() {
    let (port, accepted) = echo().await;
    let relay = start(Setup {
        limits: RelayLimits {
            max_active_streams: 1,
            ..RelayLimits::default()
        },
        ..setup(&[port])
    })
    .await;

    let mut native = relay.native_stream(port).await;
    echo_round_trip(&mut native, b"native").await;
    let mut compat = Ws::request(relay.compat, &tcp_to(port)).await;
    assert_refused(&mut compat).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    echo_round_trip(&mut native, b"still native").await;

    native.shutdown().await.unwrap();
    drop(native);
    wait_until_served(relay.compat, port, STEP).await;
}

#[tokio::test]
async fn unauthenticated_compat_clients_cannot_starve_native_handshakes() {
    let (port, _) = echo().await;
    const COMPAT_SLOTS: usize = 16;
    let relay = start(Setup {
        handshake_timeout: STEP * 4,
        max_handshakes: Some(COMPAT_SLOTS),
        limits: RelayLimits {
            max_tls_handshakes: 1,
            ..RelayLimits::default()
        },
        ..setup(&[port])
    })
    .await;

    // Upgraded but silent: each holds one of the compatibility handshake slots.
    let mut held = Vec::new();
    for _ in 0..COMPAT_SLOTS {
        held.push(Ws::open(relay.compat).await);
    }
    let mut excess = TcpStream::connect(relay.compat).await.unwrap();
    let _ = excess.write_all(upgrade_request(PATH).as_bytes()).await;
    let mut answer = Vec::new();
    // Dropped without an answer; the unread request may turn the close into a reset.
    let _ = timeout(STEP, excess.read_to_end(&mut answer))
        .await
        .unwrap();
    assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));

    let mut native = relay.native_stream(port).await;
    echo_round_trip(&mut native, b"native").await;

    // A slot comes back with its connection.
    drop(held.pop());
    wait_until_slot(relay.compat).await;
}

/// Waits until an upgrade is answered again.
async fn wait_until_slot(address: SocketAddr) {
    let started = Instant::now();
    loop {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _ = stream.write_all(upgrade_request(PATH).as_bytes()).await;
        if let Ok(Ok(b'H')) = timeout(STEP, stream.read_u8()).await {
            return;
        }
        assert!(started.elapsed() < STEP, "the slot never came back");
        sleep(Duration::from_millis(20)).await;
    }
}

/// A full accept queue makes Linux drop further SYNs, so a dial stays in progress.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn giving_up_during_the_dial_frees_it_at_once() {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let stalled = socket.listen(0).unwrap();
    let stalled_port = stalled.local_addr().unwrap().port();
    let _queued = TcpStream::connect(stalled.local_addr().unwrap())
        .await
        .unwrap();
    let (port, accepted) = echo().await;
    let relay = start(Setup {
        // Far beyond every wait below: only giving up the dial can free it.
        connect_timeout: Duration::from_secs(300),
        limits: RelayLimits {
            max_pending_dials: 1,
            ..RelayLimits::default()
        },
        ..setup(&[port, stalled_port])
    })
    .await;

    // Without and with a first burst of data behind the request.
    for (clean, early) in [(true, 0), (false, 0), (true, 100), (false, 100)] {
        let mut waiting = Ws::request(relay.compat, &tcp_to(stalled_port)).await;
        for _ in 0..early {
            waiting.send(&[1; 1024]).await;
        }
        sleep(Duration::from_millis(300)).await;
        let before = accepted.load(Ordering::SeqCst);
        let mut refused = Ws::request(relay.compat, &tcp_to(port)).await;
        assert_refused(&mut refused).await;
        assert_eq!(accepted.load(Ordering::SeqCst), before, "no dial slot");

        if clean {
            waiting.close().await;
            assert_refused(&mut waiting).await;
        } else {
            drop(waiting);
        }
        wait_until_served(relay.compat, port, Duration::from_secs(5)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Ends of streams
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_clean_close_delivers_the_whole_upload_while_the_target_still_sends() {
    let (listener, port) = listen().await;
    let relay = start(setup(&[port])).await;
    let upload = pattern(4 * MIB);

    // A target that reads slowly and never stops sending.
    let target = tokio::spawn(async move {
        let stream = accept(&listener).await;
        let (mut reader, mut writer) = stream.into_split();
        let sender = tokio::spawn(async move {
            let chunk = [7_u8; 4096];
            while writer.write_all(&chunk).await.is_ok() {
                sleep(Duration::from_millis(1)).await;
            }
            writer
        });
        let mut received = Vec::new();
        let mut chunk = vec![0_u8; 32 * 1024];
        let end = loop {
            match timeout(STEP, reader.read(&mut chunk)).await.unwrap() {
                Ok(0) => break Ok(()),
                Ok(read) => received.extend_from_slice(&chunk[..read]),
                Err(error) => break Err(error.kind()),
            }
            sleep(Duration::from_micros(200)).await;
        };
        sender.abort();
        (received, end)
    });

    let client = Ws::request(relay.compat, &tcp_to(port)).await;
    let (mut reader, mut writer) = client.stream.into_split();
    let downstream = tokio::spawn(async move {
        let answer = read_to_close(&mut reader).await;
        (answer, reader)
    });
    for chunk in upload.chunks(64 * 1024) {
        writer.write_all(&frame(FIN_BINARY, chunk)).await.unwrap();
    }
    writer
        .write_all(&frame(FIN_CLOSE, &1000_u16.to_be_bytes()))
        .await
        .unwrap();

    let (answer, _reader) = timeout(STEP, downstream).await.unwrap().unwrap();
    let (data, code) = answer.expect("a Close frame");
    assert_eq!(code, 1000);
    assert_eq!(&data[..2], [0, 0]);
    let (received, end) = timeout(STEP, target).await.unwrap().unwrap();
    assert_eq!(end, Ok(()), "after {} bytes", received.len());
    assert!(received == upload, "{} bytes arrived", received.len());
}

#[tokio::test]
async fn a_closed_client_gives_its_target_a_bounded_time_to_finish() {
    let (listener, port) = listen().await;
    let (echo_port, _) = echo().await;
    let relay = start(Setup {
        limits: RelayLimits {
            max_active_streams: 1,
            ..RelayLimits::default()
        },
        ..setup(&[port, echo_port])
    })
    .await;

    let mut client = Ws::request(relay.compat, &[tcp_to(port), b"last".to_vec()].concat()).await;
    let mut target = accept(&listener).await;
    client.close().await;
    let closed = Instant::now();
    let mut received = Vec::new();
    timeout(STEP, target.read_to_end(&mut received))
        .await
        .unwrap()
        .expect("a clean end");
    assert_eq!(received, b"last");
    // The target never finishes, so the stream is held for the grace time and no longer.
    sleep(Duration::from_secs(1)).await;
    let mut early = Ws::request(relay.compat, &tcp_to(echo_port)).await;
    assert_refused(&mut early).await;
    wait_until_served(relay.compat, echo_port, Duration::from_secs(10)).await;
    let held = closed.elapsed();
    assert!(held >= Duration::from_secs(4), "{held:?}");
    assert!(held < Duration::from_secs(9), "{held:?}");
}

/// Reads a target's upload until it ends: the bytes and how it ended.
async fn drain_target<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> (Vec<u8>, Result<(), io::ErrorKind>) {
    let mut received = Vec::new();
    let mut chunk = vec![0_u8; 32 * 1024];
    loop {
        match timeout(STEP, reader.read(&mut chunk)).await.unwrap() {
            Ok(0) => return (received, Ok(())),
            Ok(read) => received.extend_from_slice(&chunk[..read]),
            Err(error) => return (received, Err(error.kind())),
        }
    }
}

#[tokio::test]
async fn streams_cut_off_by_the_drain_timeout_are_reset_on_both_sides() {
    let (listener, port) = listen().await;
    let mut relay = start(Setup {
        drain_timeout: Duration::from_millis(500),
        ..setup(&[port])
    })
    .await;
    let request = [tcp_to(port), b"up".to_vec()].concat();
    let mut busy = Ws::request(relay.compat, &request).await;
    let mut busy_target = accept(&listener).await;
    let mut idle = Ws::request(relay.compat, &request).await;
    let mut idle_target = accept(&listener).await;
    for target in [&mut busy_target, &mut idle_target] {
        timeout(STEP, target.read_exact(&mut [0; 2]))
            .await
            .unwrap()
            .unwrap();
    }
    idle_target.write_all(b"down").await.unwrap();
    assert_eq!(idle.data(6).await, b"\0\0down");

    relay.stop.send(true).unwrap();
    // The upload goes on until the relay gives up on it.
    let (mut reader, mut writer) = busy.stream.split();
    let upload = async {
        let chunk = frame(FIN_BINARY, &[3; 1024]);
        while writer.write_all(&chunk).await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
    };
    let ((_, truncated), _, ()) = timeout(STEP, async {
        tokio::join!(
            drain_target(&mut busy_target),
            read_to_close(&mut reader),
            upload
        )
    })
    .await
    .unwrap();
    assert_eq!(
        truncated,
        Err(io::ErrorKind::ConnectionReset),
        "a truncated upload looked complete"
    );
    // A stream with nothing in flight: only the relay's choice makes this a reset.
    let (_, end) = drain_target(&mut idle_target).await;
    assert_eq!(end, Err(io::ErrorKind::ConnectionReset), "idle target");
    let end = timeout(STEP, idle.stream.read(&mut [0; 1])).await.unwrap();
    assert_eq!(
        end.as_ref().map_err(io::Error::kind),
        Err(io::ErrorKind::ConnectionReset),
        "idle client: {end:?}"
    );
    for server in &mut relay.servers {
        timeout(STEP, server).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn native_uploads_cut_off_by_the_drain_timeout_reset_the_target() {
    for legacy in [false, true] {
        let (listener, port) = listen().await;
        let relay = start(Setup {
            drain_timeout: Duration::from_millis(500),
            ..setup(&[port])
        })
        .await;
        let mut stream = if legacy {
            relay.connect_stream(port).await
        } else {
            relay.native_stream(port).await
        };
        stream.write_all(b"up").await.unwrap();
        stream.flush().await.unwrap();
        let mut target = accept(&listener).await;
        timeout(STEP, target.read_exact(&mut [0; 2]))
            .await
            .unwrap()
            .unwrap();

        relay.stop.send(true).unwrap();
        let upload = async {
            while stream.write_all(&[3; 1024]).await.is_ok() && stream.flush().await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        let ((_, end), ()) = timeout(STEP, async {
            tokio::join!(drain_target(&mut target), upload)
        })
        .await
        .unwrap();
        assert_eq!(end, Err(io::ErrorKind::ConnectionReset), "legacy: {legacy}");
    }
}

#[tokio::test]
async fn an_idle_connect_client_cut_off_by_the_drain_timeout_is_reset() {
    let (listener, port) = listen().await;
    let relay = start(Setup {
        drain_timeout: Duration::from_millis(500),
        ..setup(&[port])
    })
    .await;
    let mut stream = relay.connect_stream(port).await;
    let _target = accept(&listener).await;
    relay.stop.send(true).unwrap();
    let end = timeout(STEP, stream.read(&mut [0; 1])).await.unwrap();
    assert_eq!(
        end.as_ref().map_err(io::Error::kind),
        Err(io::ErrorKind::ConnectionReset),
        "{end:?}"
    );
}

/// Waits until the peer's kernel has acknowledged every byte written so far, so that
/// closing the socket cannot discard any of them on this side.
#[cfg(target_os = "linux")]
async fn acknowledged(stream: &TcpStream) {
    use std::os::fd::AsRawFd;

    let started = Instant::now();
    loop {
        let mut unacknowledged: libc::c_int = 0;
        // SAFETY: the descriptor is open, and `TIOCOUTQ` (`SIOCOUTQ`) writes one `int`.
        let result =
            unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &raw mut unacknowledged) };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        if unacknowledged == 0 {
            return;
        }
        assert!(
            started.elapsed() < STEP,
            "{unacknowledged} bytes never left"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

/// A target that the relay can buffer only little for: what it does not read stays in the
/// relay's sockets. Loopback's segment size would otherwise let megabytes through.
#[cfg(target_os = "linux")]
fn narrow_listen() -> (TcpListener, u16) {
    use std::os::fd::AsRawFd;

    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    let segment: libc::c_int = 1000;
    // SAFETY: the descriptor is open, and `segment` is an `int` of the size passed.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&raw const segment).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Xray closes its socket right after its Close, without waiting for the answer. The
/// control, without that Close, shows that the same hang-up otherwise resets the target.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_that_hangs_up_after_its_close_still_delivers_the_upload() {
    const LENGTH: usize = 655_360;
    /// What the target leaves unread until the client is gone: more than the relay can
    /// pass on to it, and no more than the relay's kernel can hold.
    const HELD: usize = 160 * 1024;
    let (listener, port) = narrow_listen();
    let relay = start(Setup {
        // The default cap of `net.core.rmem_max`, so every Linux host behaves alike.
        compat_receive_buffer: Some(212_992),
        ..setup(&[port])
    })
    .await;
    let upload = pattern(LENGTH);
    for close in [true, true, true, false] {
        let (hung_up, gone) = oneshot::channel::<()>();
        let mut client = Ws::request(relay.compat, &tcp_to(port)).await;
        let target = accept(&listener).await;
        let (mut reader, mut writer) = target.into_split();
        let sender = tokio::spawn(async move {
            let chunk = [7_u8; 4096];
            loop {
                if let Err(error) = writer.write_all(&chunk).await {
                    break error.kind();
                }
                sleep(Duration::from_millis(1)).await;
            }
        });
        // Stops reading near the end, so that the rest of the upload, and the Close
        // behind it, wait in the relay.
        let target = tokio::spawn(async move {
            let mut received = vec![0; LENGTH - HELD];
            // In the control round the reset may already arrive here.
            let head = timeout(STEP, reader.read_exact(&mut received))
                .await
                .unwrap();
            gone.await.unwrap();
            sleep(Duration::from_millis(200)).await;
            let end = match head {
                Ok(_) => {
                    let (rest, end) = drain_target(&mut reader).await;
                    received.extend(rest);
                    end
                }
                Err(error) => Err(error.kind()),
            };
            (received, end, reader)
        });

        assert_eq!(&client.frame().await.1[..2], [0, 0]);
        for chunk in upload.chunks(64 * 1024) {
            client.send(chunk).await;
        }
        if close {
            client.close().await;
        }
        acknowledged(&client.stream).await;
        drop(client);
        hung_up.send(()).unwrap();

        let (received, end, _reader) = timeout(STEP, target).await.unwrap().unwrap();
        if close {
            assert_eq!(end, Ok(()), "after {} bytes", received.len());
            assert!(received == upload, "{} bytes arrived", received.len());
            // Still writable, so no reset was hiding behind the end of the stream.
            assert!(!sender.is_finished(), "the target was reset");
            sender.abort();
        } else {
            // Whichever half of the target looks first takes the error.
            let sent = timeout(STEP, sender).await.unwrap().unwrap();
            assert!(
                end == Err(io::ErrorKind::ConnectionReset)
                    || sent == io::ErrorKind::ConnectionReset,
                "no reset: {end:?}, {sent:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// The relay's own Close
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn an_unanswered_close_holds_its_stream_for_a_bounded_time() {
    const GRACE: Duration = Duration::from_secs(2);
    let (listener, port) = listen().await;
    let (echo_port, _) = echo().await;
    let relay = start(Setup {
        peer_close_timeout: Some(GRACE),
        limits: RelayLimits {
            max_active_streams: 1,
            ..RelayLimits::default()
        },
        ..setup(&[port, echo_port])
    })
    .await;

    // A client that stays silent, and one that goes on sending.
    for keeps_sending in [false, true] {
        let mut client = Ws::request(relay.compat, &tcp_to(port)).await;
        let mut target = accept(&listener).await;
        target.write_all(b"all").await.unwrap();
        target.shutdown().await.unwrap();
        assert_eq!(client.closing().await, (b"\0\0all".to_vec(), 1000));
        let closed = Instant::now();
        let mut early = Ws::request(relay.compat, &tcp_to(echo_port)).await;
        assert_refused(&mut early).await;

        let (mut reader, mut writer) = client.stream.split();
        let sending = async {
            while keeps_sending && writer.write_all(&frame(FIN_BINARY, b"more")).await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        };
        let ((_, end), ()) = timeout(STEP, async {
            tokio::join!(drain_target(&mut target), sending)
        })
        .await
        .unwrap();
        // The client never said that its upload was complete.
        assert_eq!(end, Err(io::ErrorKind::ConnectionReset), "{keeps_sending}");
        let held = closed.elapsed();
        assert!(held >= GRACE - Duration::from_millis(500), "{held:?}");
        assert!(held < GRACE + Duration::from_secs(3), "{held:?}");
        if !keeps_sending {
            // Its download was complete, so it is not reset.
            let end = timeout(STEP, reader.read(&mut [0; 1])).await.unwrap();
            assert!(matches!(end, Ok(0)), "{end:?}");
        }
        wait_until_served(relay.compat, echo_port, Duration::from_secs(5)).await;
    }
}

#[derive(Clone, Copy, Debug)]
enum Abrupt {
    DropTcp,
    GoingAway,
    Unmasked,
}

#[tokio::test]
async fn any_other_end_resets_the_target() {
    let (listener, port) = listen().await;
    let relay = start(setup(&[port])).await;
    for end in [Abrupt::DropTcp, Abrupt::GoingAway, Abrupt::Unmasked] {
        let mut client = Ws::request(relay.compat, &[tcp_to(port), b"up".to_vec()].concat()).await;
        let mut target = accept(&listener).await;
        let mut upload = [0_u8; 2];
        timeout(STEP, target.read_exact(&mut upload))
            .await
            .unwrap()
            .unwrap();
        target.write_all(b"down").await.unwrap();
        assert_eq!(client.data(6).await, b"\0\0down");

        // Kept open until the target has seen the reset, except where dropping is the point.
        let client = match end {
            Abrupt::DropTcp => {
                drop(client);
                None
            }
            Abrupt::GoingAway => {
                client.send_frame(FIN_CLOSE, &1001_u16.to_be_bytes()).await;
                Some(client)
            }
            Abrupt::Unmasked => {
                client
                    .stream
                    .write_all(&[FIN_BINARY, 1, b'x'])
                    .await
                    .unwrap();
                Some(client)
            }
        };
        let read = timeout(STEP, target.read(&mut upload)).await.unwrap();
        assert_eq!(
            read.as_ref().map_err(io::Error::kind),
            Err(io::ErrorKind::ConnectionReset),
            "{end:?}: {read:?}"
        );
        drop(client);
    }
}

#[tokio::test]
async fn a_reset_target_is_never_reported_as_a_clean_close() {
    let (listener, port) = listen().await;
    let relay = start(setup(&[port])).await;
    let mut client = Ws::request(relay.compat, &tcp_to(port)).await;
    let mut target = accept(&listener).await;
    let (reset, asked) = oneshot::channel::<()>();
    let target = tokio::spawn(async move {
        target.write_all(b"partial").await.unwrap();
        asked.await.unwrap();
        target.set_zero_linger().unwrap();
    });
    assert_eq!(client.data(9).await, b"\0\0partial");
    reset.send(()).unwrap();
    target.await.unwrap();
    // Not Close 1000, and not a plain end of stream either.
    let end = timeout(STEP, read_to_close(&mut client.stream))
        .await
        .unwrap();
    assert_eq!(
        end.as_ref().map_err(io::Error::kind),
        Err(io::ErrorKind::ConnectionReset),
        "truncation looked complete: {end:?}"
    );
}

#[tokio::test]
async fn a_silent_target_still_gets_the_response_header() {
    let (listener, port) = listen().await;
    let relay = start(setup(&[port])).await;
    let mut client = Ws::request(relay.compat, &tcp_to(port)).await;
    let mut target = accept(&listener).await;
    target.shutdown().await.unwrap();
    assert_eq!(client.frame().await, (FIN_BINARY, vec![0, 0]));
    assert_eq!(client.frame().await, (FIN_CLOSE, vec![0x03, 0xe8]));
    client.close().await;
    let mut rest = Vec::new();
    timeout(STEP, target.read_to_end(&mut rest))
        .await
        .unwrap()
        .expect("a clean end");
    assert!(rest.is_empty());
    // And then the connection itself ends.
    let end = timeout(STEP, client.stream.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(matches!(end, Ok(0)), "{end:?}");
}

// ---------------------------------------------------------------------------------------
// DNS and other datagrams
// ---------------------------------------------------------------------------------------

/// Answers every query with its own bytes, marked as a response.
async fn mock_dns() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = queries.clone();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 1500];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::SeqCst);
            buffer[2] |= 0x80;
            let _ = socket.send_to(&buffer[..length], peer).await;
        }
    });
    (address, queries)
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    query
}

fn length_prefixed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes()[..], message].concat()
}

#[tokio::test]
async fn udp_port_53_goes_to_the_relay_resolver() {
    let (upstream, queries) = mock_dns().await;
    let relay = start(Setup {
        dns_upstream: Some(upstream),
        ..setup(&[443])
    })
    .await;
    // The requested address is ignored: nothing listens on it.
    let header = vless(UUID, UDP, &Addr::V4([192, 0, 2, 1]), 53);
    let mut client = Ws::request(
        relay.compat,
        &[header, length_prefixed(&dns_query(1))].concat(),
    )
    .await;
    let mut answer = dns_query(1);
    answer[2] |= 0x80;
    let expected = [vec![0, 0], length_prefixed(&answer)].concat();
    assert_eq!(client.frame().await, (FIN_BINARY, expected));

    // Later queries, with Pings between them, and no second response header.
    for id in 2..50_u16 {
        client.send_frame(FIN_PING, b"between").await;
        client.send(&length_prefixed(&dns_query(id))).await;
    }
    let mut data = Vec::new();
    let mut pongs = 0;
    let response_bytes = 48 * length_prefixed(&answer).len();
    while data.len() < response_bytes || pongs == 0 {
        match client.frame().await {
            (FIN_BINARY, payload) => data.extend(payload),
            (FIN_PONG, payload) => {
                assert_eq!(payload, b"between");
                pongs += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    let mut ids: Vec<_> = data
        .chunks(length_prefixed(&answer).len())
        .map(|response| u16::from_be_bytes([response[2], response[3]]))
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, (2..50).collect::<Vec<_>>());
    assert_eq!(queries.load(Ordering::SeqCst), 49);
    client.close().await;
    // A Pong may still be on its way.
    let (data, code) = client.closing().await;
    assert_eq!((data.len(), code), (0, 1000));
}

// The request header and the first payload arrive in one message cut into tiny fragments.
#[tokio::test]
async fn a_request_fragmented_into_tiny_pieces_is_one_exact_transfer() {
    let (port, accepted) = echo().await;
    let relay = start(setup(&[port])).await;
    let mut client = Ws::open(relay.compat).await;

    let payload = pattern(300);
    let message = [tcp_to(port), payload.clone()].concat();
    let mut rest = message.as_slice();
    let mut sizes = [1, 2, 3].into_iter().cycle();
    // A binary message starts with opcode 2 and goes on in continuation frames.
    let mut opcode = 0x02;
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(sizes.next().unwrap().min(rest.len()));
        let fin = if after.is_empty() { 0x80 } else { 0 };
        client.send_frame(fin | opcode, piece).await;
        opcode = 0;
        rest = after;
    }

    let expected = [vec![0, 0], payload].concat();
    assert_eq!(client.data(expected.len()).await, expected);
    client.close().await;
    let (data, code) = client.closing().await;
    assert_eq!((data.len(), code), (0, 1000));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_dns_length_prefix_split_across_frames_keeps_both_queries_whole() {
    let (upstream, queries) = mock_dns().await;
    let relay = start(Setup {
        dns_upstream: Some(upstream),
        ..setup(&[443])
    })
    .await;
    let header = vless(UUID, UDP, &Addr::V4([192, 0, 2, 1]), 53);
    let first = length_prefixed(&dns_query(0x1111));
    let second = length_prefixed(&dns_query(0x2222));
    let mut client = Ws::request(relay.compat, &[&header, &first[..1]].concat()).await;
    client.send(&[&first[1..], &second].concat()).await;

    // Two answers of the queries' size, after the response header, in either order.
    let data = client.data(2 + first.len() + second.len()).await;
    assert_eq!(data[..2], [0, 0]);
    assert_eq!(data.len(), 2 + first.len() + second.len());
    let mut answers: Vec<_> = data[2..].chunks(first.len()).map(<[u8]>::to_vec).collect();
    answers.sort_by_key(|answer| [answer[2], answer[3]]);
    let expected = [0x1111, 0x2222].map(|id| {
        let mut answer = dns_query(id);
        answer[2] |= 0x80;
        length_prefixed(&answer)
    });
    assert_eq!(answers, expected);
    assert_eq!(queries.load(Ordering::SeqCst), 2);

    client.close().await;
    let (data, code) = client.closing().await;
    assert_eq!((data.len(), code), (0, 1000));
}

#[tokio::test]
async fn a_client_removed_from_the_clients_file_is_refused_after_a_restart() {
    const BOB_TEXT: &str = "0f9e8d7c-6b5a-4938-8716-05f4e3d2c1b0";
    const BOB: [u8; 16] = [
        0x0f, 0x9e, 0x8d, 0x7c, 0x6b, 0x5a, 0x49, 0x38, 0x87, 0x16, 0x05, 0xf4, 0xe3, 0xd2, 0xc1,
        0xb0,
    ];
    const CAROL_TEXT: &str = "2a3b4c5d-6e7f-4890-9abc-def012345678";
    const CAROL: [u8; 16] = [
        0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x48, 0x90, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56,
        0x78,
    ];
    let directory = tempfile::tempdir().unwrap();
    let clients = directory.path().join("compat-clients.toml");
    let entry = |id: &str, uuid: &str| format!("[[clients]]\nid = \"{id}\"\nuuid = \"{uuid}\"\n");
    let load = |document: String| {
        std::fs::write(&clients, document).unwrap();
        Some(CompatCredentials::load(&clients).unwrap())
    };
    let (port, accepted) = echo().await;
    let (forbidden, forbidden_port) = untouched();
    let from_bob = |port| [vless(BOB, TCP, &LOOPBACK, port), b"bob".to_vec()].concat();
    let from_carol = |port| [vless(CAROL, TCP, &LOOPBACK, port), b"carol".to_vec()].concat();

    let relay = start(Setup {
        credentials: load(
            entry("alice", UUID_TEXT) + &entry("bob", BOB_TEXT) + &entry("carol", CAROL_TEXT),
        ),
        ..setup(&[port, forbidden_port])
    })
    .await;
    // All three are open at once, and each gets its own bytes back.
    let mut alice = Ws::request(relay.compat, &[tcp_to(port), b"alice".to_vec()].concat()).await;
    let mut bob = Ws::request(relay.compat, &from_bob(port)).await;
    let mut carol = Ws::request(relay.compat, &from_carol(port)).await;
    assert_eq!(bob.data(5).await, b"\0\0bob");
    assert_eq!(carol.data(7).await, b"\0\0carol");
    assert_eq!(alice.data(7).await, b"\0\0alice");
    alice.send(b"again").await;
    bob.send(b"more").await;
    carol.send(b"keep").await;
    assert_eq!(alice.data(5).await, b"again");
    assert_eq!(bob.data(4).await, b"more");
    assert_eq!(carol.data(4).await, b"keep");
    for client in [&mut alice, &mut bob, &mut carol] {
        client.close().await;
        let (data, code) = client.closing().await;
        assert_eq!((data.len(), code), (0, 1000));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    drop(relay);

    // After restart with Bob removed, Alice and Carol still transfer simultaneously while
    // Bob is refused without touching the target.
    let relay = start(Setup {
        credentials: load(entry("alice", UUID_TEXT) + &entry("carol", CAROL_TEXT)),
        ..setup(&[port, forbidden_port])
    })
    .await;
    let mut alice = Ws::request(relay.compat, &[tcp_to(port), b"a2".to_vec()].concat()).await;
    let mut carol = Ws::request(relay.compat, &from_carol(port)).await;
    assert_eq!(carol.data(7).await, b"\0\0carol");
    assert_eq!(alice.data(4).await, b"\0\0a2");
    alice.send(b"post-a").await;
    carol.send(b"post-c").await;
    assert_eq!(carol.data(6).await, b"post-c");
    assert_eq!(alice.data(6).await, b"post-a");
    for client in [&mut alice, &mut carol] {
        client.close().await;
        let (data, code) = client.closing().await;
        assert_eq!((data.len(), code), (0, 1000));
    }
    let mut bob = Ws::request(relay.compat, &from_bob(forbidden_port)).await;
    assert_refused(&mut bob).await;
    assert_untouched(&forbidden);
    assert_eq!(accepted.load(Ordering::SeqCst), 5);
}

/// Answers every query with `length` bytes: truncated over UDP, so that the relay fetches
/// the whole answer over TCP. Not every loopback interface carries large datagrams.
async fn large_dns(length: usize) -> SocketAddr {
    let (udp, tcp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (udp, tcp);
        }
    };
    let address = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        while let Ok((received, peer)) = udp.recv_from(&mut buffer).await {
            buffer[2] |= 0x82;
            let _ = udp.send_to(&buffer[..received], peer).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut query).await.unwrap();
                query[2] |= 0x80;
                query.resize(length, 0);
                stream.write_all(&length_prefixed(&query)).await.unwrap();
            });
        }
    });
    address
}

/// The relay's writer blocks in a task of its own while its reader takes Pings. The
/// reader must not take over the writer's wakeup.
#[tokio::test]
async fn pings_never_stall_dns_answers_that_wait_for_the_client() {
    /// Below the relay's limit of queries in flight, so that it goes on reading.
    const QUERIES: u16 = 12;
    const PADDED: usize = 4000;
    let address = large_dns(PADDED).await;
    let relay = start(Setup {
        dns_upstream: Some(address),
        compat_send_buffer: Some(4096),
        ..setup(&[443])
    })
    .await;

    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut client = Ws::upgrade(socket.connect(relay.compat).await.unwrap()).await;
    client.send(&vless(UUID, UDP, &LOOPBACK, 53)).await;
    for id in 0..QUERIES {
        client.send(&length_prefixed(&dns_query(id))).await;
    }
    // Far more than the kernel buffers hold: the writer is now waiting for the client.
    sleep(Duration::from_millis(300)).await;
    for ping in 0..20_u8 {
        client.send_frame(FIN_PING, &[ping; 100]).await;
        sleep(Duration::from_millis(5)).await;
    }
    sleep(Duration::from_millis(100)).await;

    let expected = 2 + usize::from(QUERIES) * (2 + PADDED);
    let mut data = Vec::new();
    let mut last_pong = None;
    // Well inside the relay's own write timeout, which would end the stream.
    timeout(Duration::from_secs(5), async {
        while data.len() < expected || last_pong != Some(19) {
            match read_frame(&mut client.stream).await.unwrap() {
                (FIN_BINARY, payload) => data.extend(payload),
                (FIN_PONG, payload) => last_pong = Some(payload[0]),
                other => panic!("{other:?}"),
            }
        }
    })
    .await
    .expect("the answers stalled");
    assert_eq!(&data[..2], [0, 0]);
    let mut ids: Vec<_> = data[2..]
        .chunks(2 + PADDED)
        .map(|response| u16::from_be_bytes([response[2], response[3]]))
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..QUERIES).collect::<Vec<_>>());
    client.close().await;
    assert_eq!(client.closing().await, (Vec::new(), 1000));
}

#[tokio::test]
async fn other_udp_and_mux_are_refused() {
    let (port, accepted) = echo().await;
    let datagrams = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let udp_port = datagrams.local_addr().unwrap().port();
    let relay = start(setup(&[port, udp_port, 443])).await;
    for request in [
        vless(UUID, UDP, &LOOPBACK, 443),
        vless(UUID, UDP, &LOOPBACK, udp_port),
        vless(UUID, UDP, &LOOPBACK, port),
        vless(UUID, MUX, &LOOPBACK, 0),
    ] {
        let request = [request, length_prefixed(&dns_query(1))].concat();
        assert_refused(&mut Ws::request(relay.compat, &request).await).await;
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    let received = timeout(Duration::from_millis(100), datagrams.recv(&mut [0; 64])).await;
    assert!(received.is_err(), "a datagram was relayed");
}

// ---------------------------------------------------------------------------------------
// Control frames under load, shutdown, configuration
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn pings_never_stall_a_busy_download() {
    const LENGTH: usize = 32 * MIB;
    let (listener, port) = listen().await;
    let relay = start(setup(&[port])).await;
    let download = pattern(LENGTH);
    let served = download.clone();
    let target = tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        stream.write_all(&served).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
    });

    let client = Ws::request(relay.compat, &tcp_to(port)).await;
    let (mut reader, mut writer) = client.stream.into_split();
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let pinger = tokio::spawn(async move {
        while !stop.load(Ordering::SeqCst) {
            writer.write_all(&frame(FIN_PING, &[9; 125])).await.unwrap();
            sleep(Duration::from_micros(100)).await;
        }
        writer
    });

    let mut data = Vec::with_capacity(LENGTH + 2);
    let mut pongs = 0;
    let mut frames = 0;
    let code = timeout(STEP * 2, async {
        loop {
            let (first, payload) = read_frame(&mut reader).await.unwrap();
            match first {
                FIN_BINARY => data.extend_from_slice(&payload),
                FIN_PONG => {
                    assert_eq!(payload, [9; 125]);
                    pongs += 1;
                }
                FIN_CLOSE => break u16::from_be_bytes([payload[0], payload[1]]),
                other => panic!("unexpected frame {other:#x}"),
            }
            frames += 1;
            // Falling behind now and then keeps the relay's writer blocked while Pings
            // arrive.
            if frames % 64 == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        }
    })
    .await
    .expect("the download stalled");
    done.store(true, Ordering::SeqCst);
    let mut writer = pinger.await.unwrap();
    writer
        .write_all(&frame(FIN_CLOSE, &1000_u16.to_be_bytes()))
        .await
        .unwrap();

    assert_eq!(code, 1000);
    assert_eq!(&data[..2], [0, 0]);
    assert!(data[2..] == download, "{} bytes arrived", data.len() - 2);
    assert!(pongs > 0);
    timeout(STEP, target).await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_drops_unauthenticated_clients_and_drains_the_rest() {
    let (port, _) = echo().await;
    let mut relay = start(setup(&[port])).await;
    let mut idle = Ws::open(relay.compat).await;
    let mut held = Ws::request(relay.compat, &[tcp_to(port), b"a".to_vec()].concat()).await;
    assert_eq!(held.data(3).await, b"\0\0a");

    relay.stop.send(true).unwrap();
    let stopped = Instant::now();
    let end = timeout(STEP, idle.stream.read(&mut [0; 1])).await.unwrap();
    assert!(matches!(end, Ok(0)), "{end:?}");
    assert!(stopped.elapsed() < Duration::from_secs(3));

    held.send(b"during the drain").await;
    assert_eq!(held.data(16).await, b"during the drain");
    held.close().await;
    assert_eq!(held.closing().await, (Vec::new(), 1000));
    for server in &mut relay.servers {
        timeout(STEP, server).await.unwrap().unwrap().unwrap();
    }
}

#[test]
fn the_compat_path_must_be_its_own() {
    let relay = || {
        let policy = Policy::new([443].into_iter().collect(), false, STEP).unwrap();
        Arc::new(
            RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy)
                .with_path(PATH)
                .unwrap(),
        )
    };
    let credentials = || CompatCredentials::single(UUID_TEXT).unwrap();
    for bad in [PATH, "relative", "/with?query", "/with space", ""] {
        let Err(error) = CompatRelayConfig::new(relay(), bad, credentials()) else {
            panic!("{bad:?} was accepted");
        };
        assert!(!format!("{error:#}").contains("8f2c41d9"), "{error:#}");
    }
    assert!(CompatRelayConfig::new(relay(), "/another", credentials()).is_ok());
}
