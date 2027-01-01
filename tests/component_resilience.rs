use std::{
    future::poll_fn,
    net::SocketAddr,
    sync::atomic::AtomicU8,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use qiankui::{
    Target, TransportError,
    auth::Token,
    bootstrap::{BootstrapOptions, BootstrapResolver},
    dns::{DnsOptions, DnsServer},
    health::{HealthMonitor, HealthOptions, HealthPhase, Heartbeat},
    limits::RelayLimits,
    policy::Policy,
    protocol::{Command, StreamStatus, read_dns_frame, read_preamble, write_dns_frame},
    relay::{self, RelayConfig},
    routing::{Router, RoutingTable},
    selector::{GroupFailurePolicy, HealthState, RelayGroup, SelectorPolicy},
    transport::{
        BoxedStream, CaMode, Carrier, H2StreamOptions, H2StreamTransport, H2TunnelStream,
        MIN_WINDOW, OpenContext, SessionInfo, StreamOpener,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    runtime::Handle,
    sync::{Barrier, Semaphore, mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{advance, pause, resume, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::ring, pki_types::PrivatePkcs8KeyDer},
};

const TOKEN: &str = "component-resilience-token-0123456789";
const COOLDOWN: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(5);

fn selector_policy() -> SelectorPolicy {
    SelectorPolicy {
        suspect_threshold: 1,
        open_threshold: 3,
        base_cooldown: COOLDOWN,
        max_cooldown: COOLDOWN * 4,
        jitter_percent: 0,
        min_state_hold: Duration::ZERO,
        half_open_probes: 1,
        recovery_successes: 2,
    }
}

fn context() -> OpenContext {
    OpenContext::with_timeout(WAIT)
}

fn target() -> Target {
    Target::parse_authority("127.0.0.1:8080").unwrap()
}

fn group<C>(members: Vec<(&str, C)>, failure: GroupFailurePolicy) -> RelayGroup<C> {
    RelayGroup::new(
        "resilience",
        members
            .into_iter()
            .map(|(name, opener)| (name.to_owned(), opener))
            .collect(),
        selector_policy(),
        failure,
    )
    .unwrap()
}

/// A TLS acceptor for `h2` on `127.0.0.1` and the CA file that verifies it.
fn h2_tls() -> (TlsAcceptor, tempfile::NamedTempFile) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let ca = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca.path(), cert.cert.pem()).unwrap();
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    (TlsAcceptor::from(Arc::new(config)), ca)
}

struct Relay {
    addr: SocketAddr,
    ca: tempfile::NamedTempFile,
    requests: Arc<AtomicUsize>,
    tcp_connections: Arc<AtomicUsize>,
    stop_backend: watch::Sender<bool>,
    refused: mpsc::UnboundedReceiver<TcpStream>,
    task: JoinHandle<()>,
}

impl Relay {
    async fn start(status: u16, marker: u8) -> Self {
        let (acceptor, ca) = h2_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let tcp_connections = Arc::new(AtomicUsize::new(0));
        let (stop_backend, stopped) = watch::channel(false);
        let (refuse, refused) = mpsc::unbounded_channel();
        let seen = requests.clone();
        let accepted = tcp_connections.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    result = connections.join_next(), if !connections.is_empty() => {
                        result.unwrap().unwrap();
                    }
                    result = listener.accept() => {
                        let (tcp, _) = result.unwrap();
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let mut stopped = stopped.clone();
                        if *stopped.borrow_and_update() {
                            let _ = refuse.send(tcp);
                            continue;
                        }
                        let acceptor = acceptor.clone();
                        let seen = seen.clone();
                        connections.spawn(async move {
                            tokio::select! {
                                _ = stopped.changed() => {}
                                () = serve_h2(tcp, acceptor, seen, status, marker) => {}
                            }
                        });
                    }
                }
            }
        });
        Self {
            addr,
            ca,
            requests,
            tcp_connections,
            stop_backend,
            refused,
            task,
        }
    }

    fn transport(&self, streams: usize) -> H2StreamTransport {
        self.transport_trusting(streams, &self.ca)
    }

    fn transport_trusting(
        &self,
        streams: usize,
        ca: &tempfile::NamedTempFile,
    ) -> H2StreamTransport {
        transport(self.addr, streams, ca)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn connections(&self) -> usize {
        self.tcp_connections.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn transport(addr: SocketAddr, streams: usize, ca: &tempfile::NamedTempFile) -> H2StreamTransport {
    H2StreamTransport::from_options(H2StreamOptions {
        max_connections: 1,
        max_concurrent_streams: streams,
        initial_stream_window: MIN_WINDOW,
        initial_connection_window: MIN_WINDOW,
        ca_path: Some(ca.path().to_owned()),
        ca_mode: Some(CaMode::CustomOnly),
        connect_timeout: WAIT,
        ping_interval: COOLDOWN * 10,
        ..H2StreamOptions::new(format!("https://{addr}"), Token::parse(TOKEN).unwrap())
    })
    .unwrap()
}

async fn serve_h2(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    seen: Arc<AtomicUsize>,
    status: u16,
    marker: u8,
) {
    let Ok(tls) = acceptor.accept(tcp).await else {
        return;
    };
    let Ok(mut server) = h2::server::Builder::new()
        .initial_window_size(MIN_WINDOW)
        .initial_connection_window_size(MIN_WINDOW)
        .max_concurrent_streams(4)
        .handshake::<_, Bytes>(tls)
        .await
    else {
        return;
    };
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            result = streams.join_next(), if !streams.is_empty() => {
                result.unwrap().unwrap();
            }
            request = server.accept() => {
                let Some(Ok((request, mut respond))) = request else {
                    return;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                let response = http::Response::builder().status(status).body(()).unwrap();
                let Ok(send) = respond.send_response(response, status != 200) else {
                    continue;
                };
                if status != 200 {
                    continue;
                }
                streams.spawn(async move {
                    let mut stream = H2TunnelStream::new(send, request.into_body());
                    match read_preamble(&mut stream).await {
                        Ok(Command::Ping(nonce)) => {
                            let _ = stream.write_all(&[StreamStatus::Ok.as_u8()]).await;
                            let _ = stream.write_all(&nonce).await;
                            let _ = stream.shutdown().await;
                        }
                        Ok(Command::Tcp(_) | Command::Dns) => {
                            if stream.write_all(&[StreamStatus::Ok.as_u8(), marker]).await.is_ok() {
                                // Keep the response open until the caller drops its stream.
                                let _ = stream.read_u8().await;
                            }
                        }
                        Err(_) => {}
                    }
                });
            }
        }
    }
}

async fn jump(duration: Duration) {
    pause();
    advance(duration).await;
    resume();
}

#[tokio::test]
async fn c12_live_h2_502_opens_the_breaker_and_failed_probe_doubles_cooldown() {
    let primary = Relay::start(502, 0).await;
    let backup = Relay::start(200, 2).await;
    let group = group(
        vec![
            ("primary", Carrier::from(primary.transport(1))),
            ("backup", Carrier::from(backup.transport(1))),
        ],
        GroupFailurePolicy::Reject,
    );
    let open = || async {
        let mut stream = group.open_tcp(target(), &context()).await.unwrap();
        assert_eq!(timeout(WAIT, stream.read_u8()).await.unwrap().unwrap(), 2);
    };
    for _ in 0..3 {
        open().await;
    }
    assert_eq!(primary.connections(), 1);
    assert_eq!(primary.requests(), 3);
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    open().await;
    assert_eq!(primary.requests(), 3);
    jump(COOLDOWN).await;
    open().await;
    assert_eq!(primary.requests(), 4);
    assert_eq!(primary.connections(), 1);
    assert_eq!(group.member_health()[0].openings, 2);
    jump(COOLDOWN).await;
    open().await;
    assert_eq!(
        primary.requests(),
        4,
        "second cooldown must exceed the first"
    );
    jump(COOLDOWN).await;
    open().await;
    assert_eq!(primary.requests(), 5);
    assert_eq!(group.member_health()[0].openings, 3);
    assert_eq!(backup.requests(), 7);
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Outcome {
    Fail,
    Succeed,
    Wait,
}

#[derive(Clone)]
struct Controlled {
    calls: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    outcome: Arc<AtomicU8>,
    entered: mpsc::UnboundedSender<()>,
    release: Arc<Semaphore>,
}

impl Controlled {
    fn new(outcome: Outcome) -> (Self, mpsc::UnboundedReceiver<()>) {
        let (entered, events) = mpsc::unbounded_channel();
        (
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                active: Arc::new(AtomicUsize::new(0)),
                outcome: Arc::new(AtomicU8::new(outcome as u8)),
                entered,
                release: Arc::new(Semaphore::new(0)),
            },
            events,
        )
    }

    fn set(&self, outcome: Outcome) {
        self.outcome.store(outcome as u8, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

struct Active<'a>(&'a AtomicUsize);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl StreamOpener for Controlled {
    async fn open_tcp(
        &self,
        _target: Target,
        _ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        self.active.fetch_add(1, Ordering::SeqCst);
        let _active = Active(&self.active);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self.outcome.load(Ordering::SeqCst);
        let _ = self.entered.send(());
        if outcome == Outcome::Fail as u8 {
            return Err(TransportError::RelayConnectFailed(
                "controlled failure".into(),
            ));
        }
        if outcome == Outcome::Wait as u8 {
            self.release.acquire().await.unwrap().forget();
        }
        Ok(Box::new(tokio::io::duplex(16).0))
    }
}

async fn event<T>(events: &mut mpsc::UnboundedReceiver<T>) -> T {
    timeout(WAIT, events.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn c11_backup_takes_all_requests_and_open_primary_receives_no_calls() {
    pause();
    let (primary, _) = Controlled::new(Outcome::Fail);
    let (backup, _) = Controlled::new(Outcome::Succeed);
    let group = group(
        vec![("primary", primary.clone()), ("backup", backup.clone())],
        GroupFailurePolicy::Reject,
    );
    for request in 1..=12 {
        group.open_tcp(target(), &context()).await.unwrap();
        assert_eq!(primary.calls(), request.min(3));
        assert_eq!(backup.calls(), request);
    }
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    assert_eq!(group.member_health()[0].openings, 1);
}

#[tokio::test]
async fn c13_only_one_concurrent_probe_and_two_successes_restore_primary() {
    pause();
    let (primary, mut primary_events) = Controlled::new(Outcome::Fail);
    let (backup, mut backup_events) = Controlled::new(Outcome::Succeed);
    let group = Arc::new(group(
        vec![("primary", primary.clone()), ("backup", backup.clone())],
        GroupFailurePolicy::Reject,
    ));
    for _ in 0..3 {
        group.open_tcp(target(), &context()).await.unwrap();
        event(&mut primary_events).await;
        event(&mut backup_events).await;
    }

    primary.set(Outcome::Wait);
    advance(COOLDOWN).await;
    let start = Arc::new(Barrier::new(65));
    let mut opens = JoinSet::new();
    for _ in 0..64 {
        let (group, start) = (group.clone(), start.clone());
        opens.spawn(async move {
            start.wait().await;
            group.open_tcp(target(), &context()).await.unwrap();
        });
    }
    start.wait().await;
    event(&mut primary_events).await;
    for _ in 0..63 {
        event(&mut backup_events).await;
    }
    assert_eq!(primary.calls(), 4);
    assert_eq!(backup.calls(), 66);
    assert_eq!(group.health("primary"), Some(HealthState::HalfOpen));
    primary.release.add_permits(1);
    while let Some(result) = opens.join_next().await {
        result.unwrap();
    }
    assert_eq!(group.health("primary"), Some(HealthState::HalfOpen));
    primary.set(Outcome::Succeed);
    group.open_tcp(target(), &context()).await.unwrap();
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));
    assert_eq!(primary.calls(), 5);
    assert_eq!(backup.calls(), 66);
}

#[tokio::test]
async fn c14_h2_pool_saturation_spills_to_backup_without_opening_breaker() {
    let primary = Relay::start(200, 1).await;
    let backup = Relay::start(200, 2).await;
    let primary_transport = primary.transport(1);
    let group = group(
        vec![
            ("primary", Carrier::from(primary_transport.clone())),
            ("backup", Carrier::from(backup.transport(1))),
        ],
        GroupFailurePolicy::Reject,
    );
    let mut held = group.open_tcp(target(), &context()).await.unwrap();
    assert_eq!(timeout(WAIT, held.read_u8()).await.unwrap().unwrap(), 1);
    assert_eq!(primary_transport.sessions().await[0].active_streams, 1);
    for _ in 0..3 {
        let ctx = OpenContext {
            pool_wait: Some(Duration::ZERO),
            ..context()
        };
        let mut spilled = group.open_tcp(target(), &ctx).await.unwrap();
        assert_eq!(timeout(WAIT, spilled.read_u8()).await.unwrap().unwrap(), 2);
    }
    assert_eq!(primary.requests(), 1);
    assert_eq!(backup.requests(), 3);
    let health = &group.member_health()[0];
    assert_eq!(health.state, HealthState::Healthy);
    assert_eq!(health.openings, 0);
    drop(held);
    assert_eq!(primary_transport.sessions().await[0].active_streams, 0);
}

async fn assert_no_direct_connections(listener: &TcpListener) {
    poll_fn(|cx| {
        assert!(
            listener.poll_accept(cx).is_pending(),
            "target accepted a direct connection"
        );
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn c15_strict_group_rejects_all_tcp_and_dns_without_using_other_paths() {
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse_authority(&direct.local_addr().unwrap().to_string()).unwrap();
    let down = Relay::start(502, 0).await;
    let healthy = Relay::start(200, 1).await;
    let strict = Arc::new(group(
        vec![("down", Carrier::from(down.transport(1)))],
        GroupFailurePolicy::Reject,
    ));
    let other = group(
        vec![("healthy", Carrier::from(healthy.transport(1)))],
        GroupFailurePolicy::Reject,
    );
    // DNS selection uses a concrete Carrier. Drive both group members through real
    // H2 for setup, then launch the rejected requests while the clock is paused.
    {
        let mut stream = other.open_dns(&context()).await.unwrap();
        assert_eq!(timeout(WAIT, stream.read_u8()).await.unwrap().unwrap(), 1);
    }
    assert_eq!(healthy.requests.swap(0, Ordering::SeqCst), 1);
    for _ in 0..3 {
        assert!(matches!(
            strict.open_dns(&context()).await,
            Err(TransportError::UnexpectedResponse { status: 502 })
        ));
    }
    assert_eq!(strict.health("down"), Some(HealthState::Open));
    pause();
    let start = Arc::new(Barrier::new(129));
    let mut calls = JoinSet::new();
    for _ in 0..64 {
        let (barrier, tcp_group, target) = (start.clone(), strict.clone(), target.clone());
        calls.spawn(async move {
            barrier.wait().await;
            assert!(matches!(
                tcp_group.open_tcp(target, &context()).await,
                Err(TransportError::RelayConnectFailed(_))
            ));
        });
        let (barrier, dns_group) = (start.clone(), strict.clone());
        calls.spawn(async move {
            barrier.wait().await;
            assert!(matches!(
                dns_group.open_dns(&context()).await,
                Err(TransportError::RelayConnectFailed(_))
            ));
        });
    }
    start.wait().await;
    let mut finished = 0;
    while let Some(result) = calls.join_next().await {
        result.unwrap();
        finished += 1;
    }
    assert_eq!(finished, 128);
    assert_eq!(down.requests(), 3);
    assert_eq!(healthy.requests(), 0);
    assert_eq!(other.health("healthy"), Some(HealthState::Healthy));
    assert_no_direct_connections(&direct).await;
}

#[tokio::test]
async fn c17_cancelled_probes_and_opens_release_their_slots() {
    pause();
    let (primary, mut events) = Controlled::new(Outcome::Fail);
    let group = Arc::new(group(
        vec![("primary", primary.clone())],
        GroupFailurePolicy::Reject,
    ));
    for _ in 0..3 {
        assert!(group.open_tcp(target(), &context()).await.is_err());
        event(&mut events).await;
    }
    primary.set(Outcome::Wait);
    advance(COOLDOWN).await;
    let probe = tokio::spawn({
        let group = group.clone();
        async move { group.open_tcp(target(), &context()).await }
    });
    event(&mut events).await;
    assert_eq!(primary.active(), 1);
    assert_eq!(group.health("primary"), Some(HealthState::HalfOpen));
    assert!(group.open_tcp(target(), &context()).await.is_err());
    probe.abort();
    assert!(matches!(probe.await, Err(error) if error.is_cancelled()));
    assert_eq!(primary.active(), 0);

    primary.set(Outcome::Succeed);
    for _ in 0..2 {
        group.open_tcp(target(), &context()).await.unwrap();
        event(&mut events).await;
    }
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));
    primary.set(Outcome::Wait);
    let mut opens = JoinSet::new();
    for _ in 0..32 {
        let group = group.clone();
        opens.spawn(async move { group.open_tcp(target(), &context()).await });
    }
    for _ in 0..32 {
        event(&mut events).await;
    }
    assert_eq!(primary.active(), 32);
    opens.abort_all();
    let mut cancelled = 0;
    while let Some(result) = opens.join_next().await {
        assert!(matches!(result, Err(error) if error.is_cancelled()));
        cancelled += 1;
    }
    assert_eq!(cancelled, 32);
    assert_eq!(primary.active(), 0);
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));
}

fn dns_server(socket: Arc<UdpSocket>, address: [u8; 4]) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (len, peer) = socket.recv_from(&mut query).await.unwrap();
            let query = &query[..len];
            let is_a = query[len - 4..len - 2] == [0, 1];
            let mut answer = query.to_vec();
            answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            if is_a {
                answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                answer.extend_from_slice(&30_u32.to_be_bytes());
                answer.extend_from_slice(&[0, 4]);
                answer.extend_from_slice(&address);
            }
            socket.send_to(&answer, peer).await.unwrap();
        }
    })
}

#[tokio::test]
async fn c16_bootstrap_serves_stale_until_max_stale_and_refreshes_after_recovery() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream = dns_server(socket.clone(), [192, 0, 2, 1]);
    let resolver = BootstrapResolver::new(BootstrapOptions {
        bootstrap_dns: vec![socket.local_addr().unwrap()],
        query_timeout: Duration::from_millis(500),
        min_ttl: Duration::ZERO,
        max_ttl: Duration::from_secs(30),
        max_stale: Duration::from_secs(120),
        ..BootstrapOptions::default()
    })
    .unwrap();
    let resolve = || resolver.resolve("bootstrap.test", 443, context().deadline);
    let first = resolve().await.unwrap();
    assert_eq!(first, ["192.0.2.1:443".parse().unwrap()]);
    upstream.abort();
    assert!(upstream.await.unwrap_err().is_cancelled());

    jump(Duration::from_secs(31)).await;
    assert_eq!(resolve().await.unwrap(), first);
    assert_eq!(resolve().await.unwrap(), first);
    jump(Duration::from_secs(90)).await;
    assert!(matches!(
        resolve().await,
        Err(TransportError::BootstrapDnsFailed(_))
    ));

    let upstream = dns_server(socket, [192, 0, 2, 2]);
    assert_eq!(resolve().await.unwrap(), ["192.0.2.2:443".parse().unwrap()]);
    upstream.abort();
}

#[tokio::test]
async fn c18_forged_ca_blocks_direct_fallback_even_during_cooldown() {
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse_authority(&direct.local_addr().unwrap().to_string()).unwrap();
    let trusted = Relay::start(200, 1).await;
    let forged = Relay::start(200, 2).await;
    let group = group(
        vec![(
            "primary",
            Carrier::from(forged.transport_trusting(1, &trusted.ca)),
        )],
        GroupFailurePolicy::Direct,
    );
    for _ in 0..4 {
        assert!(matches!(
            group.open_tcp(target.clone(), &context()).await,
            Err(TransportError::TlsIdentityFailed(_))
        ));
    }
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    assert_eq!(forged.connections(), 3);
    assert_eq!(forged.requests(), 0);
    assert_no_direct_connections(&direct).await;
}

#[tokio::test]
async fn c19_monitor_treats_a_full_pool_as_healthy_then_stops_beating_after_failures() {
    const FAIL_THRESHOLD: u32 = 3;
    let mut relay = Relay::start(200, 1).await;
    let transport = relay.transport(1);
    let group = Arc::new(group(
        vec![("primary", Carrier::from(transport.clone()))],
        GroupFailurePolicy::Reject,
    ));
    let held = group.open_tcp(target(), &context()).await.unwrap();
    assert_eq!(transport.sessions().await[0].active_streams, 1);
    let (beat, mut beats) = mpsc::unbounded_channel();
    let monitor = HealthMonitor::start(
        HealthOptions {
            interval: Duration::from_millis(20),
            probe_timeout: Duration::from_millis(500),
            fail_threshold: FAIL_THRESHOLD,
            recover_threshold: 1,
            ..HealthOptions::default()
        },
        group,
        Handle::current(),
        Heartbeat::Callback(Box::new(move || {
            let (continue_rounds, acknowledged) = std::sync::mpsc::channel::<()>();
            if beat.send(continue_rounds).is_ok() {
                let _ = acknowledged.recv_timeout(WAIT);
            }
        })),
        None,
    )
    .unwrap();
    let first_heartbeat = event(&mut beats).await;
    assert_eq!(monitor.phase(), HealthPhase::Healthy);
    assert_eq!(
        relay.requests(),
        1,
        "health probe could not acquire the full pool"
    );

    // Stop the H2 backend and close each subsequent TCP attempt when the test
    // receives it so each failed round can be paired with the heartbeat decision.
    relay.stop_backend.send(true).unwrap();
    timeout(WAIT, async {
        while !transport.sessions().await[0].closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(held);
    drop(first_heartbeat);

    for _ in 1..FAIL_THRESHOLD {
        drop(event(&mut relay.refused).await);
        let heartbeat = event(&mut beats).await;
        assert_eq!(monitor.phase(), HealthPhase::Healthy);
        drop(heartbeat);
    }
    drop(event(&mut relay.refused).await);
    // The next connection proves the threshold round has finished.
    drop(event(&mut relay.refused).await);
    assert_eq!(monitor.phase(), HealthPhase::RelayDown);
    drop(event(&mut relay.refused).await);
    assert_eq!(monitor.phase(), HealthPhase::RelayDown);
    assert!(matches!(
        beats.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    monitor.stop();
}

/// A real relay with room for `active_streams` streams at once, reaching only `port`.
struct RealRelay {
    addr: SocketAddr,
    ca: tempfile::NamedTempFile,
    task: JoinHandle<std::io::Result<()>>,
}

impl RealRelay {
    async fn start(active_streams: usize, port: u16) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let ca = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca.path(), cert.cert.pem()).unwrap();
        let key = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(key.path(), cert.signing_key.serialize_pem()).unwrap();
        let policy = Policy::new([port].into(), true, WAIT).unwrap();
        let config = RelayConfig::new(ca.path(), key.path(), Token::parse(TOKEN).unwrap(), policy)
            .unwrap()
            .with_limits(RelayLimits {
                max_active_streams: active_streams,
                ..RelayLimits::default()
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self {
            addr: listener.local_addr().unwrap(),
            ca,
            task: tokio::spawn(relay::serve(listener, Arc::new(config))),
        }
    }

    /// Closes the listener and every connection.
    async fn kill(&mut self) {
        self.task.abort();
        assert!((&mut self.task).await.unwrap_err().is_cancelled());
    }
}

impl Drop for RealRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The next heartbeat. The monitor does no further round until it is dropped.
async fn heartbeat(
    beats: &mut mpsc::UnboundedReceiver<std::sync::mpsc::Sender<()>>,
    monitor: &HealthMonitor,
) -> std::sync::mpsc::Sender<()> {
    timeout(WAIT, beats.recv())
        .await
        .unwrap_or_else(|_| panic!("no heartbeat; the monitor is {}", monitor.phase()))
        .unwrap()
}

#[tokio::test]
async fn c20_monitor_keeps_beating_for_a_saturated_relay_and_stops_once_it_is_gone() {
    const FAIL_THRESHOLD: u32 = 3;
    const RELAY_SLOTS: usize = 2;
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let mut relay = RealRelay::start(RELAY_SLOTS, port).await;
    // The client's own pool has room to spare, so only the relay can refuse.
    let transport = transport(relay.addr, RELAY_SLOTS * 4, &relay.ca);
    let group = Arc::new(group(
        vec![("primary", Carrier::from(transport.clone()))],
        GroupFailurePolicy::Reject,
    ));
    let (beat, mut beats) = mpsc::unbounded_channel();
    let monitor = HealthMonitor::start(
        HealthOptions {
            interval: Duration::from_millis(20),
            probe_timeout: WAIT,
            fail_threshold: FAIL_THRESHOLD,
            recover_threshold: 1,
            ..HealthOptions::default()
        },
        group.clone(),
        Handle::current(),
        Heartbeat::Callback(Box::new(move || {
            let (continue_rounds, acknowledged) = std::sync::mpsc::channel::<()>();
            if beat.send(continue_rounds).is_ok() {
                let _ = acknowledged.recv_timeout(WAIT * 2);
            }
        })),
        None,
    )
    .unwrap();
    let mut held = heartbeat(&mut beats, &monitor).await;

    // Fill every relay slot with a live transfer while the monitor is between rounds.
    let target = Target::new("127.0.0.1", port).unwrap();
    let mut live = Vec::new();
    for marker in 0..RELAY_SLOTS as u8 {
        let mut client = group.open_tcp(target.clone(), &context()).await.unwrap();
        let (mut server, _) = timeout(WAIT, backend.accept()).await.unwrap().unwrap();
        client.write_all(&[marker]).await.unwrap();
        assert_eq!(
            timeout(WAIT, server.read_u8()).await.unwrap().unwrap(),
            marker
        );
        live.push((client, server));
    }
    assert_eq!(
        transport.ping(&context()).await,
        Err(TransportError::RelayOverloaded),
        "a real PING must be refused while every slot is taken"
    );

    for round in 1..=FAIL_THRESHOLD * 2 {
        drop(held);
        held = heartbeat(&mut beats, &monitor).await;
        assert_eq!(monitor.phase(), HealthPhase::Healthy, "round {round}");
    }
    for (client, server) in &mut live {
        server.write_all(b"s").await.unwrap();
        assert_eq!(
            timeout(WAIT, client.read_u8()).await.unwrap().unwrap(),
            b's'
        );
    }

    // An actual disconnect.
    relay.kill().await;
    timeout(WAIT, async {
        while !transport.sessions().await[0].closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(live);
    drop(held);
    for failure in 1..FAIL_THRESHOLD {
        let beat = heartbeat(&mut beats, &monitor).await;
        assert_eq!(monitor.phase(), HealthPhase::Healthy, "failure {failure}");
        drop(beat);
    }
    timeout(WAIT, async {
        while monitor.phase() != HealthPhase::RelayDown {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        beats.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    monitor.stop();
}

#[tokio::test]
async fn c20b_saturated_primary_keeps_heartbeat_alive_across_breaker_open_and_dead_backup() {
    const FAIL_THRESHOLD: u32 = 3;
    const RELAY_SLOTS: usize = 2;
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let mut primary = RealRelay::start(RELAY_SLOTS, port).await;
    let mut backup_relay = RealRelay::start(4, port).await;
    let backup_relay_addr = backup_relay.addr;

    // A switchable proxy in front of backup_relay: initially forwards cleanly so spilled
    // opens keep backup Healthy while primary's breaker trips to Open on RelayOverloaded;
    // once switched to stall mode, accepts fresh probe TCP connections and stalls silently
    // so backup's probe always times out AFTER primary's fast RelayOverloaded response.
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();
    let stall_backup = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stalled_probe_accepts = Arc::new(AtomicUsize::new(0));
    let stall_flag = stall_backup.clone();
    let stalled_count = stalled_probe_accepts.clone();
    let backup_proxy_task = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Ok((mut inbound, _)) = backup_listener.accept().await {
            if stall_flag.load(Ordering::SeqCst) {
                stalled_count.fetch_add(1, Ordering::SeqCst);
                parked.push(inbound);
            } else {
                tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(backup_relay_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                    }
                });
            }
        }
    });

    let primary_transport = transport(primary.addr, RELAY_SLOTS * 4, &primary.ca);
    let backup_transport = transport(backup_addr, 4, &backup_relay.ca);
    let group = Arc::new(
        RelayGroup::new(
            "auto",
            vec![
                (
                    "primary".to_owned(),
                    Carrier::from(primary_transport.clone()),
                ),
                ("backup".to_owned(), Carrier::from(backup_transport.clone())),
            ],
            SelectorPolicy {
                suspect_threshold: 1,
                open_threshold: 2,
                base_cooldown: Duration::from_secs(30),
                max_cooldown: Duration::from_secs(60),
                ..selector_policy()
            },
            GroupFailurePolicy::Reject,
        )
        .unwrap(),
    );

    // Fill every slot on the primary relay with live transfers.
    let target = Target::new("127.0.0.1", port).unwrap();
    let mut live = Vec::new();
    for marker in 0..RELAY_SLOTS as u8 {
        let mut client = timeout(WAIT, group.open_tcp(target.clone(), &context()))
            .await
            .unwrap()
            .unwrap();
        let (mut server, _) = timeout(WAIT, backend.accept()).await.unwrap().unwrap();
        timeout(WAIT, client.write_all(&[marker]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            timeout(WAIT, server.read_u8()).await.unwrap().unwrap(),
            marker
        );
        live.push((client, server));
    }

    // Two overflowing opens hit RelayOverloaded on primary (tripping its breaker to Open)
    // and spill cleanly onto the healthy backup (leaving backup Healthy with 0 faults).
    for marker in 10_u8..12 {
        let mut spilled = timeout(WAIT, group.open_tcp(target.clone(), &context()))
            .await
            .unwrap()
            .expect("healthy backup must accept spilled opens");
        let (mut server, _) = timeout(WAIT, backend.accept()).await.unwrap().unwrap();
        timeout(WAIT, spilled.write_all(&[marker]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            timeout(WAIT, server.read_u8()).await.unwrap().unwrap(),
            marker
        );
        drop(spilled);
        drop(server);
    }
    assert_eq!(
        group.health("primary"),
        Some(HealthState::Open),
        "primary breaker must be Open from RelayOverloaded before probing"
    );
    assert_eq!(
        group.health("backup"),
        Some(HealthState::Healthy),
        "backup must remain Healthy so it participates in every group.probe()"
    );

    // Switch backup into silent stall mode and tear down its earlier pooled H2 session
    // so every subsequent group.probe() actually dials backup and times out after primary.
    stall_backup.store(true, Ordering::SeqCst);
    backup_relay.kill().await;
    timeout(WAIT, async {
        while backup_transport.sessions().await.iter().any(|s| !s.closed) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Direct group probe must dial the silent backup (timing out at ~180ms) AND still
    // preserve primary's earlier RelayOverloaded response (~60ms).
    let probe_err = timeout(
        WAIT,
        group.probe(&OpenContext::with_timeout(Duration::from_millis(180))),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(probe_err, TransportError::RelayOverloaded);
    assert_eq!(
        stalled_probe_accepts.load(Ordering::SeqCst),
        1,
        "silent backup must actually have participated in group.probe()"
    );

    let (beat, mut beats) = mpsc::unbounded_channel();
    let monitor = HealthMonitor::start(
        HealthOptions {
            interval: Duration::from_millis(20),
            probe_timeout: Duration::from_millis(180),
            fail_threshold: FAIL_THRESHOLD,
            recover_threshold: 1,
            ..HealthOptions::default()
        },
        group.clone(),
        Handle::current(),
        Heartbeat::Callback(Box::new(move || {
            let (continue_rounds, acknowledged) = std::sync::mpsc::channel::<()>();
            if beat.send(continue_rounds).is_ok() {
                let _ = acknowledged.recv_timeout(WAIT * 2);
            }
        })),
        None,
    )
    .unwrap();
    let mut held = heartbeat(&mut beats, &monitor).await;
    timeout(WAIT, async {
        while stalled_probe_accepts.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        stalled_probe_accepts.load(Ordering::SeqCst),
        2,
        "initial monitor heartbeat must have dialed silent backup once"
    );
    assert_eq!(monitor.phase(), HealthPhase::Healthy);
    for round in 1..=FAIL_THRESHOLD * 2 {
        drop(held);
        held = heartbeat(&mut beats, &monitor).await;
        let expected = 2 + round as usize;
        timeout(WAIT, async {
            while stalled_probe_accepts.load(Ordering::SeqCst) < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            stalled_probe_accepts.load(Ordering::SeqCst),
            expected,
            "round {round}: silent backup must participate in every monitor round"
        );
        assert_eq!(monitor.phase(), HealthPhase::Healthy, "round {round}");
    }
    assert_eq!(
        stalled_probe_accepts.load(Ordering::SeqCst),
        2 + (FAIL_THRESHOLD * 2) as usize,
        "silent backup must participate in every monitor round"
    );
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    assert_eq!(group.health("backup"), Some(HealthState::Healthy));

    // Once primary genuinely dies, the monitor must still detect RelayDown and stop beating.
    primary.kill().await;
    timeout(WAIT, async {
        while !primary_transport.sessions().await[0].closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(live);
    drop(held);
    for failure in 1..FAIL_THRESHOLD {
        let beat = heartbeat(&mut beats, &monitor).await;
        assert_eq!(monitor.phase(), HealthPhase::Healthy, "failure {failure}");
        drop(beat);
    }
    timeout(WAIT, async {
        while monitor.phase() != HealthPhase::RelayDown {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        beats.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    monitor.stop();
    backup_proxy_task.abort();
}

/// A stream that reached a [`ScriptedRelay`]: answered with `200`, preamble read, and
/// nothing else sent.
struct Handed {
    connection: usize,
    command: Command,
    stream: H2TunnelStream,
}

/// An `h2` relay that hands every stream to the test, which answers it and decides when a
/// connection is cut.
struct ScriptedRelay {
    addr: SocketAddr,
    ca: tempfile::NamedTempFile,
    streams: mpsc::UnboundedReceiver<Handed>,
    /// The task that owns each accepted connection, in order.
    connections: mpsc::UnboundedReceiver<JoinHandle<()>>,
    task: JoinHandle<()>,
}

impl ScriptedRelay {
    async fn start() -> Self {
        let (acceptor, ca) = h2_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hand, streams) = mpsc::unbounded_channel();
        let (own, connections) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            for connection in 1.. {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, hand) = (acceptor.clone(), hand.clone());
                let owner = tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let mut server = h2::server::handshake(tls).await.unwrap();
                    while let Some(Ok((request, mut respond))) = server.accept().await {
                        let response = http::Response::new(());
                        let send = respond.send_response(response, false).unwrap();
                        let hand = hand.clone();
                        tokio::spawn(async move {
                            let mut stream = H2TunnelStream::new(send, request.into_body());
                            let command = read_preamble(&mut stream).await.unwrap();
                            let _ = hand.send(Handed {
                                connection,
                                command,
                                stream,
                            });
                        });
                    }
                });
                let _ = own.send(owner);
            }
        });
        Self {
            addr,
            ca,
            streams,
            connections,
            task,
        }
    }
}

impl Drop for ScriptedRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An `A` query for `example.com`, and the answer to whatever ID `query` carries.
fn example_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    query
}

fn example_answer(query: &[u8]) -> Vec<u8> {
    // The header and the question; an OPT record after them is not echoed.
    let mut answer = query[..example_query(0).len()].to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]);
    answer
}

/// Waits until the only session of `transport` looks like this.
async fn wait_for_session(
    transport: &H2StreamTransport,
    epoch: u64,
    active_streams: usize,
    closed: bool,
) {
    let expected = [SessionInfo {
        epoch,
        active_streams,
        closed,
    }];
    let reached = timeout(WAIT, async {
        while transport.sessions().await != expected {
            tokio::task::yield_now().await;
        }
    })
    .await;
    if reached.is_err() {
        let observed = timeout(Duration::from_secs(1), transport.sessions()).await;
        panic!("expected {expected:?}, found {observed:?}");
    }
}

#[tokio::test]
async fn c21_cutting_a_shared_session_fails_tcp_retries_dns_and_counts_one_fault() {
    const PENDING: usize = 3;
    let mut relay = ScriptedRelay::start().await;
    let transport = transport(relay.addr, 8, &relay.ca);
    // Two faults would open the breaker, so one dead session must count only once.
    let group = Arc::new(
        RelayGroup::new(
            "resilience",
            vec![("primary".to_owned(), Carrier::from(transport.clone()))],
            SelectorPolicy {
                open_threshold: 2,
                ..selector_policy()
            },
            GroupFailurePolicy::Reject,
        )
        .unwrap(),
    );
    let resolver = DnsServer::new(
        DnsOptions::new(vec!["127.0.0.1:1".parse().unwrap()]),
        Router::new(RoutingTable::new("resilience")),
        group.clone(),
        None,
    );

    // An established TCP stream that has carried data both ways.
    let ctx = context();
    let (tcp, far) = timeout(WAIT, async {
        tokio::join!(group.open_tcp(target(), &ctx), async {
            let mut handed = event(&mut relay.streams).await;
            timeout(WAIT, handed.stream.write_all(&[0]))
                .await
                .unwrap()
                .unwrap();
            handed
        })
    })
    .await
    .unwrap();
    let (mut tcp, mut far) = (tcp.unwrap(), far);
    assert_eq!(far.command, Command::Tcp(target()));
    timeout(WAIT, tcp.write_all(b"u")).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, far.stream.read_u8()).await.unwrap().unwrap(),
        b'u'
    );

    // A DNS query that the relay has received and not answered.
    let query = example_query(0x1234);
    let mut answer = Box::pin(resolver.answer(&query, false));
    let dns_stream = async {
        let mut handed = event(&mut relay.streams).await;
        assert_eq!((handed.connection, &handed.command), (1, &Command::Dns));
        timeout(WAIT, handed.stream.write_all(&[0]))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, read_dns_frame(&mut handed.stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        handed
    };
    let _dns_stream = timeout(WAIT, async {
        tokio::select! {
            early = &mut answer => panic!("answered without the relay: {early:?}"),
            handed = dns_stream => handed,
        }
    })
    .await
    .unwrap();

    // TCP opens that wait for their status, on the same session.
    let mut opens = JoinSet::new();
    for _ in 0..PENDING {
        let group = group.clone();
        opens.spawn(async move { group.open_tcp(target(), &context()).await.map(drop) });
    }
    let mut unanswered = Vec::new();
    for _ in 0..PENDING {
        let handed = event(&mut relay.streams).await;
        assert_eq!(handed.connection, 1);
        unanswered.push(handed);
    }
    // Data queued after their response headers proves that those have arrived.
    timeout(WAIT, far.stream.write_all(b"d"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(timeout(WAIT, tcp.read_u8()).await.unwrap().unwrap(), b'd');
    wait_for_session(&transport, 1, PENDING + 2, false).await;
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));

    let first = event(&mut relay.connections).await;
    first.abort();
    assert!(
        timeout(WAIT, first)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );

    // The established stream reports an error, never a clean end of stream.
    let read = timeout(WAIT, tcp.read(&mut [0])).await.unwrap();
    assert!(read.is_err(), "{read:?}");
    while let Some(opened) = timeout(WAIT, opens.join_next()).await.unwrap() {
        assert_eq!(opened.unwrap(), Err(TransportError::SessionClosed));
    }
    drop(tcp);
    // Every permit of the dead session comes back; the DNS query has not run since.
    wait_for_session(&transport, 1, 0, true).await;
    assert_eq!(group.health("primary"), Some(HealthState::Suspect));
    assert_eq!(group.member_health()[0].openings, 0);

    // The query is sent once more, on a new session. It is the only thing that is.
    let replacement = async {
        let mut handed = event(&mut relay.streams).await;
        assert_eq!((handed.connection, &handed.command), (2, &Command::Dns));
        handed.stream.write_all(&[0]).await.unwrap();
        let sent = read_dns_frame(&mut handed.stream).await.unwrap().unwrap();
        write_dns_frame(&mut handed.stream, &example_answer(&sent))
            .await
            .unwrap();
        handed
    };
    let (answer, _replacement) = timeout(WAIT, async { tokio::join!(answer, replacement) })
        .await
        .unwrap();
    let answer = answer.unwrap();
    assert_eq!(answer[..2], 0x1234_u16.to_be_bytes());
    assert_eq!(answer[3] & 0x0f, 0, "not SERVFAIL: {answer:?}");
    assert!(answer.windows(4).any(|bytes| bytes == [192, 0, 2, 53]));
    wait_for_session(&transport, 2, 1, false).await;
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));

    drop(resolver);
    wait_for_session(&transport, 2, 0, false).await;
    assert!(relay.streams.try_recv().is_err(), "a stream was replayed");
    assert!(relay.connections.try_recv().is_ok());
    assert!(relay.connections.try_recv().is_err(), "a third connection");
}
