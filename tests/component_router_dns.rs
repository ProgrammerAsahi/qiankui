//! Component tests for split routing and split DNS: the transparent handler, the DNS
//! server with real relays and loopback resolvers, and rule reloads.
//!
//! Sequencing relies on observable events (queries arriving, answers, EOF), never on
//! sleeps.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use qiankui::{
    DomainName, Target, TransportError,
    auth::Token,
    config::{Overrides, ResolvedConfig},
    dns::{DnsIpMap, DnsListeners, DnsOptions, DnsServer},
    inbound::{DirectConnector, RoutedOpener, SelfListeners, TransparentHandler},
    limits::ClientLimits,
    policy::Policy,
    protocol::{read_dns_frame, write_dns_frame},
    relay::{self, RelayConfig},
    routing::{
        CidrTable, DomainRuleSet, FlowContext, RouteAction, Router, RoutingTable, SourceRule,
    },
    selector::{GroupFailurePolicy, RelayGroup, SelectorPolicy},
    transport::{
        BoxedStream, Carrier, H2StreamOptions, H2StreamTransport, OpenContext, StreamOpener,
    },
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Barrier, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::rustls::{self, ClientConfig, ClientConnection, RootCertStore};

/// Guard against hangs; no assertion depends on how long anything takes.
const STEP: Duration = Duration::from_secs(30);
const TOKEN: &str = "a-router-component-token-0123456789";
/// An address that no rule covers.
const PUBLIC: &str = "93.184.216.34:443";
/// An address in the direct CIDR list.
const DOMESTIC: &str = "114.114.114.114:443";

const TYPE_A: u16 = 1;
const RCODE_SERVFAIL: u8 = 2;

fn name(value: &str) -> DomainName {
    DomainName::parse(value).unwrap()
}

fn group_action(group: &str) -> RouteAction {
    RouteAction::Group(group.to_owned())
}

/// `ads.test` is rejected, `cn.test` and `114.114.0.0/16` are direct, `video.test` and
/// `us.test` go to `us`, `hk.test` and everything else to `hk`.
fn table() -> RoutingTable {
    let mut domains = DomainRuleSet::builder();
    for (pattern, action) in [
        ("ads.test", RouteAction::Reject),
        ("cn.test", RouteAction::Direct),
        ("video.test", group_action("us")),
        ("us.test", group_action("us")),
        ("hk.test", group_action("hk")),
    ] {
        domains.add(pattern, &action).unwrap();
    }
    RoutingTable::new("hk")
        .with_domains(domains.build())
        .with_direct_cidrs(CidrTable::parse_text("114.114.0.0/16\n", 1024).unwrap())
        .with_source_rules(Vec::<SourceRule>::new())
}

// ---------------------------------------------------------------------------
// Transparent flows

/// Where a flow was sent, and the far end of its connection.
struct Opened {
    route: String,
    upstream: BoxedStream,
}

/// A relay that hands every stream to the test.
struct CaptureRelay {
    group: &'static str,
    opened: mpsc::UnboundedSender<Opened>,
}

impl StreamOpener for CaptureRelay {
    async fn open_tcp(
        &self,
        target: Target,
        _ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let (near, far) = duplex(64 * 1024);
        let route = format!("{} {target}", self.group);
        let upstream = Box::new(far);
        self.opened.send(Opened { route, upstream }).unwrap();
        Ok(Box::new(near))
    }
}

/// Records the address a direct flow dials and connects it to the test instead.
struct CaptureDirect {
    opened: mpsc::UnboundedSender<Opened>,
}

impl DirectConnector for CaptureDirect {
    async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let near = TcpStream::connect(listener.local_addr()?).await?;
        let (far, _) = listener.accept().await?;
        let route = format!("direct {address}");
        let upstream = Box::new(far);
        self.opened.send(Opened { route, upstream }).unwrap();
        Ok(near)
    }
}

type Handler = TransparentHandler<RelayGroup<CaptureRelay>, CaptureDirect>;

fn handler(map: Option<Arc<DnsIpMap>>) -> (Arc<Handler>, mpsc::UnboundedReceiver<Opened>) {
    let (opened, streams) = mpsc::unbounded_channel();
    let groups = ["hk", "us"]
        .map(|group| {
            let relay = CaptureRelay {
                group,
                opened: opened.clone(),
            };
            let members = vec![("only".to_owned(), relay)];
            let relay_group = RelayGroup::new(
                group,
                members,
                SelectorPolicy::default(),
                GroupFailurePolicy::Reject,
            );
            (group.to_owned(), Arc::new(relay_group.unwrap()))
        })
        .into();
    let opener = RoutedOpener::new(
        "lan",
        Router::new(table()),
        Arc::new(groups),
        Arc::new(CaptureDirect { opened }),
    );
    let mut handler = TransparentHandler::new(
        opener,
        SelfListeners::new(["203.0.113.1:7892".parse().unwrap()]),
        Some(STEP),
        ClientLimits::default(),
    );
    if let Some(map) = map {
        handler = handler.with_dns_map(map);
    }
    (Arc::new(handler), streams)
}

/// A `ClientHello` for `server_name`, as rustls sends it.
fn client_hello(server_name: &str) -> Vec<u8> {
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
    let server_name = server_name.to_owned().try_into().unwrap();
    let mut connection = ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut hello = Vec::new();
    while connection.wants_write() {
        connection.write_tls(&mut hello).unwrap();
    }
    hello
}

/// What a resuming client sends at once: the hello, `ChangeCipherSpec`, and early data.
fn zero_rtt_flight(server_name: &str) -> Vec<u8> {
    let mut flight = client_hello(server_name);
    flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let early: Vec<u8> = (0..9000_u32).map(|index| (index % 251) as u8).collect();
    flight.extend_from_slice(&[0x17, 0x03, 0x03]);
    flight.extend_from_slice(&(early.len() as u16).to_be_bytes());
    flight.extend_from_slice(&early);
    flight
}

/// Sends `payload` through the handler over a pipe holding `pipe` bytes, and returns the
/// route taken with every byte that arrived upstream. `None` for a refused flow.
async fn flow(
    handler: &Arc<Handler>,
    streams: &mut mpsc::UnboundedReceiver<Opened>,
    destination: &str,
    payload: Vec<u8>,
    pipe: usize,
) -> Option<(String, Vec<u8>)> {
    let (client, inbound): (DuplexStream, DuplexStream) = duplex(pipe);
    let (mut reader, mut writer) = tokio::io::split(client);
    // Written before the handler starts, as far as the pipe holds it.
    let sending = tokio::spawn(async move {
        // A refused flow is closed before it has read everything.
        let _ = writer.write_all(&payload).await;
        let _ = writer.shutdown().await;
    });
    tokio::task::yield_now().await;
    let handler = handler.clone();
    let destination = destination.parse().unwrap();
    let serving = tokio::spawn(async move {
        let source: IpAddr = "192.168.1.20".parse().unwrap();
        handler.handle(inbound, source, destination).await;
    });
    let taken = timeout(STEP, async {
        tokio::select! {
            biased;
            Some(mut opened) = streams.recv() => {
                let mut received = Vec::new();
                opened.upstream.read_to_end(&mut received).await.unwrap();
                drop(opened.upstream);
                let mut reply = Vec::new();
                reader.read_to_end(&mut reply).await.unwrap();
                Some((opened.route, received))
            }
            // The handler closed the connection without opening anything.
            _ = async { reader.read_to_end(&mut Vec::new()).await } => None,
        }
    })
    .await
    .unwrap();
    timeout(STEP, serving).await.unwrap().unwrap();
    sending.await.unwrap();
    taken
}

// C1

#[tokio::test]
async fn c1_a_hello_with_early_data_is_routed_by_name_and_forwarded_intact() {
    let (handler, mut streams) = handler(None);
    let payload = zero_rtt_flight("video.test");
    // One byte per read, then everything in the first read.
    for pipe in [1, 64 * 1024] {
        let (route, received) = flow(&handler, &mut streams, PUBLIC, payload.clone(), pipe)
            .await
            .expect("an open flow");
        assert_eq!(route, "us video.test:443", "pipe of {pipe}");
        assert!(received == payload, "pipe of {pipe}: the bytes changed");
    }
}

// C2

#[tokio::test]
async fn c2_the_server_name_beats_the_address_and_its_dns_name() {
    let map = Arc::new(DnsIpMap::default());
    for destination in [PUBLIC, DOMESTIC] {
        // The address was last resolved for a blocked name.
        let address: SocketAddr = destination.parse().unwrap();
        map.insert(address.ip(), name("ads.test"), Duration::from_secs(600));
    }
    let (handler, mut streams) = handler(Some(map));

    for (destination, server_name, expected) in [
        (PUBLIC, "video.test", "us video.test:443"),
        // Direct by name, yet the address the client chose is dialed.
        (PUBLIC, "cn.test", "direct 93.184.216.34:443"),
        // Direct by address, but the name says otherwise.
        (DOMESTIC, "video.test", "us video.test:443"),
        // A name without a rule leaves the address in charge.
        (DOMESTIC, "unlisted.test", "direct 114.114.114.114:443"),
        (PUBLIC, "unlisted.test", "hk unlisted.test:443"),
    ] {
        let hello = client_hello(server_name);
        let (route, received) = flow(&handler, &mut streams, destination, hello.clone(), 1 << 16)
            .await
            .expect("an open flow");
        assert_eq!(route, expected, "{destination} {server_name}");
        assert_eq!(received, hello);
    }
    // Without a name of its own, the flow does get the DNS name.
    let nameless = b"\x01\x02\x03".to_vec();
    let refused = flow(&handler, &mut streams, PUBLIC, nameless, 1 << 16).await;
    assert!(refused.is_none());
}

// ---------------------------------------------------------------------------
// Split DNS

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend_from_slice(&[0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&TYPE_A.to_be_bytes());
    message.extend_from_slice(&1_u16.to_be_bytes());
    message
}

/// The name asked for, and where the question ends.
fn question(message: &[u8]) -> (String, usize) {
    let mut labels = Vec::new();
    let mut at = 12;
    while message[at] != 0 {
        let length = usize::from(message[at]);
        labels.push(String::from_utf8_lossy(&message[at + 1..at + 1 + length]).to_lowercase());
        at += 1 + length;
    }
    (labels.join("."), at + 5)
}

/// A response with one address `192.0.2.<last>` per entry of `last`.
fn response(query: &[u8], last: &[u8]) -> Vec<u8> {
    let mut message = query[..question(query).1].to_vec();
    message[2] = 0x81;
    message[3] = 0x80;
    message[6..12].fill(0);
    message[7] = last.len() as u8;
    for last in last {
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, *last]);
    }
    message
}

fn rcode(response: &[u8]) -> u8 {
    response[3] & 0x0f
}

/// The last octet of every address in a response of the resolvers in this file.
fn answers(response: &[u8]) -> Vec<u8> {
    let count = usize::from(u16::from_be_bytes([response[6], response[7]]));
    let start = question(response).1;
    (0..count)
        .map(|index| response[start + index * 16 + 15])
        .collect()
}

/// A resolver that records each name and answers with one address, or never.
struct Resolver {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Resolver {
    async fn start(answer: Option<u8>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                let query = &buffer[..length];
                seen.lock().unwrap().push(question(query).0);
                if let Some(last) = answer {
                    socket
                        .send_to(&response(query, &[last]), peer)
                        .await
                        .unwrap();
                }
            }
        });
        Self { address, asked }
    }

    /// Every name asked for, sorted, repeats included.
    fn asked(&self) -> Vec<String> {
        let mut names = self.asked.lock().unwrap().clone();
        names.sort();
        names
    }
}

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

/// A relay group of one real relay that resolves through `resolver`.
async fn relay_group(pki: &Pki, group: &str, resolver: SocketAddr) -> Arc<RelayGroup> {
    let policy = Policy::new([443].into(), false, Duration::from_secs(5)).unwrap();
    let config = RelayConfig::new(
        &pki.certificate,
        &pki.key,
        Token::parse(TOKEN).unwrap(),
        policy,
    )
    .unwrap()
    .with_dns_upstream(resolver);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(relay::serve(listener, Arc::new(config)));
    let mut options = H2StreamOptions::new(
        format!("https://127.0.0.1:{port}"),
        Token::parse(TOKEN).unwrap(),
    );
    options.ca_path = Some(pki.certificate.clone());
    let carrier: Carrier = H2StreamTransport::from_options(options).unwrap().into();
    let relay_group = RelayGroup::new(
        group,
        vec![("only".to_owned(), carrier)],
        SelectorPolicy::default(),
        GroupFailurePolicy::Reject,
    );
    Arc::new(relay_group.unwrap())
}

/// A DNS server on loopback, with the groups `hk` (its default) and `us`.
struct Dns {
    address: SocketAddr,
    router: Router,
    _pki: Pki,
}

async fn dns(domestic: SocketAddr, hk: SocketAddr, us: SocketAddr) -> Dns {
    let pki = pki();
    let hk = relay_group(&pki, "hk", hk).await;
    let us = relay_group(&pki, "us", us).await;
    let router = Router::new(table());
    let server = DnsServer::new(
        DnsOptions::new(vec![domestic]),
        router.clone(),
        hk.clone(),
        None,
    )
    .with_groups([&hk, &us]);
    let listeners = DnsListeners::bind("127.0.0.1:0").await.unwrap();
    let address = listeners.local_addr().unwrap();
    tokio::spawn(Arc::new(server).serve(listeners));
    Dns {
        address,
        router,
        _pki: pki,
    }
}

/// A client with one question outstanding.
struct Asking(UdpSocket, u16);

impl Asking {
    async fn send(server: SocketAddr, id: u16, name: &str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server).await.unwrap();
        socket.send(&query(id, name)).await.unwrap();
        Self(socket, id)
    }

    async fn answer(&self) -> Vec<u8> {
        let mut buffer = [0_u8; 4096];
        let length = timeout(STEP, self.0.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buffer[..2], self.1.to_be_bytes());
        buffer[..length].to_vec()
    }

    fn assert_unanswered(&self) {
        let mut buffer = [0_u8; 4096];
        assert_eq!(
            self.0.try_recv(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

async fn resolve(server: SocketAddr, name: &str) -> Vec<u8> {
    Asking::send(server, 7, name).await.answer().await
}

// C3

#[tokio::test]
async fn c3_concurrent_questions_reach_only_their_own_resolver() {
    const NAMES: usize = 8;
    let domestic = Resolver::start(Some(2)).await;
    let hk = Resolver::start(Some(3)).await;
    let us = Resolver::start(Some(4)).await;
    let server = dns(domestic.address, hk.address, us.address).await.address;

    let together = Arc::new(Barrier::new(3 * NAMES));
    let mut clients = JoinSet::new();
    for (suffix, last) in [("cn.test", 2_u8), ("hk.test", 3), ("us.test", 4)] {
        for index in 0..NAMES {
            let together = together.clone();
            clients.spawn(async move {
                let name = format!("n{index}.{suffix}");
                together.wait().await;
                assert_eq!(answers(&resolve(server, &name).await), [last], "{name}");
            });
        }
    }
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    // One more question for each: whatever strayed earlier has arrived by now.
    for suffix in ["cn.test", "hk.test", "us.test"] {
        resolve(server, &format!("sentinel.{suffix}")).await;
    }
    for (resolver, suffix) in [(&domestic, "cn.test"), (&hk, "hk.test"), (&us, "us.test")] {
        let mut expected: Vec<_> = (0..NAMES)
            .map(|index| format!("n{index}.{suffix}"))
            .chain([format!("sentinel.{suffix}")])
            .collect();
        expected.sort();
        assert_eq!(resolver.asked(), expected);
    }
}

// C4

#[tokio::test]
async fn c4_a_silent_resolver_fails_only_its_own_group() {
    let domestic = Resolver::start(Some(2)).await;
    let hk = Resolver::start(Some(3)).await;
    let us = Resolver::start(None).await;
    let server = dns(domestic.address, hk.address, us.address).await.address;

    let blackholed = Asking::send(server, 1, "lost.us.test").await;
    timeout(STEP, async {
        while us.asked().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(answers(&resolve(server, "a.hk.test").await), [3]);
    assert_eq!(answers(&resolve(server, "a.cn.test").await), [2]);
    blackholed.assert_unanswered();

    let failed = blackholed.answer().await;
    assert_eq!(rcode(&failed), RCODE_SERVFAIL);
    assert!(answers(&failed).is_empty());
    // The other groups still work, and never heard of the name.
    assert_eq!(answers(&resolve(server, "b.hk.test").await), [3]);
    assert_eq!(hk.asked(), ["a.hk.test", "b.hk.test"]);
    assert_eq!(domestic.asked(), ["a.cn.test"]);
    assert!(us.asked().iter().all(|name| name == "lost.us.test"));
}

// C5

/// A resolver's two sockets: UDP and TCP on one port.
async fn same_port() -> (UdpSocket, TcpListener) {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            return (udp, tcp);
        }
    }
}

#[tokio::test]
async fn c5_a_truncated_domestic_answer_is_completed_over_tcp() {
    const RECORDS: usize = 60;
    let (udp, tcp) = same_port().await;
    let domestic = udp.local_addr().unwrap();
    let records: Vec<u8> = (1..=RECORDS as u8).collect();
    let tcp_queries = Arc::new(AtomicUsize::new(0));
    let served = tcp_queries.clone();
    let complete = records.clone();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        loop {
            tokio::select! {
                received = udp.recv_from(&mut buffer) => {
                    let (length, peer) = received.unwrap();
                    let mut truncated = response(&buffer[..length], &[]);
                    truncated[2] |= 0x02;
                    udp.send_to(&truncated, peer).await.unwrap();
                }
                accepted = tcp.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    let query = read_dns_frame(&mut stream).await.unwrap().unwrap();
                    served.fetch_add(1, Ordering::SeqCst);
                    write_dns_frame(&mut stream, &response(&query, &complete))
                        .await
                        .unwrap();
                }
            }
        }
    });
    let unused = Resolver::start(None).await;
    let server = dns(domestic, unused.address, unused.address).await.address;

    // Too large for this UDP client, which is told to use TCP.
    let over_udp = resolve(server, "big.cn.test").await;
    assert_ne!(over_udp[2] & 0x02, 0, "TC");
    assert!(answers(&over_udp).is_empty());
    let mut stream = TcpStream::connect(server).await.unwrap();
    write_dns_frame(&mut stream, &query(9, "big.cn.test"))
        .await
        .unwrap();
    let over_tcp = timeout(STEP, read_dns_frame(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(over_tcp[2] & 0x02, 0);
    assert_eq!(answers(&over_tcp), records);
    assert_eq!(
        tcp_queries.load(Ordering::SeqCst),
        1,
        "the answer is cached"
    );
    assert!(unused.asked().is_empty());
}

// C6

#[tokio::test]
async fn c6_a_reload_changes_new_questions_but_not_pending_ones() {
    // The test answers for the domestic resolver itself, so that it can hold back.
    let domestic = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hk = Resolver::start(Some(3)).await;
    let us = Resolver::start(Some(4)).await;
    let dns = dns(domestic.local_addr().unwrap(), hk.address, us.address).await;
    let server = dns.address;
    let mut buffer = [0_u8; 512];

    // An answer that is cached under the old rules.
    let cached = Asking::send(server, 1, "cached.cn.test").await;
    let (length, peer) = timeout(STEP, domestic.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    domestic
        .send_to(&response(&buffer[..length], &[2]), peer)
        .await
        .unwrap();
    assert_eq!(answers(&cached.answer().await), [2]);

    let pending = Asking::send(server, 2, "pending.cn.test").await;
    let (length, peer) = timeout(STEP, domestic.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();

    let mut domains = DomainRuleSet::builder();
    domains.add("cn.test", &group_action("us")).unwrap();
    dns.router
        .reload(RoutingTable::new("hk").with_domains(domains.build()));

    // The same questions now belong to `us`, while the first one is still out.
    assert_eq!(answers(&resolve(server, "pending.cn.test").await), [4]);
    assert_eq!(answers(&resolve(server, "cached.cn.test").await), [4]);
    pending.assert_unanswered();

    domestic
        .send_to(&response(&buffer[..length], &[2]), peer)
        .await
        .unwrap();
    assert_eq!(answers(&pending.answer().await), [2]);
    // Its late answer did not replace the one from `us`.
    assert_eq!(answers(&resolve(server, "pending.cn.test").await), [4]);
    assert_eq!(us.asked(), ["cached.cn.test", "pending.cn.test"]);
    assert_eq!(
        domestic.try_recv(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

// C7

const READERS: usize = 4;

/// The decisions that the two generations of the rule files make for the same flows.
const OLD: [bool; 4] = [true, false, true, false];
const NEW: [bool; 4] = [false, true, false, true];

/// Whether each flow is direct, judged by one snapshot of the table.
fn decisions(router: &Router) -> [bool; 4] {
    let table = router.snapshot();
    [
        ("93.184.216.34", Some("a.test")),
        ("93.184.216.34", Some("b.test")),
        ("101.0.0.5", None),
        ("101.0.1.5", None),
    ]
    .map(|(destination, domain)| {
        let flow = FlowContext {
            src_ip: "192.168.1.20".parse().unwrap(),
            dst_ip: Some(destination.parse().unwrap()),
            dst_port: 443,
            inbound_name: "lan".to_owned(),
            sniffed_domain: domain.map(name),
            dns_domain: None,
            explicit_domain: None,
        };
        table.decide(&flow) == RouteAction::Direct
    })
}

#[test]
fn c7_traffic_sees_whole_rule_generations_across_broken_and_good_reloads() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let write = |file: &str, contents: &str| std::fs::write(directory.path().join(file), contents);
    write("cidrs.txt", "101.0.0.0/24\n")?;
    write("domains.txt", "a.test\n")?;
    let config = ResolvedConfig::from_toml_str(
        &format!(
            "relay = \"https://relay.example:443\"\ntoken = \"{TOKEN}\"\n\
             [routing]\ndirect_cidr_file = \"cidrs.txt\"\ndirect_domain_file = \"domains.txt\"\n"
        ),
        Some(directory.path()),
        &Overrides::default(),
    )?;
    let router = config.build_router()?;
    assert_eq!(decisions(&router), OLD);

    let stop = AtomicBool::new(false);
    let observed: [AtomicUsize; READERS] = Default::default();
    let saw_new = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let readers: Vec<_> = observed
            .iter()
            .map(|observed| {
                scope.spawn(|| {
                    let mut new = false;
                    while !stop.load(Ordering::SeqCst) {
                        let seen = decisions(&router);
                        assert!(seen == OLD || seen == NEW, "a mixed decision: {seen:?}");
                        assert!(!new || seen == NEW, "the old rules came back");
                        if seen == NEW {
                            new = true;
                            saw_new.store(true, Ordering::SeqCst);
                        }
                        observed.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        // Returns once every reader has decided many more times, or one has failed.
        let traffic = || {
            let seen: Vec<_> = observed
                .iter()
                .map(|count| count.load(Ordering::SeqCst))
                .collect();
            while observed
                .iter()
                .zip(&seen)
                .any(|(count, seen)| count.load(Ordering::SeqCst) < seen + 100)
            {
                if readers.iter().any(|reader| reader.is_finished()) {
                    break;
                }
                std::thread::yield_now();
            }
        };

        let result = (|| -> anyhow::Result<()> {
            traffic();
            // Each attempt has one good new file next to a broken one.
            for (cidrs, domains) in [
                ("101.0.1.0/24\n101.0.2.0/", "b.test\n"),
                ("<html>", "b.test\n"),
                ("", "b.test\n"),
                ("101.0.1.0/24\n", "b.test\nnot a domain!\n"),
                ("101.0.1.0/24\n", ""),
            ] {
                write("cidrs.txt", cidrs)?;
                write("domains.txt", domains)?;
                anyhow::ensure!(config.reload_router(&router).is_err(), "{cidrs:?}");
                traffic();
                anyhow::ensure!(decisions(&router) == OLD, "{cidrs:?} {domains:?}");
                anyhow::ensure!(!saw_new.load(Ordering::SeqCst), "{cidrs:?} {domains:?}");
            }
            write("cidrs.txt", "101.0.1.0/24\n")?;
            write("domains.txt", "b.test\n")?;
            config.reload_router(&router)?;
            traffic();
            anyhow::ensure!(decisions(&router) == NEW);
            Ok(())
        })();
        stop.store(true, Ordering::SeqCst);
        result
    })?;
    assert!(saw_new.load(Ordering::SeqCst));
    Ok(())
}
