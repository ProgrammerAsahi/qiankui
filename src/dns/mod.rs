//! A split-horizon DNS server that never leaks proxied names.
//!
//! Every question is answered by exactly one view, chosen from its name alone:
//!
//! 1. local names go to the resolver of the local network;
//! 2. names with a `reject` rule get `NXDOMAIN` without any upstream query;
//! 3. names with a `direct` rule go to the domestic resolvers;
//! 4. everything else, including names without any rule, goes through the encrypted
//!    tunnel to the relay's resolver. When the tunnel is down these queries fail; they
//!    are never retried anywhere else.
//!
//! Queried names are never logged.

pub mod cache;
mod tunnel;
pub mod wire;

use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};

use crate::{
    DomainName,
    bootstrap::random_id,
    limits::{AcceptBackoff, Admission, accept_resilient},
    protocol::{read_dns_frame, write_dns_frame},
    routing::{RouteAction, Router},
    selector::RelayGroup,
    socket,
    status::RingLog,
};

pub use cache::{CacheHit, CacheKey, DnsCache, DnsIpMap, DnsView};
use tunnel::DnsTunnel;
use wire::{Answer, Query, QueryError};

/// Default listen address. Port 5353 is avoided because mDNS uses it.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:5354";
pub const DEFAULT_CONCURRENT_QUERIES: usize = 128;
/// Suffixes that always belong to the local network.
pub const LOCAL_SUFFIXES: [&str; 4] = ["lan", "local", "home.arpa", "arpa"];

/// TTL of the answers this server makes up itself.
const SYNTHETIC_TTL: u32 = 60;
/// Shortest time an address stays associated with its name: applications often connect
/// a little later than the TTL allows.
const MIN_MAPPING_TTL: u32 = 60;
/// Time one plain DNS server gets per attempt and protocol.
const PLAIN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Overall budget for a query to plain DNS servers.
const PLAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Passes over the list of plain DNS servers, to survive a lost packet.
const PLAIN_ROUNDS: usize = 2;
/// Time a TCP client may stay idle or take to accept a response.
const TCP_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// Settings for a [`DnsServer`].
#[derive(Clone, Debug)]
pub struct DnsOptions {
    pub local_upstream: SocketAddr,
    /// Suffixes handled by `local_upstream`, in addition to [`LOCAL_SUFFIXES`].
    pub local_domains: Vec<DomainName>,
    /// Resolvers for directly routed names, in order of preference.
    pub domestic_upstreams: Vec<SocketAddr>,
    /// Answer `AAAA` questions about proxied names with `NODATA`.
    pub filter_aaaa_for_proxy: bool,
    /// Answer `HTTPS` and `SVCB` questions about proxied names with `NODATA`.
    pub filter_https_rr_for_proxy: bool,
    pub cache_max_entries: usize,
    pub cache_max_bytes: usize,
    pub max_concurrent_queries: usize,
    /// Linux `SO_MARK` for queries to plain DNS servers.
    pub outbound_mark: Option<u32>,
}

impl DnsOptions {
    pub fn new(domestic_upstreams: Vec<SocketAddr>) -> Self {
        Self {
            local_upstream: (Ipv4Addr::LOCALHOST, 53).into(),
            local_domains: Vec::new(),
            domestic_upstreams,
            filter_aaaa_for_proxy: true,
            filter_https_rr_for_proxy: true,
            cache_max_entries: cache::DEFAULT_CACHE_ENTRIES,
            cache_max_bytes: cache::DEFAULT_CACHE_BYTES,
            max_concurrent_queries: DEFAULT_CONCURRENT_QUERIES,
            outbound_mark: None,
        }
    }
}

/// UDP and TCP sockets bound to the same address.
pub struct DnsListeners {
    udp: UdpSocket,
    tcp: TcpListener,
}

impl DnsListeners {
    /// Binds `listen` (`host:port`) for both protocols.
    pub async fn bind(listen: &str) -> io::Result<Self> {
        // With port 0, the port the kernel picks for one protocol may be taken for the
        // other.
        let attempts = if listen.ends_with(":0") { 20 } else { 1 };
        let mut last = io::Error::other("no address to listen on");
        for _ in 0..attempts {
            let udp = UdpSocket::bind(listen).await?;
            match TcpListener::bind(udp.local_addr()?).await {
                Ok(tcp) => return Ok(Self { udp, tcp }),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}

/// What to do with a question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dispatch {
    Refuse,
    NoSuchName,
    NoData,
    Forward(DnsView),
}

/// `None` when every upstream failed.
type Resolution = Option<Arc<Answer>>;
type Flights = HashMap<CacheKey, watch::Receiver<Option<Resolution>>>;

pub struct DnsServer {
    options: DnsOptions,
    router: Router,
    tunnel: DnsTunnel,
    cache: DnsCache,
    ip_map: Arc<DnsIpMap>,
    /// Questions being resolved. Locked before the cache, never after it.
    flights: Mutex<Flights>,
    queries: Arc<Semaphore>,
}

impl DnsServer {
    /// Creates a server that takes its domain rules from `router` and resolves proxied
    /// names through `group`.
    pub fn new(
        options: DnsOptions,
        router: Router,
        group: Arc<RelayGroup>,
        log: Option<Arc<RingLog>>,
    ) -> Self {
        Self {
            cache: DnsCache::new(options.cache_max_entries, options.cache_max_bytes),
            queries: Arc::new(Semaphore::new(
                options
                    .max_concurrent_queries
                    .clamp(1, Semaphore::MAX_PERMITS),
            )),
            options,
            router,
            tunnel: DnsTunnel::new(group, log),
            ip_map: Arc::default(),
            flights: Mutex::default(),
        }
    }

    /// The names behind recently resolved addresses.
    pub fn ip_map(&self) -> Arc<DnsIpMap> {
        self.ip_map.clone()
    }

    fn is_local(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        !name.contains('.')
            || LOCAL_SUFFIXES
                .into_iter()
                .chain(self.options.local_domains.iter().map(DomainName::as_str))
                .any(|suffix| {
                    name.strip_suffix(suffix)
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
                })
    }

    fn dispatch(&self, question: &wire::Question) -> Dispatch {
        if matches!(question.qtype, wire::TYPE_AXFR | wire::TYPE_IXFR) {
            return Dispatch::Refuse;
        }
        if self.is_local(&question.name) {
            return Dispatch::Forward(DnsView::Local);
        }
        // Names that are not host names cannot have a rule, so they are proxied.
        let table = self.router.snapshot();
        let action = DomainName::parse(&question.name)
            .ok()
            .and_then(|name| table.domains().lookup(&name).cloned());
        match action {
            Some(RouteAction::Reject) => Dispatch::NoSuchName,
            Some(RouteAction::Direct) => Dispatch::Forward(DnsView::Domestic),
            Some(RouteAction::Group(_)) | None => {
                let filtered = match question.qtype {
                    wire::TYPE_AAAA => self.options.filter_aaaa_for_proxy,
                    wire::TYPE_HTTPS | wire::TYPE_SVCB => self.options.filter_https_rr_for_proxy,
                    _ => false,
                };
                if filtered {
                    Dispatch::NoData
                } else {
                    Dispatch::Forward(DnsView::Proxy)
                }
            }
        }
    }

    /// Answers one client message, or returns `None` when it deserves no response.
    /// `over_udp` limits the response to the size the client accepts.
    pub async fn answer(&self, message: &[u8], over_udp: bool) -> Option<Vec<u8>> {
        let query = match Query::parse(message) {
            Ok(query) => query,
            Err(QueryError::Ignore) => return None,
            Err(QueryError::Refuse(rcode)) => return wire::error_response(message, rcode),
        };
        let view = match self.dispatch(&query.question) {
            Dispatch::Refuse => return Some(wire::refused(&query)),
            Dispatch::NoSuchName => return Some(wire::nxdomain(&query, SYNTHETIC_TTL)),
            Dispatch::NoData => return Some(wire::nodata(&query, SYNTHETIC_TTL)),
            Dispatch::Forward(view) => view,
        };
        let Some(CacheHit { answer, age }) = self.resolve(&query, view).await else {
            return Some(wire::servfail(&query));
        };
        self.remember_addresses(&query, &answer, age);
        let limit = if over_udp {
            query.max_udp_response()
        } else {
            wire::MAX_MESSAGE_BYTES
        };
        Some(answer.render(&query, age, limit))
    }

    fn remember_addresses(&self, query: &Query, answer: &Answer, age: u32) {
        if answer.addresses.is_empty() {
            return;
        }
        let Ok(domain) = DomainName::parse(&query.question.name) else {
            return;
        };
        let ttl = answer.min_ttl.unwrap_or(0).saturating_sub(age);
        let ttl = Duration::from_secs(ttl.max(MIN_MAPPING_TTL).into());
        for ip in &answer.addresses {
            self.ip_map.insert(*ip, domain.clone(), ttl);
        }
    }

    fn flights(&self) -> MutexGuard<'_, Flights> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves through the cache. Identical concurrent questions share one upstream
    /// query.
    async fn resolve(&self, query: &Query, view: DnsView) -> Option<CacheHit> {
        let key = CacheKey {
            question: query.question.clone(),
            view,
        };
        let fresh = |resolution: Resolution| resolution.map(|answer| CacheHit { answer, age: 0 });
        loop {
            let (mut flight, leader) = {
                let mut flights = self.flights();
                // Checked under the same lock, so an answer that was just stored is not
                // missed between its flight and the cache.
                if let Some(hit) = self.cache.get(&key) {
                    return Some(hit);
                }
                match flights.entry(key.clone()) {
                    Entry::Occupied(flight) => (flight.get().clone(), None),
                    Entry::Vacant(slot) => {
                        let (sender, receiver) = watch::channel(None);
                        slot.insert(receiver.clone());
                        (receiver, Some(sender))
                    }
                }
            };
            if let Some(sender) = leader {
                let _landing = Landing {
                    server: self,
                    key: &key,
                };
                let resolution = self.forward(query, view).await.map(|mut answer| {
                    answer.shrink();
                    Arc::new(answer)
                });
                if let Some(answer) = &resolution {
                    self.cache.insert(key.clone(), answer.clone());
                }
                let _ = sender.send(Some(resolution.clone()));
                return fresh(resolution);
            }
            // An error means that the leader was cancelled; take its place.
            if let Ok(resolution) = flight.wait_for(Option::is_some).await {
                return fresh(resolution.clone().flatten());
            }
        }
    }

    async fn forward(&self, query: &Query, view: DnsView) -> Option<Answer> {
        match view {
            DnsView::Local => {
                self.query_plain(&[self.options.local_upstream], query)
                    .await
            }
            DnsView::Domestic => {
                self.query_plain(&self.options.domestic_upstreams, query)
                    .await
            }
            DnsView::Proxy => self.tunnel.resolve(query).await.ok(),
        }
    }

    /// Asks plain DNS servers in order until one gives a definite answer.
    async fn query_plain(&self, upstreams: &[SocketAddr], query: &Query) -> Option<Answer> {
        let deadline = Instant::now() + PLAIN_TIMEOUT;
        let mut last = None;
        for _ in 0..PLAIN_ROUNDS {
            for upstream in upstreams {
                // Marked packets may be routed specially, which must not affect loopback.
                let mark = self
                    .options
                    .outbound_mark
                    .filter(|_| !upstream.ip().is_loopback());
                match timeout_at(deadline, exchange_plain(*upstream, query, mark)).await {
                    Ok(Ok(answer))
                        if matches!(answer.rcode, wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) =>
                    {
                        return Some(answer);
                    }
                    Ok(Ok(answer)) => last = Some(answer),
                    Ok(Err(_)) => {}
                    Err(_) => return last,
                }
            }
            if last.is_some() {
                break;
            }
        }
        last
    }

    /// Serves both sockets until one of them fails for good.
    pub async fn serve(self: Arc<Self>, listeners: DnsListeners) -> io::Result<()> {
        let DnsListeners { udp, tcp } = listeners;
        tokio::select! {
            result = self.clone().serve_udp(Arc::new(udp)) => result,
            result = self.serve_tcp(tcp) => result,
        }
    }

    async fn serve_udp(self: Arc<Self>, socket: Arc<UdpSocket>) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut backoff = AcceptBackoff::new();
        // One spare byte reveals datagrams above the limit.
        let mut buffer = vec![0_u8; wire::MAX_MESSAGE_BYTES + 1];
        loop {
            while tasks.try_join_next().is_some() {}
            let (length, peer) = match socket.recv_from(&mut buffer).await {
                Ok(received) => {
                    backoff.reset();
                    received
                }
                // Errors here concern single datagrams or passing resource shortages.
                Err(_) => {
                    sleep(backoff.next_delay()).await;
                    continue;
                }
            };
            // At capacity the query is dropped, and the client retries.
            let Ok(permit) = self.queries.clone().try_acquire_owned() else {
                continue;
            };
            let message = buffer[..length].to_vec();
            let (server, socket) = (self.clone(), socket.clone());
            tasks.spawn(async move {
                let _permit = permit;
                if let Some(response) = server.answer(&message, true).await {
                    let _ = socket.send_to(&response, peer).await;
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut backoff = AcceptBackoff::new();
        let connections = Admission::new("DNS connections", self.options.max_concurrent_queries);
        loop {
            while tasks.try_join_next().is_some() {}
            let (stream, _) = accept_resilient(&listener, &mut backoff).await?;
            let Ok(permit) = connections.try_acquire() else {
                continue;
            };
            let server = self.clone();
            tasks.spawn(async move {
                let _permit = permit;
                server.serve_tcp_client(stream).await;
            });
        }
    }

    async fn serve_tcp_client(&self, mut stream: TcpStream) {
        while let Ok(Ok(Some(message))) =
            timeout(TCP_CLIENT_TIMEOUT, read_dns_frame(&mut stream)).await
        {
            // Every query in progress is bounded in time, so this wait is too.
            let Ok(_permit) = self.queries.acquire().await else {
                return;
            };
            let Some(response) = self.answer(&message, false).await else {
                return;
            };
            let written = timeout(TCP_CLIENT_TIMEOUT, write_dns_frame(&mut stream, &response));
            if !matches!(written.await, Ok(Ok(()))) {
                return;
            }
        }
    }
}

/// Removes a finished or cancelled flight.
struct Landing<'a> {
    server: &'a DnsServer,
    key: &'a CacheKey,
}

impl Drop for Landing<'_> {
    fn drop(&mut self) {
        self.server.flights().remove(self.key);
    }
}

/// Asks one plain DNS server over UDP, and over TCP when the answer is truncated.
async fn exchange_plain(
    server: SocketAddr,
    query: &Query,
    mark: Option<u32>,
) -> io::Result<Answer> {
    let answer = timeout(PLAIN_ATTEMPT_TIMEOUT, exchange_udp(server, query, mark)).await??;
    if !answer.truncated {
        return Ok(answer);
    }
    timeout(PLAIN_ATTEMPT_TIMEOUT, exchange_tcp(server, query, mark)).await?
}

async fn exchange_udp(server: SocketAddr, query: &Query, mark: Option<u32>) -> io::Result<Answer> {
    let unspecified: IpAddr = if server.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    // A fresh socket gives every query an unpredictable source port, and connecting it
    // discards datagrams from anywhere else.
    let socket = UdpSocket::bind((unspecified, 0)).await?;
    socket::apply_mark(&socket, mark)?;
    socket.connect(server).await?;
    let id = random_id();
    socket.send(&query.encode_upstream(id)).await?;
    let mut buffer = vec![0_u8; wire::MAX_MESSAGE_BYTES + 1];
    loop {
        let length = socket.recv(&mut buffer).await?;
        // Keep waiting when a datagram does not answer this very question.
        if let Some(answer) = parse_answer(&buffer[..length], id, query) {
            return Ok(answer);
        }
    }
}

async fn exchange_tcp(server: SocketAddr, query: &Query, mark: Option<u32>) -> io::Result<Answer> {
    let mut stream = socket::connect(server, mark).await?;
    let id = random_id();
    write_dns_frame(&mut stream, &query.encode_upstream(id))
        .await
        .map_err(io::Error::other)?;
    let length = usize::from(stream.read_u16().await?);
    if length > wire::MAX_MESSAGE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = vec![0_u8; length];
    stream.read_exact(&mut message).await?;
    parse_answer(&message, id, query).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn parse_answer(message: &[u8], id: u16, query: &Query) -> Option<Answer> {
    if !message.starts_with(&id.to_be_bytes()) {
        return None;
    }
    Answer::parse(message, &query.question).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        wire::{
            HEADER_BYTES, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A,
            TYPE_AAAA, TYPE_AXFR, TYPE_HTTPS, TYPE_SVCB,
            tests::{query_bytes, response_bytes},
        },
        *,
    };
    use crate::{
        auth::Token,
        routing::{DomainRuleSet, RoutingTable},
        selector::{GroupFailurePolicy, SelectorPolicy},
        transport::{H2StreamOptions, H2StreamTransport},
    };

    struct Upstream {
        address: SocketAddr,
        queries: Arc<AtomicUsize>,
    }

    impl Upstream {
        /// A resolver that waits for `delay` and answers with `rcode` and, on success, one
        /// address ending in `last_octet`.
        async fn start(last_octet: u8, rcode: u8, delay: Duration) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let counter = queries.clone();
            tokio::spawn(async move {
                let mut buffer = [0_u8; 512];
                while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    sleep(delay).await;
                    let ip = [192, 0, 2, last_octet];
                    let records: &[(u16, u32, &[u8])] = if rcode == 0 {
                        &[(TYPE_A, 60, &ip)]
                    } else {
                        &[]
                    };
                    let response = response_bytes(&buffer[..length], rcode, records);
                    let _ = socket.send_to(&response, peer).await;
                }
            });
            Self { address, queries }
        }

        fn count(&self) -> usize {
            self.queries.load(Ordering::SeqCst)
        }
    }

    fn table(direct: &[&str]) -> RoutingTable {
        let mut rules = DomainRuleSet::builder();
        rules.add("ads.example", &RouteAction::Reject).unwrap();
        rules
            .add("work.example", &RouteAction::Group("other".into()))
            .unwrap();
        for name in direct {
            rules.add(name, &RouteAction::Direct).unwrap();
        }
        RoutingTable::new("main").with_domains(rules.build())
    }

    /// A server whose only relay is unreachable.
    fn server(local: SocketAddr, domestic: Vec<SocketAddr>) -> DnsServer {
        // Nothing listens on the discard port.
        let relay = H2StreamTransport::from_options(H2StreamOptions {
            connect_timeout: Duration::from_millis(500),
            ..H2StreamOptions::new(
                "https://127.0.0.1:9",
                Token::parse("a-test-token-longer-than-16-bytes").unwrap(),
            )
        })
        .unwrap();
        let group = RelayGroup::new(
            "main",
            vec![("only".to_owned(), relay.into())],
            SelectorPolicy::default(),
            // Even a fail-open group must not make DNS leak.
            GroupFailurePolicy::Direct,
        )
        .unwrap();
        DnsServer::new(
            DnsOptions {
                local_upstream: local,
                local_domains: vec![DomainName::parse("corp.example").unwrap()],
                ..DnsOptions::new(domestic)
            },
            Router::new(table(&["cn.example"])),
            Arc::new(group),
            None,
        )
    }

    async fn ask(server: &DnsServer, name: &str, qtype: u16) -> Vec<u8> {
        server
            .answer(&query_bytes(7, name, qtype), true)
            .await
            .expect("a response")
    }

    fn rcode(response: &[u8]) -> u8 {
        response[3] & 0x0f
    }

    fn addresses(response: &[u8], name: &str, qtype: u16) -> Vec<IpAddr> {
        let question = Query::parse(&query_bytes(7, name, qtype)).unwrap().question;
        Answer::parse(response, &question).unwrap().addresses
    }

    #[tokio::test]
    async fn questions_reach_only_the_view_they_belong_to() {
        let local = Upstream::start(1, 0, Duration::ZERO).await;
        let domestic = Upstream::start(2, 0, Duration::ZERO).await;
        let server = server(local.address, vec![domestic.address]);

        for (index, name) in [
            "printer",
            "printer.LAN",
            "printer.local",
            "nas.home.arpa",
            "1.1.168.192.in-addr.arpa",
            "git.corp.example",
        ]
        .into_iter()
        .enumerate()
        {
            let response = ask(&server, name, TYPE_A).await;
            assert_eq!(rcode(&response), RCODE_NOERROR, "{name}");
            assert_eq!(local.count(), index + 1, "{name}");
        }
        assert_eq!(domestic.count(), 0);

        let response = ask(&server, "www.cn.example", TYPE_A).await;
        let expected: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(addresses(&response, "www.cn.example", TYPE_A), [expected]);
        assert_eq!(domestic.count(), 1);
        assert_eq!(
            server.ip_map().lookup(expected).unwrap().as_str(),
            "www.cn.example"
        );

        // Rejected and filtered questions are answered without any upstream.
        let response = ask(&server, "www.ads.example", TYPE_A).await;
        assert_eq!(rcode(&response), RCODE_NXDOMAIN);
        for qtype in [TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB] {
            let response = ask(&server, "unknown.example", qtype).await;
            assert_eq!(rcode(&response), RCODE_NOERROR);
            assert_eq!(&response[6..8], &[0, 0], "no answers");
        }
        let response = ask(&server, "cn.example", TYPE_AXFR).await;
        assert_eq!(rcode(&response), RCODE_REFUSED);

        // With the relay down, proxied and unknown names fail instead of leaking. Names
        // that merely resemble a direct or local one, and odd names, are unknown.
        for name in [
            "unknown.example",
            "www.work.example",
            "notcn.example",
            "cn.example.net",
            "printer.xlan",
            "a b.cn.example",
            "",
        ] {
            let response = ask(&server, name, TYPE_A).await;
            assert_eq!(rcode(&response), RCODE_SERVFAIL, "{name:?}");
        }
        assert_eq!((local.count(), domestic.count()), (6, 1));
    }

    #[tokio::test]
    async fn a_rule_change_never_reuses_a_domestic_answer() {
        let domestic = Upstream::start(2, 0, Duration::ZERO).await;
        let server = server(domestic.address, vec![domestic.address]);
        for _ in 0..2 {
            let response = ask(&server, "cn.example", TYPE_A).await;
            assert_eq!(rcode(&response), RCODE_NOERROR);
        }
        assert_eq!(domestic.count(), 1, "the second answer is cached");

        server.router.reload(table(&[]));
        let response = ask(&server, "cn.example", TYPE_A).await;
        assert_eq!(rcode(&response), RCODE_SERVFAIL);
        assert_eq!(domestic.count(), 1);
    }

    #[tokio::test]
    async fn identical_questions_share_one_upstream_query() {
        let domestic = Upstream::start(2, 0, Duration::from_millis(100)).await;
        let server = Arc::new(server(domestic.address, vec![domestic.address]));

        // A cancelled leader hands over to one of the others.
        let leader = tokio::spawn({
            let server = server.clone();
            async move { ask(&server, "cn.example", TYPE_A).await }
        });
        while domestic.count() == 0 {
            tokio::task::yield_now().await;
        }
        let mut clients = JoinSet::new();
        for id in 0..20_u16 {
            let server = server.clone();
            clients.spawn(async move {
                let query = query_bytes(id, "cn.example", TYPE_A);
                (id, server.answer(&query, true).await.unwrap())
            });
        }
        tokio::task::yield_now().await;
        leader.abort();
        while let Some(finished) = clients.join_next().await {
            let (id, response) = finished.unwrap();
            assert_eq!(response[..2], id.to_be_bytes());
            assert_eq!(addresses(&response, "cn.example", TYPE_A).len(), 1);
        }
        assert_eq!(domestic.count(), 2);
        assert!(server.flights().is_empty());
    }

    #[tokio::test]
    async fn plain_queries_fail_over_to_the_next_server() {
        let failing = Upstream::start(1, RCODE_SERVFAIL, Duration::ZERO).await;
        let refusing = Upstream::start(1, RCODE_REFUSED, Duration::ZERO).await;
        let working = Upstream::start(3, 0, Duration::ZERO).await;
        let local = failing.address;
        let server_with = |domestic| server(local, domestic);

        let response = ask(
            &server_with(vec![failing.address, refusing.address, working.address]),
            "cn.example",
            TYPE_A,
        )
        .await;
        assert_eq!(rcode(&response), RCODE_NOERROR);
        // Without a working server, the last error is reported.
        let response = ask(
            &server_with(vec![failing.address, refusing.address]),
            "cn.example",
            TYPE_A,
        )
        .await;
        assert_eq!(rcode(&response), RCODE_REFUSED);
    }

    #[tokio::test]
    async fn truncated_answers_are_fetched_over_tcp() {
        // Larger than a UDP response may be for a client without EDNS.
        let records = vec![(TYPE_A, 60, &[192, 0, 2, 9][..]); 60];
        let upstream = DnsListeners::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        tokio::spawn({
            let records = records.clone();
            async move {
                let mut buffer = [0_u8; 512];
                let (length, peer) = upstream.udp.recv_from(&mut buffer).await.unwrap();
                let mut response = response_bytes(&buffer[..length], 0, &[]);
                response[2] |= 0x02;
                upstream.udp.send_to(&response, peer).await.unwrap();
                let (mut stream, _) = upstream.tcp.accept().await.unwrap();
                let query = read_dns_frame(&mut stream).await.unwrap().unwrap();
                let response = response_bytes(&query, 0, &records);
                write_dns_frame(&mut stream, &response).await.unwrap();
            }
        });

        let listeners = DnsListeners::bind("127.0.0.1:0").await.unwrap();
        let listen = listeners.local_addr().unwrap();
        let task = tokio::spawn(Arc::new(server(address, vec![address])).serve(listeners));

        // The client is told to use TCP as well, where the full answer fits.
        let query = query_bytes(5, "cn.example", TYPE_A);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(listen).await.unwrap();
        socket.send(&query).await.unwrap();
        let mut buffer = [0_u8; 4096];
        let length = socket.recv(&mut buffer).await.unwrap();
        assert_eq!(length, query.len());
        assert_ne!(buffer[2] & 0x02, 0);

        let mut stream = TcpStream::connect(listen).await.unwrap();
        for _ in 0..2 {
            write_dns_frame(&mut stream, &query).await.unwrap();
            let response = read_dns_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(addresses(&response, "cn.example", TYPE_A).len(), 60);
        }

        // Malformed messages get an error, and responses get nothing.
        let mut broken = query.clone();
        broken[5] = 0;
        socket.send(&broken).await.unwrap();
        assert_eq!(socket.recv(&mut buffer).await.unwrap(), HEADER_BYTES);
        assert_eq!(buffer[3] & 0x0f, wire::RCODE_FORMERR);
        task.abort();
    }
}
