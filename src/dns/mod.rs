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
//! Every relay group has its own tunnel. Names with a rule for a group use the tunnel of that
//! group, and all others the one of the default group for DNS. Each tunnel has its own limit
//! for concurrent queries, so a slow or dead relay never keeps local names, domestic names,
//! or names of another group from being resolved.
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
    sync::watch,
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

use cache::RecentFailures;
pub use cache::{CacheHit, CacheKey, DnsCache, DnsIpMap, DnsView};
use tunnel::DnsTunnel;
use wire::{Answer, Query, QueryError};

/// Default listen address, for use on a single computer. Configurations with a transparent
/// inbound must set another one, because redirected packets never arrive on loopback. Port
/// 5353 is avoided because mDNS uses it.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:5354";
pub const DEFAULT_DIRECT_QUERIES: usize = 64;
pub const DEFAULT_PROXY_QUERIES: usize = 64;
/// A name that the server answers by itself with an empty `NOERROR` response, so that
/// [`probe`] can tell whether it works independently of any upstream resolver.
pub const HEALTH_PROBE_NAME: &str = "health.qiankui.internal";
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
/// Time after which an unanswered health probe is sent again.
const PROBE_RESEND: Duration = Duration::from_secs(1);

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
    /// Limit for concurrent queries about local and domestic names.
    pub max_direct_queries: usize,
    /// Limit for concurrent queries about proxied names, for each relay group.
    pub max_proxy_queries: usize,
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
            max_direct_queries: DEFAULT_DIRECT_QUERIES,
            max_proxy_queries: DEFAULT_PROXY_QUERIES,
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
    Servfail,
    NoSuchName,
    NoData,
    Forward(DnsView),
}

/// A client message after everything that needs no upstream resolver.
enum Prepared {
    /// The response, if the message deserves one.
    Done(Option<Vec<u8>>),
    Ask(Query, DnsView),
}

/// `None` when every upstream failed.
type Resolution = Option<Arc<Answer>>;
type Flights = HashMap<CacheKey, watch::Receiver<Option<Resolution>>>;

/// The encrypted resolver of one relay group.
struct ProxyResolver {
    tunnel: DnsTunnel,
    queries: Admission,
}

impl ProxyResolver {
    fn new(group: Arc<RelayGroup>, options: &DnsOptions, log: Option<Arc<RingLog>>) -> Self {
        Self {
            tunnel: DnsTunnel::new(group, log),
            queries: Admission::new("proxied DNS queries", options.max_proxy_queries),
        }
    }
}

pub struct DnsServer {
    options: DnsOptions,
    router: Router,
    /// Indexed by the slot in [`DnsView::Proxy`]. Slot 0, the default, always exists.
    proxies: Vec<ProxyResolver>,
    /// The slots of the groups that can resolve names.
    slots: HashMap<String, u16>,
    log: Option<Arc<RingLog>>,
    cache: DnsCache,
    /// Proxied questions that the tunnel could not answer moments ago.
    failures: RecentFailures,
    ip_map: Arc<DnsIpMap>,
    /// Questions being resolved. Locked before the cache, never after it.
    flights: Mutex<Flights>,
    direct_queries: Admission,
}

impl DnsServer {
    /// Creates a server that takes its domain rules from `router` and resolves proxied
    /// names through `group`. See [`Self::with_groups`] for rules that name other groups.
    pub fn new(
        options: DnsOptions,
        router: Router,
        group: Arc<RelayGroup>,
        log: Option<Arc<RingLog>>,
    ) -> Self {
        let mut slots = HashMap::new();
        if group.supports_dns() {
            slots.insert(group.name().to_owned(), 0);
        }
        Self {
            cache: DnsCache::new(options.cache_max_entries, options.cache_max_bytes),
            failures: RecentFailures::new(),
            direct_queries: Admission::new("direct DNS queries", options.max_direct_queries),
            slots,
            proxies: vec![ProxyResolver::new(group, &options, log.clone())],
            options,
            router,
            log,
            ip_map: Arc::default(),
            flights: Mutex::default(),
        }
    }

    /// Resolves names whose domain rule selects one of `groups` through that group. Groups
    /// without an `h2-stream` member cannot carry DNS and return SERVFAIL for those names.
    pub fn with_groups<'a>(
        mut self,
        groups: impl IntoIterator<Item = &'a Arc<RelayGroup>>,
    ) -> Self {
        for group in groups {
            if !group.supports_dns() || self.slots.contains_key(group.name()) {
                continue;
            }
            let Ok(slot) = u16::try_from(self.proxies.len()) else {
                break;
            };
            self.slots.insert(group.name().to_owned(), slot);
            self.proxies.push(ProxyResolver::new(
                group.clone(),
                &self.options,
                self.log.clone(),
            ));
        }
        self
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
        if *question.name == *HEALTH_PROBE_NAME {
            return Dispatch::NoData;
        }
        if self.is_local(&question.name) {
            return Dispatch::Forward(DnsView::Local);
        }
        // Names that are not host names cannot have a rule, so they are proxied.
        let table = self.router.snapshot();
        let action = DomainName::parse(&question.name)
            .ok()
            .and_then(|name| table.domains().lookup(&name));
        match action {
            Some(RouteAction::Reject) => Dispatch::NoSuchName,
            Some(RouteAction::Direct) => Dispatch::Forward(DnsView::Domestic),
            Some(RouteAction::Group(_)) | None => {
                let slot = match action {
                    // The name is empty if the rule selects the default group.
                    Some(RouteAction::Group(name)) if !name.is_empty() => {
                        let Some(&slot) = self.slots.get(name) else {
                            return Dispatch::Servfail;
                        };
                        slot
                    }
                    _ => 0,
                };
                let filtered = match question.qtype {
                    wire::TYPE_AAAA => self.options.filter_aaaa_for_proxy,
                    wire::TYPE_HTTPS | wire::TYPE_SVCB => self.options.filter_https_rr_for_proxy,
                    // The answer would include the filtered types.
                    wire::TYPE_ANY => {
                        self.options.filter_aaaa_for_proxy || self.options.filter_https_rr_for_proxy
                    }
                    _ => false,
                };
                if filtered {
                    Dispatch::NoData
                } else {
                    Dispatch::Forward(DnsView::Proxy(slot))
                }
            }
        }
    }

    /// Answers one client message, or returns `None` when it deserves no response.
    /// `over_udp` limits the response to the size the client accepts.
    pub async fn answer(&self, message: &[u8], over_udp: bool) -> Option<Vec<u8>> {
        match self.prepare(message, over_udp) {
            Prepared::Done(response) => response,
            Prepared::Ask(query, view) => Some(self.ask(&query, view, over_udp).await),
        }
    }

    /// Answers a message as far as that is possible without asking an upstream resolver.
    fn prepare(&self, message: &[u8], over_udp: bool) -> Prepared {
        let query = match Query::parse(message) {
            Ok(query) => query,
            Err(QueryError::Ignore) => return Prepared::Done(None),
            Err(QueryError::Refuse(rcode)) => {
                return Prepared::Done(wire::error_response(message, rcode));
            }
        };
        let response = match self.dispatch(&query.question) {
            Dispatch::Refuse => wire::refused(&query),
            Dispatch::Servfail => wire::servfail(&query),
            Dispatch::NoSuchName => wire::nxdomain(&query, SYNTHETIC_TTL),
            Dispatch::NoData => wire::nodata(&query, SYNTHETIC_TTL),
            Dispatch::Forward(view) => {
                let key = CacheKey {
                    question: query.question.clone(),
                    view,
                };
                match self.recall(&key) {
                    Some(resolution) => self.respond(&query, resolution, over_udp),
                    None => return Prepared::Ask(query, view),
                }
            }
        };
        Prepared::Done(Some(response))
    }

    /// Answers a query with the help of the resolvers of `view`.
    async fn ask(&self, query: &Query, view: DnsView, over_udp: bool) -> Vec<u8> {
        let resolution = self.resolve(query, view).await;
        self.respond(query, resolution, over_udp)
    }

    fn respond(&self, query: &Query, resolution: Option<CacheHit>, over_udp: bool) -> Vec<u8> {
        let Some(CacheHit { answer, age }) = resolution else {
            return wire::servfail(query);
        };
        self.remember_addresses(query, &answer, age);
        let limit = if over_udp {
            query.max_udp_response()
        } else {
            wire::MAX_MESSAGE_BYTES
        };
        answer.render(query, age, limit)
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

    /// What is already known about a question: an answer, or `Some(None)` when asking for
    /// it failed moments ago.
    fn recall(&self, key: &CacheKey) -> Option<Option<CacheHit>> {
        let hit = self.cache.get(key);
        if hit.is_some() || self.failures.contains(key) {
            Some(hit)
        } else {
            None
        }
    }

    fn admission(&self, view: DnsView) -> &Admission {
        match view {
            DnsView::Local | DnsView::Domestic => &self.direct_queries,
            DnsView::Proxy(slot) => &self.proxy(slot).queries,
        }
    }

    fn proxy(&self, slot: u16) -> &ProxyResolver {
        &self.proxies[usize::from(slot)]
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
                if let Some(resolution) = self.recall(&key) {
                    return resolution;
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
                match &resolution {
                    Some(answer) => self.cache.insert(key.clone(), answer.clone()),
                    None if matches!(view, DnsView::Proxy(_)) => self.failures.insert(key.clone()),
                    None => {}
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
            DnsView::Proxy(slot) => self.proxy(slot).tunnel.resolve(query).await.ok(),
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
            let (query, view) = match self.prepare(&buffer[..length], true) {
                Prepared::Ask(query, view) => (query, view),
                Prepared::Done(response) => {
                    if let Some(response) = response {
                        // Never waits; if the socket is congested, the client retries.
                        let _ = socket.try_send_to(&response, peer);
                    }
                    continue;
                }
            };
            // At the capacity of its view the query is dropped, and the client retries.
            let Ok(permit) = self.admission(view).try_acquire() else {
                continue;
            };
            let (server, socket) = (self.clone(), socket.clone());
            tasks.spawn(async move {
                let _permit = permit;
                let response = server.ask(&query, view, true).await;
                let _ = socket.send_to(&response, peer).await;
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut backoff = AcceptBackoff::new();
        // More than all query limits together, so that clients waiting for proxied names
        // leave room for others.
        let limits = [&self.direct_queries]
            .into_iter()
            .chain(self.proxies.iter().map(|proxy| &proxy.queries));
        let queries = limits.fold(0, |sum: usize, limit| sum.saturating_add(limit.capacity()));
        let connections = Admission::new("DNS connections", queries.saturating_mul(2));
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
            let response = match self.prepare(&message, false) {
                Prepared::Done(Some(response)) => response,
                Prepared::Done(None) => return,
                // Failing at once, because waiting clients would use up the connections.
                Prepared::Ask(query, view) => match self.admission(view).try_acquire() {
                    Ok(_permit) => self.ask(&query, view, false).await,
                    Err(_) => wire::servfail(&query),
                },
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

/// Asks the [`DnsServer`] at `address` about [`HEALTH_PROBE_NAME`] over UDP until it answers.
/// The caller limits the time. No upstream resolver is involved.
pub async fn probe(address: SocketAddr) -> io::Result<()> {
    let name = DomainName::parse(HEALTH_PROBE_NAME).map_err(io::Error::other)?;
    let query = Query::new(&name, wire::TYPE_A);
    loop {
        // Every attempt uses a fresh socket and message ID.
        if let Ok(answer) = timeout(PROBE_RESEND, exchange_udp(address, &query, None)).await {
            return match answer?.rcode {
                wire::RCODE_NOERROR => Ok(()),
                rcode => Err(io::Error::other(format!("response code {rcode}"))),
            };
        }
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
            TYPE_AAAA, TYPE_ANY, TYPE_AXFR, TYPE_HTTPS, TYPE_SVCB,
            tests::{query_bytes, response_bytes},
        },
        *,
    };
    use crate::{
        auth::Token,
        routing::{DomainRuleSet, RoutingTable},
        selector::{GroupFailurePolicy, SelectorPolicy},
        transport::{Carrier, H2StreamOptions, H2StreamTransport, HttpConnectTransport},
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
        server_with_relay(9, Duration::from_millis(500), local, domestic)
    }

    fn server_with_relay(
        relay_port: u16,
        connect_timeout: Duration,
        local: SocketAddr,
        domestic: Vec<SocketAddr>,
    ) -> DnsServer {
        let relay = H2StreamTransport::from_options(H2StreamOptions {
            connect_timeout,
            ..H2StreamOptions::new(
                format!("https://127.0.0.1:{relay_port}"),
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
        for qtype in [TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB, TYPE_ANY] {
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
    async fn a_stalled_tunnel_never_starves_other_names() {
        const QUICK: Duration = Duration::from_secs(2);
        let local = Upstream::start(1, 0, Duration::ZERO).await;
        let domestic = Upstream::start(2, 0, Duration::ZERO).await;
        // This relay accepts connections but never says anything.
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Arc::new(server_with_relay(
            relay.local_addr().unwrap().port(),
            Duration::from_secs(60),
            local.address,
            vec![domestic.address],
        ));
        let listeners = DnsListeners::bind("127.0.0.1:0").await.unwrap();
        let listen = listeners.local_addr().unwrap();
        let task = tokio::spawn(server.clone().serve(listeners));

        // Twice as many proxied questions as there are slots for them, over UDP and TCP.
        let flood = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        flood.connect(listen).await.unwrap();
        let mut streams = Vec::new();
        for id in 0..DEFAULT_PROXY_QUERIES as u16 {
            let query = query_bytes(id, &format!("a{id}.example"), TYPE_A);
            flood.send(&query).await.unwrap();
            let mut stream = TcpStream::connect(listen).await.unwrap();
            let query = query_bytes(id, &format!("b{id}.example"), TYPE_A);
            write_dns_frame(&mut stream, &query).await.unwrap();
            streams.push(stream);
        }
        timeout(QUICK, async {
            while server.proxies[0].queries.available() > 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the proxied questions take every slot");

        let started = Instant::now();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(listen).await.unwrap();
        for index in 0..20 {
            // Distinct names, so that the cache does not help.
            for (name, last) in [
                (format!("a{index}.cn.example"), 2),
                (format!("printer{index}.lan"), 1),
            ] {
                socket.send(&query_bytes(7, &name, TYPE_A)).await.unwrap();
                let mut buffer = [0_u8; 512];
                let length = timeout(QUICK, socket.recv(&mut buffer))
                    .await
                    .expect("an immediate answer")
                    .unwrap();
                assert_eq!(
                    addresses(&buffer[..length], &name, TYPE_A),
                    [IpAddr::from([192, 0, 2, last])]
                );
            }
        }
        let mut stream = TcpStream::connect(listen).await.unwrap();
        let query = query_bytes(7, "tcp.cn.example", TYPE_A);
        write_dns_frame(&mut stream, &query).await.unwrap();
        let response = timeout(QUICK, read_dns_frame(&mut stream)).await.unwrap();
        assert_eq!(rcode(&response.unwrap().unwrap()), RCODE_NOERROR);
        timeout(QUICK, probe(listen)).await.unwrap().unwrap();
        assert!(started.elapsed() < QUICK);
        assert_eq!(server.proxies[0].queries.available(), 0, "still stalled");
        task.abort();
    }

    #[tokio::test]
    async fn every_group_has_its_own_view_and_limit() {
        let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let token = || Token::parse("a-test-token-longer-than-16-bytes").unwrap();
        let group = |name: &str, carrier: Carrier| {
            let members = vec![("only".to_owned(), carrier)];
            let (policy, on_failure) = (SelectorPolicy::default(), GroupFailurePolicy::Reject);
            Arc::new(RelayGroup::new(name, members, policy, on_failure).unwrap())
        };
        let endpoint = "https://127.0.0.1:9";
        let h2 = H2StreamTransport::from_options(H2StreamOptions::new(endpoint, token())).unwrap();
        let h1 = HttpConnectTransport::new(endpoint, token(), None, false, Duration::from_secs(1));
        let groups = [
            group("main", h2.clone().into()),
            group("other", h2.into()),
            group("legacy", h1.unwrap().into()),
        ];
        let server = server(nowhere, vec![nowhere]).with_groups(&groups);
        assert_eq!(server.proxies.len(), 2, "main is the default already");

        let mut rules = DomainRuleSet::builder();
        for (name, action) in [
            ("other.example", RouteAction::Group("other".into())),
            ("main.example", RouteAction::Group("main".into())),
            ("legacy.example", RouteAction::Group("legacy".into())),
            ("default.example", RouteAction::default_group()),
        ] {
            rules.add(name, &action).unwrap();
        }
        server
            .router
            .reload(RoutingTable::new("main").with_domains(rules.build()));
        for (name, slot) in [
            ("www.other.example", 1),
            ("main.example", 0),
            ("default.example", 0),
            ("unknown.example", 0),
        ] {
            let query = Query::parse(&query_bytes(7, name, TYPE_A)).unwrap();
            assert_eq!(
                server.dispatch(&query.question),
                Dispatch::Forward(DnsView::Proxy(slot)),
                "{name}"
            );
        }
        let query = query_bytes(7, "legacy.example", TYPE_AAAA);
        assert_eq!(
            rcode(&server.answer(&query, true).await.unwrap()),
            RCODE_SERVFAIL
        );

        // Questions stuck on one group take no slots from another.
        let stuck: Vec<_> = (0..DEFAULT_PROXY_QUERIES)
            .map(|_| server.admission(DnsView::Proxy(0)).try_acquire().unwrap())
            .collect();
        assert!(server.admission(DnsView::Proxy(0)).try_acquire().is_err());
        assert!(server.admission(DnsView::Proxy(1)).try_acquire().is_ok());
        drop(stuck);
    }

    #[tokio::test]
    async fn failed_proxied_questions_are_not_retried_at_once() {
        let domestic = Upstream::start(2, RCODE_SERVFAIL, Duration::ZERO).await;
        // This relay hangs up on every connection.
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = server_with_relay(
            relay.local_addr().unwrap().port(),
            Duration::from_secs(5),
            domestic.address,
            vec![domestic.address],
        );
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            while relay.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        let response = ask(&server, "unknown.example", TYPE_A).await;
        assert_eq!(rcode(&response), RCODE_SERVFAIL);
        let attempts = connections.load(Ordering::SeqCst);
        assert!(attempts > 0);
        for id in 0..10 {
            // Known to fail, so no slot is needed.
            let query = query_bytes(id, "unknown.example", TYPE_A);
            let Prepared::Done(Some(response)) = server.prepare(&query, true) else {
                panic!("the question is asked again");
            };
            assert_eq!(rcode(&response), RCODE_SERVFAIL);
            assert_eq!(response[..2], id.to_be_bytes());
        }
        assert_eq!(connections.load(Ordering::SeqCst), attempts);

        // Failures of plain resolvers are not remembered.
        for asked in [1, 2] {
            ask(&server, "cn.example", TYPE_A).await;
            assert_eq!(domestic.count(), asked);
        }
    }

    #[tokio::test]
    async fn the_health_probe_needs_no_upstream() {
        // Every upstream is unreachable.
        let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let listeners = DnsListeners::bind("127.0.0.1:0").await.unwrap();
        let listen = listeners.local_addr().unwrap();
        let task = tokio::spawn(Arc::new(server(nowhere, vec![nowhere])).serve(listeners));
        let limit = Duration::from_secs(5);
        timeout(limit, probe(listen)).await.unwrap().unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!matches!(timeout(limit, probe(listen)).await, Ok(Ok(()))));

        // Another resolver does not know the name.
        let other = Upstream::start(1, RCODE_NXDOMAIN, Duration::ZERO).await;
        assert!(timeout(limit, probe(other.address)).await.unwrap().is_err());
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
    async fn a_rule_for_an_unregistered_group_asks_nobody() {
        let local = Upstream::start(1, 0, Duration::ZERO).await;
        let domestic = Upstream::start(2, 0, Duration::ZERO).await;
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        relay.set_nonblocking(true).unwrap();
        // "work.example" goes to the group "other", which this server does not have.
        let server = server_with_relay(
            relay.local_addr().unwrap().port(),
            Duration::from_secs(60),
            local.address,
            vec![domestic.address],
        );
        for qtype in [TYPE_A, TYPE_AAAA, TYPE_HTTPS] {
            let response = ask(&server, "www.work.example", qtype).await;
            assert_eq!(rcode(&response), RCODE_SERVFAIL, "{qtype}");
        }
        assert_eq!((local.count(), domestic.count()), (0, 0));
        // Not even the default group was tried.
        assert_eq!(
            relay.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn any_queries_are_filtered_when_either_filter_is_on() {
        let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for (aaaa, https) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut server = server(nowhere, vec![nowhere]);
            server.options.filter_aaaa_for_proxy = aaaa;
            server.options.filter_https_rr_for_proxy = https;
            for (name, qtype, filtered) in [
                ("proxied.example", TYPE_ANY, aaaa || https),
                ("proxied.example", TYPE_AAAA, aaaa),
                ("proxied.example", TYPE_HTTPS, https),
                ("proxied.example", TYPE_SVCB, https),
                ("proxied.example", TYPE_A, false),
                // Only proxied names are filtered.
                ("cn.example", TYPE_ANY, false),
                ("printer.lan", TYPE_ANY, false),
            ] {
                let query = Query::parse(&query_bytes(7, name, qtype)).unwrap();
                let dispatch = server.dispatch(&query.question);
                assert_eq!(
                    dispatch == Dispatch::NoData,
                    filtered,
                    "AAAA {aaaa}, HTTPS {https}: {name} {qtype} -> {dispatch:?}"
                );
                assert!(matches!(dispatch, Dispatch::NoData | Dispatch::Forward(_)));
            }
        }
    }

    /// What a resolver does with the TCP retry of an answer that it truncated.
    #[derive(Clone, Copy, Debug)]
    enum TcpRetry {
        Refused,
        Reset,
        WrongId,
    }

    /// A resolver whose UDP answers are truncated, partial address included.
    async fn truncating_upstream(retry: TcpRetry) -> (SocketAddr, Arc<AtomicUsize>) {
        // Both protocols on one port; another socket may hold the TCP side of it.
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tcp = tokio::net::TcpSocket::new_v4().unwrap();
            if tcp.bind(udp.local_addr().unwrap()).is_ok() {
                break (udp, tcp);
            }
        };
        let address = udp.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        tokio::spawn(async move {
            // A bound socket that does not listen refuses connections.
            let (_refusing, listener) = match retry {
                TcpRetry::Refused => (Some(tcp), None),
                _ => (None, Some(tcp.listen(8).unwrap())),
            };
            let serve_tcp = async {
                let Some(listener) = listener else {
                    return std::future::pending::<()>().await;
                };
                while let Ok((mut stream, _)) = listener.accept().await {
                    let query = read_dns_frame(&mut stream).await.unwrap().unwrap();
                    match retry {
                        TcpRetry::Reset => socket::abort_on_close(&stream),
                        _ => {
                            let ip = [192, 0, 2, 66];
                            let mut response = response_bytes(&query, 0, &[(TYPE_A, 60, &ip)]);
                            response[1] ^= 1;
                            write_dns_frame(&mut stream, &response).await.unwrap();
                        }
                    }
                }
            };
            let serve_udp = async {
                let mut buffer = [0_u8; 512];
                while let Ok((length, peer)) = udp.recv_from(&mut buffer).await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let ip = [192, 0, 2, 1];
                    let mut response = response_bytes(&buffer[..length], 0, &[(TYPE_A, 60, &ip)]);
                    response[2] |= 0x02;
                    let _ = udp.send_to(&response, peer).await;
                }
            };
            tokio::join!(serve_tcp, serve_udp);
        });
        (address, queries)
    }

    #[tokio::test]
    async fn a_failed_tcp_retry_moves_on_and_never_caches_the_truncated_answer() {
        for retry in [TcpRetry::Refused, TcpRetry::Reset, TcpRetry::WrongId] {
            let (broken, asked) = truncating_upstream(retry).await;
            let working = Upstream::start(3, 0, Duration::ZERO).await;
            let expected: IpAddr = "192.0.2.3".parse().unwrap();

            let failing_over = server(broken, vec![broken, working.address]);
            for _ in 0..2 {
                let response = ask(&failing_over, "cn.example", TYPE_A).await;
                assert_eq!(
                    addresses(&response, "cn.example", TYPE_A),
                    [expected],
                    "{retry:?}"
                );
            }
            // The second answer came from the cache.
            assert_eq!(asked.load(Ordering::SeqCst), 1, "{retry:?}");
            assert_eq!(working.count(), 1, "{retry:?}");

            // Without another resolver there is no answer, and nothing to remember.
            let alone = server(broken, vec![broken]);
            for round in 1..=2 {
                let response = ask(&alone, "cn.example", TYPE_A).await;
                assert_eq!(rcode(&response), RCODE_SERVFAIL, "{retry:?}");
                assert_eq!(&response[6..8], &[0, 0], "{retry:?}: no answers");
                assert_eq!(
                    asked.load(Ordering::SeqCst),
                    1 + round * PLAIN_ROUNDS,
                    "{retry:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn only_the_answer_to_this_very_query_is_accepted() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server = server(address, vec![address]);
        let resolver = async {
            let mut buffer = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..length];
            let id = u16::from_be_bytes([query[0], query[1]]);
            let answer =
                |query: &[u8], last| response_bytes(query, 0, &[(TYPE_A, 60, &[192, 0, 2, last])]);
            let other_id = answer(&query_bytes(id ^ 1, "cn.example", TYPE_A), 66);
            let other_name = answer(&query_bytes(id, "other.example", TYPE_A), 77);
            for response in [other_id, other_name, answer(query, 1)] {
                upstream.send_to(&response, peer).await.unwrap();
            }
        };
        let (response, ()) = tokio::join!(ask(&server, "cn.example", TYPE_A), resolver);
        let expected: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(addresses(&response, "cn.example", TYPE_A), [expected]);
        // The first query was enough.
        let mut buffer = [0_u8; 512];
        assert_eq!(
            upstream.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn a_waiting_question_takes_over_from_a_cancelled_one() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server = Arc::new(server(address, vec![address]));
        let mut buffer = [0_u8; 512];

        let leader = tokio::spawn({
            let server = server.clone();
            async move { ask(&server, "cn.example", TYPE_A).await }
        });
        upstream.recv_from(&mut buffer).await.unwrap();
        let mut waiter = std::pin::pin!(ask(&server, "cn.example", TYPE_A));
        // Polled once, so that it is waiting on the leader before the leader goes.
        tokio::select! {
            biased;
            _ = &mut waiter => panic!("nothing has answered yet"),
            () = std::future::ready(()) => {}
        }
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());

        let (length, peer) = tokio::select! {
            received = upstream.recv_from(&mut buffer) => received.unwrap(),
            _ = &mut waiter => panic!("nothing has answered yet"),
        };
        let response = response_bytes(&buffer[..length], 0, &[(TYPE_A, 60, &[192, 0, 2, 1])]);
        upstream.send_to(&response, peer).await.unwrap();
        assert_eq!(addresses(&waiter.await, "cn.example", TYPE_A).len(), 1);
        assert_eq!(
            upstream.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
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
