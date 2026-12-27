//! Relay endpoint resolution that does not depend on the system resolver.
//!
//! When the local machine (or router) points its system DNS at the gateway that
//! Qiankui itself provides, resolving the relay through system DNS can deadlock.
//! [`BootstrapResolver`] avoids that by using, in order of preference:
//!
//! 1. explicit `static_addrs`, returned without any DNS query;
//! 2. explicit `bootstrap_dns` servers, queried directly over UDP with a minimal,
//!    self-contained A/AAAA codec;
//! 3. the system resolver, when neither of the above is configured.
//!
//! Bootstrap answers are cached per host for their (clamped) TTL. When every bootstrap
//! server is transiently unreachable, the last known good answer is served instead.
//! Concurrent lookups of the same host share a single in-flight query.

use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::{BuildHasher, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::Mutex as AsyncMutex,
    time::{Instant, timeout_at},
};

use crate::{error::TransportError, socket};

/// Largest DNS response accepted over UDP.
pub const MAX_DNS_RESPONSE_BYTES: usize = 4096;
const MAX_CACHED_HOSTS: usize = 256;
const MAX_INFLIGHT_HOSTS: usize = 64;
const MAX_NAME_JUMPS: usize = 32;
const SECOND_ANSWER_GRACE: Duration = Duration::from_millis(100);
const STAGE: &str = "bootstrap_dns";

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

#[derive(Clone, Debug)]
pub struct BootstrapOptions {
    /// Fixed relay socket addresses. When non-empty, no DNS query is ever made.
    pub static_addrs: Vec<SocketAddr>,
    /// DNS servers queried directly over UDP, in order.
    pub bootstrap_dns: Vec<SocketAddr>,
    /// Time allowed for one bootstrap server before the next one is tried.
    pub query_timeout: Duration,
    /// Lower bound applied to answer TTLs.
    pub min_ttl: Duration,
    /// Upper bound applied to answer TTLs.
    pub max_ttl: Duration,
    /// How long an expired answer may still be served when every server fails.
    pub max_stale: Duration,
    /// Linux `SO_MARK` for queries to the bootstrap DNS servers.
    pub outbound_mark: Option<u32>,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            static_addrs: Vec::new(),
            bootstrap_dns: Vec::new(),
            query_timeout: Duration::from_secs(2),
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(3600),
            max_stale: Duration::from_secs(24 * 3600),
            outbound_mark: None,
        }
    }
}

struct CacheEntry {
    addrs: Vec<IpAddr>,
    fresh_until: Instant,
    stale_until: Instant,
}

pub struct BootstrapResolver {
    options: BootstrapOptions,
    cache: Mutex<HashMap<String, CacheEntry>>,
    flights: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl std::fmt::Debug for BootstrapResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BootstrapResolver")
            .field("static_addrs", &self.options.static_addrs)
            .field("bootstrap_dns", &self.options.bootstrap_dns)
            .finish_non_exhaustive()
    }
}

impl BootstrapResolver {
    pub fn new(options: BootstrapOptions) -> Result<Self, TransportError> {
        if options.query_timeout.is_zero() {
            return Err(TransportError::InvalidConfig(
                "bootstrap DNS query timeout must be greater than zero".into(),
            ));
        }
        if options.min_ttl > options.max_ttl {
            return Err(TransportError::InvalidConfig(
                "bootstrap DNS minimum TTL exceeds the maximum TTL".into(),
            ));
        }
        if options
            .static_addrs
            .iter()
            .chain(&options.bootstrap_dns)
            .any(|address| address.port() == 0)
        {
            return Err(TransportError::InvalidConfig(
                "static and bootstrap DNS addresses must include a non-zero port".into(),
            ));
        }
        Ok(Self {
            options,
            cache: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
        })
    }

    /// A resolver that defers to the system resolver.
    pub fn system() -> Self {
        Self::new(BootstrapOptions::default()).expect("default bootstrap options are valid")
    }

    pub fn options(&self) -> &BootstrapOptions {
        &self.options
    }

    /// Resolves `host` to socket addresses, honoring the shared `deadline`.
    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<Vec<SocketAddr>, TransportError> {
        if !self.options.static_addrs.is_empty() {
            return Ok(self.options.static_addrs.clone());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.options.bootstrap_dns.is_empty() {
            return system_lookup(&host, port, deadline).await;
        }

        let with_port = |addrs: Vec<IpAddr>| {
            addrs
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect::<Vec<_>>()
        };
        if let Some(addrs) = self.cached(&host, Instant::now(), false) {
            return Ok(with_port(addrs));
        }

        let lease = self.lease(&host)?;
        let _guard = match timeout_at(deadline, lease.flight.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                return self
                    .cached(&host, Instant::now(), true)
                    .map(with_port)
                    .ok_or(TransportError::DeadlineExceeded { stage: STAGE });
            }
        };
        // Another caller may have completed the query while this one waited.
        if let Some(addrs) = self.cached(&host, Instant::now(), false) {
            return Ok(with_port(addrs));
        }

        match self.query_servers(&host, deadline).await {
            Ok((addrs, ttl)) => {
                self.store(&host, addrs.clone(), ttl);
                Ok(with_port(addrs))
            }
            Err(error) => self
                .extend_stale_grace(&host, Instant::now())
                .map(with_port)
                .ok_or(error),
        }
    }

    fn extend_stale_grace(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let mut cache = self.cache.lock().expect("bootstrap cache lock poisoned");
        let entry = cache.get_mut(host)?;
        if now >= entry.stale_until {
            return None;
        }
        let grace = self.options.min_ttl.max(Duration::from_secs(5));
        entry.fresh_until = (now + grace).min(entry.stale_until);
        Some(entry.addrs.clone())
    }

    fn cached(&self, host: &str, now: Instant, allow_stale: bool) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().expect("bootstrap cache lock poisoned");
        let entry = cache.get(host)?;
        let valid_until = if allow_stale {
            entry.stale_until
        } else {
            entry.fresh_until
        };
        (now < valid_until).then(|| entry.addrs.clone())
    }

    fn store(&self, host: &str, addrs: Vec<IpAddr>, ttl: u32) {
        let now = Instant::now();
        let ttl =
            Duration::from_secs(u64::from(ttl)).clamp(self.options.min_ttl, self.options.max_ttl);
        let mut cache = self.cache.lock().expect("bootstrap cache lock poisoned");
        if cache.len() >= MAX_CACHED_HOSTS && !cache.contains_key(host) {
            cache.retain(|_, entry| entry.stale_until > now);
            if cache.len() >= MAX_CACHED_HOSTS
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.stale_until)
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            host.to_owned(),
            CacheEntry {
                addrs,
                fresh_until: now + ttl,
                stale_until: now + ttl.max(self.options.max_stale),
            },
        );
    }

    fn lease(&self, host: &str) -> Result<FlightLease<'_>, TransportError> {
        let mut flights = self.flights.lock().expect("bootstrap flight lock poisoned");
        if !flights.contains_key(host) && flights.len() >= MAX_INFLIGHT_HOSTS {
            flights.retain(|_, flight| Arc::strong_count(flight) > 1);
            if flights.len() >= MAX_INFLIGHT_HOSTS {
                return Err(TransportError::LocalOverloaded("bootstrap DNS lookups"));
            }
        }
        let flight = flights.entry(host.to_owned()).or_default().clone();
        Ok(FlightLease {
            resolver: self,
            host: host.to_owned(),
            flight,
        })
    }

    async fn query_servers(
        &self,
        host: &str,
        deadline: Instant,
    ) -> Result<(Vec<IpAddr>, u32), TransportError> {
        let mut last =
            TransportError::BootstrapDnsFailed("no bootstrap DNS server answered".into());
        for server in &self.options.bootstrap_dns {
            let now = Instant::now();
            if now >= deadline {
                return Err(TransportError::DeadlineExceeded { stage: STAGE });
            }
            let attempt_deadline = deadline.min(now + self.options.query_timeout);
            match query_server(*server, host, attempt_deadline, self.options.outbound_mark).await {
                Ok(answer) => return Ok(answer),
                Err(error) => last = error,
            }
        }
        if Instant::now() >= deadline {
            return Err(TransportError::DeadlineExceeded { stage: STAGE });
        }
        Err(last)
    }
}

/// Holds a per-host single-flight slot and frees it once no caller uses it.
struct FlightLease<'a> {
    resolver: &'a BootstrapResolver,
    host: String,
    flight: Arc<AsyncMutex<()>>,
}

impl Drop for FlightLease<'_> {
    fn drop(&mut self) {
        let mut flights = self
            .resolver
            .flights
            .lock()
            .expect("bootstrap flight lock poisoned");
        // The map holds one reference and this lease holds another.
        if Arc::strong_count(&self.flight) <= 2 {
            flights.remove(&self.host);
        }
    }
}

async fn system_lookup(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, TransportError> {
    let addrs = timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| TransportError::DeadlineExceeded { stage: STAGE })?
        .map_err(|error| TransportError::BootstrapDnsFailed(format!("{host}: {error}")))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(TransportError::BootstrapDnsFailed(format!(
            "{host}: no addresses"
        )));
    }
    Ok(addrs)
}

struct Pending {
    id: u16,
    qtype: u16,
    answer: Option<Result<Answer, DnsError>>,
}

async fn query_server(
    server: SocketAddr,
    host: &str,
    deadline: Instant,
    mark: Option<u32>,
) -> Result<(Vec<IpAddr>, u32), TransportError> {
    let failed = |reason: String| TransportError::BootstrapDnsFailed(format!("{server}: {reason}"));
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|error| failed(error.to_string()))?;
    socket::apply_mark(&socket, mark).map_err(|error| failed(error.to_string()))?;
    socket
        .connect(server)
        .await
        .map_err(|error| failed(error.to_string()))?;

    let id = random_id();
    let mut pending = [
        Pending {
            id,
            qtype: TYPE_A,
            answer: None,
        },
        Pending {
            id: id.wrapping_add(1 + random_id() % 0x7fff),
            qtype: TYPE_AAAA,
            answer: None,
        },
    ];
    for query in &pending {
        let message = encode_query(query.id, host, query.qtype)?;
        socket
            .send(&message)
            .await
            .map_err(|error| failed(error.to_string()))?;
    }

    let mut buffer = vec![0_u8; MAX_DNS_RESPONSE_BYTES + 1];
    let mut wait_until = deadline;
    let mut receive_error = None;
    while pending.iter().any(|query| query.answer.is_none()) {
        let length = match timeout_at(wait_until, socket.recv(&mut buffer)).await {
            Err(_) => break,
            Ok(Err(error)) => {
                receive_error = Some(error.to_string());
                break;
            }
            Ok(Ok(length)) => length,
        };
        if !(2..=MAX_DNS_RESPONSE_BYTES).contains(&length) {
            continue;
        }
        let response = &buffer[..length];
        let response_id = u16::from_be_bytes([response[0], response[1]]);
        // Datagrams that do not answer an outstanding question are ignored.
        let Some(query) = pending
            .iter_mut()
            .find(|query| query.id == response_id && query.answer.is_none())
        else {
            continue;
        };
        match parse_response(response, query.id, host, query.qtype) {
            Err(DnsError::Malformed | DnsError::Mismatch) => continue,
            result => query.answer = Some(result),
        }
        if pending
            .iter()
            .any(|query| matches!(&query.answer, Some(Ok(answer)) if !answer.addrs.is_empty()))
        {
            wait_until = wait_until.min(Instant::now() + SECOND_ANSWER_GRACE);
        }
    }

    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    let mut rcode = None;
    for query in pending {
        match query.answer {
            Some(Ok(answer)) if !answer.addrs.is_empty() => {
                addrs.extend(answer.addrs);
                ttl = ttl.min(answer.ttl);
            }
            Some(Err(DnsError::Rcode(code))) => rcode = Some(code),
            _ => {}
        }
    }
    if !addrs.is_empty() {
        return Ok((addrs, ttl));
    }
    Err(failed(match (receive_error, rcode) {
        (Some(error), _) => error,
        (None, Some(3)) => format!("{host} does not exist"),
        (None, Some(code)) => format!("server returned DNS error {code}"),
        (None, None) => "no usable answer before the deadline".to_owned(),
    }))
}

/// An unpredictable DNS message ID.
pub(crate) fn random_id() -> u16 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    if let Ok(elapsed) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(elapsed.as_nanos());
    }
    hasher.finish() as u16
}

#[derive(Debug, Eq, PartialEq)]
struct Answer {
    addrs: Vec<IpAddr>,
    ttl: u32,
}

#[derive(Debug, Eq, PartialEq)]
enum DnsError {
    /// Not a well-formed DNS response.
    Malformed,
    /// A well-formed response to a different question.
    Mismatch,
    /// The server truncated the answer.
    Truncated,
    /// The server answered with a non-zero response code.
    Rcode(u16),
}

fn encode_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, TransportError> {
    let invalid =
        || TransportError::InvalidConfig(format!("relay host {host:?} is not a valid DNS name"));
    let mut message = Vec::with_capacity(18 + host.len());
    message.extend_from_slice(&id.to_be_bytes());
    // Standard query with recursion desired.
    message.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    if host.is_empty() || host.len() > 253 {
        return Err(invalid());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(invalid());
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(message)
}

fn read_u16(message: &[u8], offset: usize) -> Result<u16, DnsError> {
    message
        .get(offset..offset + 2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        .ok_or(DnsError::Malformed)
}

fn read_u32(message: &[u8], offset: usize) -> Result<u32, DnsError> {
    message
        .get(offset..offset + 4)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .ok_or(DnsError::Malformed)
}

/// Reads a possibly compressed name, returning it and the offset just past it.
fn read_name(message: &[u8], mut offset: usize) -> Result<(String, usize), DnsError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let length = *message.get(offset).ok_or(DnsError::Malformed)? as usize;
        match length & 0xc0 {
            0x00 if length == 0 => {
                let end = end.unwrap_or(offset + 1);
                return Ok((name, end));
            }
            0x00 => {
                let label = message
                    .get(offset + 1..offset + 1 + length)
                    .ok_or(DnsError::Malformed)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|byte| *byte as char));
                if name.len() > 255 {
                    return Err(DnsError::Malformed);
                }
                offset += 1 + length;
            }
            0xc0 => {
                jumps += 1;
                if jumps > MAX_NAME_JUMPS {
                    return Err(DnsError::Malformed);
                }
                let pointer = (read_u16(message, offset)? & 0x3fff) as usize;
                end.get_or_insert(offset + 2);
                offset = pointer;
            }
            _ => return Err(DnsError::Malformed),
        }
    }
}

fn parse_response(message: &[u8], id: u16, host: &str, qtype: u16) -> Result<Answer, DnsError> {
    if message.len() < 12 || message.len() > MAX_DNS_RESPONSE_BYTES {
        return Err(DnsError::Malformed);
    }
    if read_u16(message, 0)? != id {
        return Err(DnsError::Mismatch);
    }
    let flags = read_u16(message, 2)?;
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0f != 0 {
        return Err(DnsError::Malformed);
    }
    if read_u16(message, 4)? != 1 {
        return Err(DnsError::Mismatch);
    }
    let answers = read_u16(message, 6)?;

    let (question, mut offset) = read_name(message, 12)?;
    if !question.eq_ignore_ascii_case(host)
        || read_u16(message, offset)? != qtype
        || read_u16(message, offset + 2)? != CLASS_IN
    {
        return Err(DnsError::Mismatch);
    }
    offset += 4;
    if flags & 0x0200 != 0 {
        return Err(DnsError::Truncated);
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(DnsError::Rcode(rcode));
    }

    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        let (_, next) = read_name(message, offset)?;
        offset = next;
        let record_type = read_u16(message, offset)?;
        let class = read_u16(message, offset + 2)?;
        let record_ttl = read_u32(message, offset + 4)?;
        let length = read_u16(message, offset + 8)? as usize;
        offset += 10;
        let data = message
            .get(offset..offset + length)
            .ok_or(DnsError::Malformed)?;
        offset += length;
        if class != CLASS_IN || record_type != qtype {
            continue;
        }
        let ip = match (record_type, data.len()) {
            (TYPE_A, 4) => IpAddr::from(<[u8; 4]>::try_from(data).expect("length checked")),
            (TYPE_AAAA, 16) => IpAddr::from(<[u8; 16]>::try_from(data).expect("length checked")),
            _ => return Err(DnsError::Malformed),
        };
        addrs.push(ip);
        // Bound the TTL so a hostile answer cannot pin an address indefinitely.
        ttl = ttl.min(record_ttl.min(i32::MAX as u32));
    }
    if addrs.is_empty() {
        ttl = 0;
    }
    Ok(Answer { addrs, ttl })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::task::JoinHandle;

    use super::*;

    const HOST: &str = "relay.example.test";

    #[derive(Clone, Copy)]
    enum Behavior {
        Answer { ttl: u32 },
        WrongId,
        Delayed { ttl: u32, delay: Duration },
    }

    struct MockDns {
        address: SocketAddr,
        queries: Arc<AtomicUsize>,
        task: JoinHandle<()>,
    }

    impl Drop for MockDns {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn response(query: &[u8], id: u16, ttl: u32) -> Vec<u8> {
        let (_, question_end) = read_name(query, 12).unwrap();
        let qtype = read_u16(query, question_end).unwrap();
        let mut message = Vec::new();
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        message.extend_from_slice(&query[12..question_end + 4]);
        // Answer name is a compression pointer to the question.
        message.extend_from_slice(&[0xc0, 0x0c]);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&CLASS_IN.to_be_bytes());
        message.extend_from_slice(&ttl.to_be_bytes());
        if qtype == TYPE_A {
            message.extend_from_slice(&4_u16.to_be_bytes());
            message.extend_from_slice(&[192, 0, 2, 1]);
        } else {
            message.extend_from_slice(&16_u16.to_be_bytes());
            message.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        }
        message
    }

    async fn mock_dns(behavior: Behavior) -> MockDns {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            loop {
                let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let query = buffer[..length].to_vec();
                let id = u16::from_be_bytes([query[0], query[1]]);
                let socket = socket.clone();
                tokio::spawn(async move {
                    let reply = match behavior {
                        Behavior::Answer { ttl } => response(&query, id, ttl),
                        Behavior::WrongId => response(&query, id ^ 0xffff, 300),
                        Behavior::Delayed { ttl, delay } => {
                            tokio::time::sleep(delay).await;
                            response(&query, id, ttl)
                        }
                    };
                    let _ = socket.send_to(&reply, peer).await;
                });
            }
        });
        MockDns {
            address,
            queries,
            task,
        }
    }

    fn resolver(server: SocketAddr, min_ttl: Duration) -> BootstrapResolver {
        BootstrapResolver::new(BootstrapOptions {
            bootstrap_dns: vec![server],
            query_timeout: Duration::from_millis(300),
            min_ttl,
            ..BootstrapOptions::default()
        })
        .unwrap()
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn u30_stale_grace_is_capped_and_cannot_revive_an_expired_entry() {
        let resolver = BootstrapResolver::new(BootstrapOptions {
            min_ttl: Duration::ZERO,
            max_stale: Duration::from_secs(30),
            ..BootstrapOptions::default()
        })
        .unwrap();
        let addrs = vec![IpAddr::from([192, 0, 2, 1])];
        resolver.store(HOST, addrs.clone(), 1);
        let stale_until = resolver.cache.lock().unwrap()[HOST].stale_until;
        let now = stale_until - Duration::from_secs(2);
        assert_eq!(resolver.extend_stale_grace(HOST, now), Some(addrs.clone()));
        assert_eq!(
            resolver.cache.lock().unwrap()[HOST].fresh_until,
            stale_until
        );
        assert_eq!(resolver.cached(HOST, now, false), Some(addrs));
        assert_eq!(resolver.extend_stale_grace(HOST, stale_until), None);
        assert_eq!(resolver.cached(HOST, stale_until, false), None);
    }

    #[tokio::test]
    async fn u31_cancelling_a_query_leader_hands_the_flight_to_its_follower() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut resolver = resolver(upstream.local_addr().unwrap(), Duration::from_secs(30));
        resolver.options.query_timeout = Duration::from_secs(2);
        let resolver = Arc::new(resolver);
        let leader = tokio::spawn({
            let resolver = resolver.clone();
            async move { resolver.resolve(HOST, 443, deadline()).await }
        });
        let mut query = [0; 512];
        let (_, leader_peer) =
            tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut query))
                .await
                .unwrap()
                .unwrap();
        let (_, second_peer) =
            tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut query))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(second_peer, leader_peer);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut follower = std::pin::pin!(resolver.resolve(HOST, 443, deadline));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(follower.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            Arc::strong_count(&resolver.flights.lock().unwrap()[HOST]),
            3
        );
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());

        let answer = async {
            for _ in 0..2 {
                let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
                let id = u16::from_be_bytes([query[0], query[1]]);
                let reply = response(&query[..length], id, 300);
                upstream.send_to(&reply, peer).await.unwrap();
            }
        };
        let (resolved, ()) =
            tokio::time::timeout_at(deadline, async { tokio::join!(follower, answer) })
                .await
                .unwrap();
        assert_eq!(
            resolved.unwrap(),
            [
                "192.0.2.1:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap()
            ]
        );
        assert!(resolver.flights.lock().unwrap().is_empty());
    }

    #[test]
    fn u32_parser_rejects_every_strict_prefix_and_invalid_a_lengths() {
        let query = encode_query(0x1234, HOST, TYPE_A).unwrap();
        let valid = response(&query, 0x1234, 600);
        assert!(parse_response(&valid, 0x1234, HOST, TYPE_A).is_ok());
        for len in 0..valid.len() {
            assert!(
                parse_response(&valid[..len], 0x1234, HOST, TYPE_A).is_err(),
                "prefix length {len}"
            );
        }

        let length_offset = valid.len() - 6;
        let mut invalid = valid;
        invalid[length_offset..length_offset + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            parse_response(&invalid, 0x1234, HOST, TYPE_A),
            Err(DnsError::Malformed)
        );
        invalid[length_offset..length_offset + 2].copy_from_slice(&5_u16.to_be_bytes());
        invalid.push(0);
        assert_eq!(
            parse_response(&invalid, 0x1234, HOST, TYPE_A),
            Err(DnsError::Malformed)
        );
    }

    #[tokio::test]
    async fn resolves_a_and_aaaa_records() {
        let server = mock_dns(Behavior::Answer { ttl: 300 }).await;
        let resolver = resolver(server.address, Duration::from_secs(30));
        let addrs = resolver.resolve(HOST, 8443, deadline()).await.unwrap();
        assert_eq!(
            addrs,
            vec![
                "192.0.2.1:8443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:8443".parse().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn caches_answers_for_their_ttl() {
        let server = mock_dns(Behavior::Answer { ttl: 300 }).await;
        let resolver = resolver(server.address, Duration::from_secs(30));
        resolver.resolve(HOST, 443, deadline()).await.unwrap();
        let again = resolver
            .resolve("Relay.Example.Test.", 443, deadline())
            .await
            .unwrap();
        assert_eq!(again.len(), 2);
        assert_eq!(server.queries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn serves_last_known_good_when_servers_fail() {
        let server = mock_dns(Behavior::Answer { ttl: 0 }).await;
        let address = server.address;
        let resolver = resolver(address, Duration::ZERO);
        resolver.resolve(HOST, 443, deadline()).await.unwrap();
        drop(server);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let addrs = resolver.resolve(HOST, 443, deadline()).await.unwrap();
        assert_eq!(addrs.len(), 2);
        // Without a previous answer the same failure surfaces as an error.
        let fresh = self::resolver(address, Duration::ZERO);
        let error = fresh.resolve(HOST, 443, deadline()).await.unwrap_err();
        assert!(error.counts_against_relay(), "{error:?}");
    }

    #[tokio::test]
    async fn static_addresses_bypass_dns() {
        let server = mock_dns(Behavior::Answer { ttl: 300 }).await;
        let fixed: SocketAddr = "198.51.100.7:9443".parse().unwrap();
        let resolver = BootstrapResolver::new(BootstrapOptions {
            static_addrs: vec![fixed],
            bootstrap_dns: vec![server.address],
            ..BootstrapOptions::default()
        })
        .unwrap();
        assert_eq!(
            resolver.resolve(HOST, 443, deadline()).await.unwrap(),
            vec![fixed]
        );
        assert_eq!(server.queries.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ip_literals_bypass_dns() {
        let server = mock_dns(Behavior::Answer { ttl: 300 }).await;
        let resolver = resolver(server.address, Duration::from_secs(30));
        let addrs = resolver.resolve("::1", 443, deadline()).await.unwrap();
        assert_eq!(addrs, vec!["[::1]:443".parse().unwrap()]);
        assert_eq!(server.queries.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_responses_with_the_wrong_transaction_id() {
        let server = mock_dns(Behavior::WrongId).await;
        let resolver = resolver(server.address, Duration::from_secs(30));
        let error = resolver.resolve(HOST, 443, deadline()).await.unwrap_err();
        assert!(
            matches!(error, TransportError::BootstrapDnsFailed(_)),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn respects_the_shared_deadline() {
        let server = mock_dns(Behavior::Delayed {
            ttl: 300,
            delay: Duration::from_secs(5),
        })
        .await;
        let resolver = resolver(server.address, Duration::from_secs(30));
        let started = Instant::now();
        let error = resolver
            .resolve(HOST, 443, Instant::now() + Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(error, TransportError::DeadlineExceeded { stage: STAGE });
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_query() {
        let server = mock_dns(Behavior::Delayed {
            ttl: 300,
            delay: Duration::from_millis(100),
        })
        .await;
        let mut resolver = resolver(server.address, Duration::from_secs(30));
        resolver.options.query_timeout = Duration::from_millis(1500);
        let resolver = Arc::new(resolver);
        let lookups = (0..8)
            .map(|_| {
                let resolver = resolver.clone();
                tokio::spawn(async move { resolver.resolve(HOST, 443, deadline()).await })
            })
            .collect::<Vec<_>>();
        for lookup in lookups {
            assert_eq!(lookup.await.unwrap().unwrap().len(), 2);
        }
        assert_eq!(server.queries.load(Ordering::SeqCst), 2);
        assert!(resolver.flights.lock().unwrap().is_empty());
    }

    #[test]
    fn parser_validates_response_shape() {
        let query = encode_query(0x1234, HOST, TYPE_A).unwrap();
        let good = response(&query, 0x1234, 600);
        assert_eq!(
            parse_response(&good, 0x1234, HOST, TYPE_A).unwrap(),
            Answer {
                addrs: vec![IpAddr::from([192, 0, 2, 1])],
                ttl: 600,
            }
        );
        assert_eq!(
            parse_response(&good, 0x4321, HOST, TYPE_A),
            Err(DnsError::Mismatch)
        );
        assert_eq!(
            parse_response(&good, 0x1234, "other.example", TYPE_A),
            Err(DnsError::Mismatch)
        );
        assert_eq!(
            parse_response(&good, 0x1234, HOST, TYPE_AAAA),
            Err(DnsError::Mismatch)
        );

        let mut not_response = good.clone();
        not_response[2] &= 0x7f;
        assert_eq!(
            parse_response(&not_response, 0x1234, HOST, TYPE_A),
            Err(DnsError::Malformed)
        );
        let mut truncated = good.clone();
        truncated[2] |= 0x02;
        assert_eq!(
            parse_response(&truncated, 0x1234, HOST, TYPE_A),
            Err(DnsError::Truncated)
        );
        let mut nxdomain = good.clone();
        nxdomain[3] = (nxdomain[3] & 0xf0) | 3;
        assert_eq!(
            parse_response(&nxdomain, 0x1234, HOST, TYPE_A),
            Err(DnsError::Rcode(3))
        );
        let oversized = [good.clone(), vec![0; MAX_DNS_RESPONSE_BYTES]].concat();
        assert_eq!(
            parse_response(&oversized, 0x1234, HOST, TYPE_A),
            Err(DnsError::Malformed)
        );

        let mut looping = good.clone();
        let answer = query.len();
        looping[answer] = 0xc0;
        looping[answer + 1] = answer as u8;
        assert_eq!(
            parse_response(&looping, 0x1234, HOST, TYPE_A),
            Err(DnsError::Malformed)
        );
    }

    #[test]
    fn rejects_invalid_query_names_and_options() {
        assert!(encode_query(1, "bad..name", TYPE_A).is_err());
        assert!(encode_query(1, &"a".repeat(64), TYPE_A).is_err());
        assert!(encode_query(1, "space name", TYPE_A).is_err());
        assert!(
            BootstrapResolver::new(BootstrapOptions {
                query_timeout: Duration::ZERO,
                ..BootstrapOptions::default()
            })
            .is_err()
        );
        assert!(
            BootstrapResolver::new(BootstrapOptions {
                static_addrs: vec!["127.0.0.1:0".parse().unwrap()],
                ..BootstrapOptions::default()
            })
            .is_err()
        );
    }
}
