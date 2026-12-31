//! Bounded DNS state: the answer cache and the address-to-name map.

use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use super::wire::{Answer, Question, RCODE_NOERROR, RCODE_NXDOMAIN};
use crate::DomainName;

pub const DEFAULT_CACHE_ENTRIES: usize = 2048;
pub const DEFAULT_CACHE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAPPED_ADDRESSES: usize = 4096;

/// Longest time a negative answer is kept.
const NEGATIVE_TTL: u32 = 30;
/// Longest time any answer is kept, whatever its TTL says.
const MAX_TTL: u32 = 86_400;
/// How long a failed question is not asked again. Short, so that names resolve again soon
/// after the relay recovers.
const FAILURE_TTL: Duration = Duration::from_secs(3);
const MAX_FAILURES: usize = 512;

/// A map that remembers the order in which its entries were last used.
struct Lru<K, V> {
    entries: HashMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
    next: u64,
}

impl<K: Clone + Eq + Hash, V> Lru<K, V> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn peek(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(value, _)| value)
    }

    /// Marks `key` as the most recently used.
    fn touch(&mut self, key: &K) {
        if let Some((_, stamp)) = self.entries.get_mut(key)
            && let Some(key) = self.order.remove(stamp)
        {
            *stamp = self.next;
            self.order.insert(self.next, key);
            self.next += 1;
        }
    }

    fn insert(&mut self, key: K, value: V) -> Option<V> {
        let previous = self.remove(&key);
        self.order.insert(self.next, key.clone());
        self.entries.insert(key, (value, self.next));
        self.next += 1;
        previous
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let (value, stamp) = self.entries.remove(key)?;
        self.order.remove(&stamp);
        Some(value)
    }

    fn pop_oldest(&mut self) -> Option<V> {
        let (_, key) = self.order.pop_first()?;
        self.entries.remove(&key).map(|(value, _)| value)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which resolver answers a question. Part of every cache key, so an answer obtained from
/// one resolver is never served where another one is required.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DnsView {
    /// The resolver of the local network.
    Local,
    /// The resolvers for directly routed names.
    Domestic,
    /// The trusted resolver of a relay group, reached through the encrypted tunnel in this
    /// slot. Slot 0 belongs to the default group for DNS.
    Proxy(u16),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CacheKey {
    pub question: Question,
    pub view: DnsView,
}

/// A cached answer and how long ago it was stored, in whole seconds.
#[derive(Clone, Debug)]
pub struct CacheHit {
    pub answer: Arc<Answer>,
    pub age: u32,
}

struct CacheEntry {
    answer: Arc<Answer>,
    stored: Instant,
    ttl: u32,
    cost: usize,
}

struct CacheState {
    entries: Lru<CacheKey, CacheEntry>,
    bytes: usize,
}

/// An LRU answer cache bounded by both entry count and memory.
pub struct DnsCache {
    max_entries: usize,
    max_bytes: usize,
    state: Mutex<CacheState>,
}

/// How long `answer` may be cached, or `None` when it must not be.
fn cache_ttl(answer: &Answer) -> Option<u32> {
    if answer.truncated || !matches!(answer.rcode, RCODE_NOERROR | RCODE_NXDOMAIN) {
        return None;
    }
    let ttl = if answer.negative {
        answer.min_ttl.unwrap_or(NEGATIVE_TTL).min(NEGATIVE_TTL)
    } else {
        answer.min_ttl?.min(MAX_TTL)
    };
    (ttl > 0).then_some(ttl)
}

/// The memory one entry is charged for, including both indexes.
fn entry_cost(key: &CacheKey, answer: &Answer) -> usize {
    const FIXED: usize =
        2 * size_of::<CacheKey>() + size_of::<CacheEntry>() + size_of::<Answer>() + 64;
    FIXED + key.question.name.len() + answer.heap_bytes()
}

impl DnsCache {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            state: Mutex::new(CacheState {
                entries: Lru::new(),
                bytes: 0,
            }),
        }
    }

    pub fn get(&self, key: &CacheKey) -> Option<CacheHit> {
        self.get_at(key, Instant::now())
    }

    fn get_at(&self, key: &CacheKey, now: Instant) -> Option<CacheHit> {
        let mut state = lock(&self.state);
        let entry = state.entries.peek(key)?;
        let age = now.saturating_duration_since(entry.stored);
        if age >= Duration::from_secs(entry.ttl.into()) {
            let expired = state.entries.remove(key)?;
            state.bytes -= expired.cost;
            return None;
        }
        let hit = CacheHit {
            answer: entry.answer.clone(),
            // Below the TTL, which is at most `MAX_TTL`.
            age: age.as_secs() as u32,
        };
        state.entries.touch(key);
        Some(hit)
    }

    /// Stores `answer` if its response code and TTL permit, evicting the least recently
    /// used entries to stay within both limits.
    pub fn insert(&self, key: CacheKey, answer: Arc<Answer>) {
        self.insert_at(key, answer, Instant::now());
    }

    fn insert_at(&self, key: CacheKey, answer: Arc<Answer>, now: Instant) {
        let Some(ttl) = cache_ttl(&answer) else {
            return;
        };
        let cost = entry_cost(&key, &answer);
        if self.max_entries == 0 || cost > self.max_bytes {
            return;
        }
        let mut state = lock(&self.state);
        let entry = CacheEntry {
            answer,
            stored: now,
            ttl,
            cost,
        };
        state.bytes += cost;
        if let Some(previous) = state.entries.insert(key, entry) {
            state.bytes -= previous.cost;
        }
        while state.entries.len() > self.max_entries || state.bytes > self.max_bytes {
            let Some(evicted) = state.entries.pop_oldest() else {
                break;
            };
            state.bytes -= evicted.cost;
        }
    }

    pub fn len(&self) -> usize {
        lock(&self.state).entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The memory charged for the current entries.
    pub fn bytes(&self) -> usize {
        lock(&self.state).bytes
    }
}

/// Questions that could not be answered moments ago. While the relay is down, clients that
/// retry them get an error at once instead of occupying another query slot each time.
pub(super) struct RecentFailures(Mutex<Lru<CacheKey, Instant>>);

impl RecentFailures {
    pub fn new() -> Self {
        Self(Mutex::new(Lru::new()))
    }

    pub fn insert(&self, key: CacheKey) {
        self.insert_at(key, Instant::now());
    }

    fn insert_at(&self, key: CacheKey, now: Instant) {
        let mut entries = lock(&self.0);
        entries.insert(key, now);
        while entries.len() > MAX_FAILURES {
            entries.pop_oldest();
        }
    }

    pub fn contains(&self, key: &CacheKey) -> bool {
        self.contains_at(key, Instant::now())
    }

    fn contains_at(&self, key: &CacheKey, now: Instant) -> bool {
        let mut entries = lock(&self.0);
        let Some(failed) = entries.peek(key) else {
            return false;
        };
        let recent = now.saturating_duration_since(*failed) < FAILURE_TTL;
        if !recent {
            entries.remove(key);
        }
        recent
    }
}

struct Mapping {
    domain: DomainName,
    expires_at: Instant,
}

/// Remembers which name each recently resolved address belongs to, so that a connection
/// without a TLS server name can still be routed by domain.
///
/// When several names share an address, the most recent answer wins.
pub struct DnsIpMap {
    max_entries: usize,
    entries: Mutex<Lru<IpAddr, Mapping>>,
}

impl Default for DnsIpMap {
    fn default() -> Self {
        Self::new(DEFAULT_MAPPED_ADDRESSES)
    }
}

impl DnsIpMap {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: Mutex::new(Lru::new()),
        }
    }

    pub fn insert(&self, ip: IpAddr, domain: DomainName, ttl: Duration) {
        self.insert_at(ip, domain, ttl, Instant::now());
    }

    fn insert_at(&self, ip: IpAddr, domain: DomainName, ttl: Duration, now: Instant) {
        let mut entries = lock(&self.entries);
        entries.insert(
            ip.to_canonical(),
            Mapping {
                domain,
                expires_at: now + ttl,
            },
        );
        while entries.len() > self.max_entries {
            entries.pop_oldest();
        }
    }

    /// The name most recently resolved to `ip`, unless that answer has expired.
    pub fn lookup(&self, ip: IpAddr) -> Option<DomainName> {
        self.lookup_at(ip, Instant::now())
    }

    fn lookup_at(&self, ip: IpAddr, now: Instant) -> Option<DomainName> {
        let ip = ip.to_canonical();
        let mut entries = lock(&self.entries);
        let mapping = entries.peek(&ip)?;
        if now >= mapping.expires_at {
            entries.remove(&ip);
            return None;
        }
        Some(mapping.domain.clone())
    }

    pub fn len(&self) -> usize {
        lock(&self.entries).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{
        Query, TYPE_A, nodata, nxdomain,
        tests::{query_bytes, response_bytes},
    };

    fn key(name: &str, view: DnsView) -> CacheKey {
        CacheKey {
            question: Query::parse(&query_bytes(1, name, TYPE_A))
                .unwrap()
                .question,
            view,
        }
    }

    fn answer(name: &str, rcode: u8, addresses: &[([u8; 4], u32)]) -> Arc<Answer> {
        let query = query_bytes(1, name, TYPE_A);
        let records: Vec<_> = addresses
            .iter()
            .map(|(ip, ttl)| (TYPE_A, *ttl, &ip[..]))
            .collect();
        Arc::new(
            Answer::parse(
                &response_bytes(&query, rcode, &records),
                &key(name, DnsView::Local).question,
            )
            .unwrap(),
        )
    }

    fn after(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    #[test]
    fn views_never_share_answers() {
        let cache = DnsCache::new(8, DEFAULT_CACHE_BYTES);
        cache.insert(
            key("a.example", DnsView::Domestic),
            answer("a.example", 0, &[([192, 0, 2, 1], 60)]),
        );
        assert!(cache.get(&key("a.example", DnsView::Domestic)).is_some());
        assert!(cache.get(&key("a.example", DnsView::Proxy(0))).is_none());
        assert!(cache.get(&key("a.example", DnsView::Local)).is_none());

        // Neither do relay groups.
        cache.insert(
            key("b.example", DnsView::Proxy(1)),
            answer("b.example", 0, &[([192, 0, 2, 2], 60)]),
        );
        assert!(cache.get(&key("b.example", DnsView::Proxy(1))).is_some());
        assert!(cache.get(&key("b.example", DnsView::Proxy(0))).is_none());
    }

    #[test]
    fn entries_age_and_expire() {
        let cache = DnsCache::new(8, DEFAULT_CACHE_BYTES);
        let start = Instant::now();
        let positive = key("a.example", DnsView::Proxy(0));
        cache.insert_at(
            positive.clone(),
            answer(
                "a.example",
                0,
                &[([192, 0, 2, 1], 60), ([192, 0, 2, 2], 90)],
            ),
            start,
        );
        assert_eq!(cache.get_at(&positive, after(start, 59)).unwrap().age, 59);
        assert!(cache.get_at(&positive, after(start, 60)).is_none());
        assert_eq!((cache.len(), cache.bytes()), (0, 0));

        // Negative answers are kept briefly; failures and zero TTLs not at all.
        let negative = key("none.example", DnsView::Proxy(0));
        for rcode in [RCODE_NXDOMAIN, RCODE_NOERROR] {
            cache.insert_at(negative.clone(), answer("none.example", rcode, &[]), start);
            assert!(cache.get_at(&negative, after(start, 29)).is_some());
            assert!(cache.get_at(&negative, after(start, 30)).is_none());
        }
        cache.insert_at(negative.clone(), answer("none.example", 2, &[]), start);
        cache.insert_at(
            negative,
            answer("none.example", 0, &[([192, 0, 2, 1], 0)]),
            start,
        );
        assert!(cache.is_empty());
    }

    // U7
    #[test]
    fn a_negative_answer_expires_at_its_own_ttl_below_the_ceiling() {
        let cache = DnsCache::new(8, DEFAULT_CACHE_BYTES);
        let start = Instant::now();
        let key = key("none.example", DnsView::Proxy(0));
        let query = Query::parse(&query_bytes(1, "none.example", TYPE_A)).unwrap();
        for (response, rcode) in [
            (nodata(&query, 5), RCODE_NOERROR),
            (nxdomain(&query, 5), RCODE_NXDOMAIN),
        ] {
            let answer = Answer::parse(&response, &key.question).unwrap();
            assert_eq!(
                (answer.rcode, answer.negative, answer.min_ttl),
                (rcode, true, Some(5))
            );
            cache.insert_at(key.clone(), Arc::new(answer), start);
            let just_before = after(start, 5) - Duration::from_nanos(1);
            assert_eq!(cache.get_at(&key, just_before).unwrap().age, 4);
            assert!(cache.get_at(&key, after(start, 5)).is_none());
            assert!(cache.is_empty());
        }
    }

    #[test]
    fn failures_are_remembered_briefly_and_bounded() {
        let failures = RecentFailures::new();
        let start = Instant::now();
        let failed = key("a.example", DnsView::Proxy(0));
        failures.insert_at(failed.clone(), start);
        assert!(failures.contains_at(&failed, after(start, 2)));
        assert!(!failures.contains_at(&key("a.example", DnsView::Domestic), start));
        assert!(!failures.contains_at(&failed, after(start, 3)));
        assert_eq!(lock(&failures.0).len(), 0);

        failures.insert_at(failed.clone(), start);
        for index in 0..MAX_FAILURES {
            failures.insert_at(key(&format!("a{index}.example"), DnsView::Proxy(0)), start);
        }
        assert_eq!(lock(&failures.0).len(), MAX_FAILURES);
        assert!(!failures.contains_at(&failed, start));
    }

    #[test]
    fn the_least_recently_used_entry_is_evicted_first() {
        let cache = DnsCache::new(2, DEFAULT_CACHE_BYTES);
        let insert = |name: &str| {
            cache.insert(
                key(name, DnsView::Proxy(0)),
                answer(name, 0, &[([192, 0, 2, 1], 60)]),
            );
        };
        let present = |name: &str| cache.get(&key(name, DnsView::Proxy(0))).is_some();
        insert("a.example");
        insert("b.example");
        assert!(present("a.example"));
        insert("c.example");
        assert_eq!(cache.len(), 2);
        assert!(!present("b.example"));
        assert!(present("a.example") && present("c.example"));
    }

    #[test]
    fn memory_is_bounded_independently_of_the_entry_count() {
        let one = entry_cost(
            &key("a0.example", DnsView::Proxy(0)),
            &answer("a0.example", 0, &[([192, 0, 2, 1], 60)]),
        );
        let cache = DnsCache::new(1000, 3 * one);
        for index in 0..10 {
            let name = format!("a{index}.example");
            // Replacing an entry must not count it twice.
            for _ in 0..2 {
                cache.insert(
                    key(&name, DnsView::Proxy(0)),
                    answer(&name, 0, &[([192, 0, 2, 1], 60)]),
                );
            }
            assert!(cache.bytes() <= 3 * one);
        }
        assert_eq!((cache.len(), cache.bytes()), (3, 3 * one));

        // An entry that can never fit does not flush the others.
        let large = vec![([192, 0, 2, 1], 60); 200];
        cache.insert(
            key("large.example", DnsView::Proxy(0)),
            answer("large.example", 0, &large),
        );
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn the_charged_bytes_are_always_those_of_the_live_entries() {
        let cache = DnsCache::new(4, DEFAULT_CACHE_BYTES);
        let start = Instant::now();
        // Recomputed from the keys and answers, not from the recorded costs.
        let live = |cache: &DnsCache| -> usize {
            let state = lock(&cache.state);
            state
                .entries
                .entries
                .iter()
                .map(|(key, (entry, _))| entry_cost(key, &entry.answer))
                .sum()
        };
        let check = |step: &str| {
            assert_eq!(cache.bytes(), live(&cache), "{step}");
        };
        let insert = |name: &str, records: usize, ttl: u32| {
            cache.insert_at(
                key(name, DnsView::Proxy(0)),
                answer(name, 0, &vec![([192, 0, 2, 1], ttl); records]),
                start,
            );
        };

        insert("zero.example", 1, 0);
        assert_eq!((cache.len(), cache.bytes()), (0, 0));

        insert("a.example", 1, 60);
        let small = cache.bytes();
        check("insert");
        insert("a.example", 20, 60);
        assert!(cache.bytes() > small);
        check("replace with a larger answer");
        insert("a.example", 1, 60);
        assert_eq!(cache.bytes(), small);
        check("replace with a smaller answer");
        insert("a.example", 20, 0);
        assert_eq!(cache.bytes(), small);
        check("an answer that must not be cached replaces nothing");

        insert("much-longer-name.example", 3, 10);
        check("another entry");
        assert!(
            cache
                .get_at(
                    &key("much-longer-name.example", DnsView::Proxy(0)),
                    after(start, 10)
                )
                .is_none()
        );
        assert_eq!(cache.bytes(), small);
        check("expiry");

        for index in 0..10 {
            insert(&format!("e{index}.example"), 1 + index % 5, 60);
            check("eviction by count");
        }
        assert_eq!(cache.len(), 4);
    }

    #[test]
    fn mapped_addresses_expire_and_are_bounded() {
        let map = DnsIpMap::new(2);
        let start = Instant::now();
        let name = |value: &str| DomainName::parse(value).unwrap();
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        let ttl = Duration::from_secs(60);
        map.insert_at(ip("192.0.2.1"), name("a.example"), ttl, start);
        assert_eq!(
            map.lookup_at(ip("::ffff:192.0.2.1"), after(start, 59)),
            Some(name("a.example"))
        );
        assert_eq!(map.lookup_at(ip("192.0.2.1"), after(start, 60)), None);
        assert!(map.is_empty());

        // The latest name wins, and the oldest address makes room.
        map.insert_at(ip("192.0.2.1"), name("a.example"), ttl, start);
        map.insert_at(ip("192.0.2.2"), name("b.example"), ttl, start);
        map.insert_at(ip("192.0.2.1"), name("c.example"), ttl, start);
        map.insert_at(ip("192.0.2.3"), name("d.example"), ttl, start);
        assert_eq!(map.len(), 2);
        assert_eq!(map.lookup(ip("192.0.2.1")), Some(name("c.example")));
        assert_eq!(map.lookup(ip("192.0.2.2")), None);
        assert_eq!(map.lookup(ip("192.0.2.3")), Some(name("d.example")));
    }
}
