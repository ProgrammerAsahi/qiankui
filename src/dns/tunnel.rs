//! DNS queries over one persistent, multiplexed `cmd = DNS` stream.

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};

use super::wire::{Answer, Query};
use crate::{
    bootstrap::random_id,
    error::TransportError,
    protocol::{read_dns_frame, write_dns_frame},
    selector::RelayGroup,
    status::RingLog,
    transport::{BoxedStream, OpenContext},
};

/// Overall budget for one query, including opening a stream and one retry. Longer than
/// the relay's own upstream timeout, so its SERVFAIL normally arrives first.
const QUERY_TIMEOUT: Duration = Duration::from_secs(8);
/// Budget for opening a stream, across every relay attempted.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// A stream that delivers nothing at all for this long after a query is replaced.
const SILENCE_TIMEOUT: Duration = Duration::from_secs(3);
/// Streams are replaced after this time, so that DNS returns to a recovered primary.
const MAX_STREAM_AGE: Duration = Duration::from_secs(600);
const DNS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Queries waiting to be written to the stream.
const WRITE_QUEUE: usize = 64;
const DNS_STAGE: &str = "relay_dns";

/// Where a [`DnsTunnel`] gets its streams: a relay group, or a stand-in in tests.
pub(super) trait DnsStreams: Send + Sync {
    fn name(&self) -> &str;

    fn open_dns(
        &self,
        ctx: &OpenContext,
    ) -> impl Future<Output = Result<BoxedStream, TransportError>> + Send;
}

impl DnsStreams for RelayGroup {
    fn name(&self) -> &str {
        RelayGroup::name(self)
    }

    fn open_dns(
        &self,
        ctx: &OpenContext,
    ) -> impl Future<Output = Result<BoxedStream, TransportError>> + Send {
        RelayGroup::open_dns(self, ctx)
    }
}

/// Resolves names through the relay group. Never falls back to another resolver.
pub(super) struct DnsTunnel<G = RelayGroup> {
    group: Arc<G>,
    current: tokio::sync::Mutex<Option<Arc<Channel>>>,
    failing: AtomicBool,
    log: Option<Arc<RingLog>>,
}

impl<G: DnsStreams> DnsTunnel<G> {
    pub fn new(group: Arc<G>, log: Option<Arc<RingLog>>) -> Self {
        Self {
            group,
            current: tokio::sync::Mutex::new(None),
            failing: AtomicBool::new(false),
            log,
        }
    }

    pub async fn resolve(&self, query: &Query) -> Result<Answer, TransportError> {
        let result = self.resolve_with_retry(query).await;
        // Logged on change only, and never with the name that was asked for.
        if self.failing.swap(result.is_err(), Ordering::Relaxed) != result.is_err()
            && let Some(log) = &self.log
        {
            match &result {
                Ok(_) => log.info(&format!(
                    "encrypted DNS recovered (group {})",
                    self.group.name()
                )),
                Err(error) => log.warn(&format!(
                    "encrypted DNS failed (group {}): {error}",
                    self.group.name()
                )),
            }
        }
        result
    }

    async fn resolve_with_retry(&self, query: &Query) -> Result<Answer, TransportError> {
        let deadline = Instant::now() + QUERY_TIMEOUT;
        // The stream may have ended since the last query, so a failure on it is retried
        // once; a stream that cannot be opened is not.
        match self
            .channel(deadline)
            .await?
            .exchange(query, deadline)
            .await
        {
            Err(_) if Instant::now() < deadline => {
                self.channel(deadline)
                    .await?
                    .exchange(query, deadline)
                    .await
            }
            result => result,
        }
    }

    /// The current stream, or a new one when it can no longer be used.
    async fn channel(&self, deadline: Instant) -> Result<Arc<Channel>, TransportError> {
        let deadline = deadline.min(Instant::now() + OPEN_TIMEOUT);
        let timed_out = |_| TransportError::DeadlineExceeded { stage: DNS_STAGE };
        let mut current = timeout_at(deadline, self.current.lock())
            .await
            .map_err(timed_out)?;
        if let Some(channel) = current.as_ref()
            && channel.is_usable()
        {
            return Ok(channel.clone());
        }
        // A retired or ended stream has already failed the queries that were waiting on
        // it, and `resolve_with_retry` sends them again on a new one. A stream that is
        // only too old stays open until the queries still waiting on it finish.
        *current = None;
        let ctx = OpenContext {
            route_id: Some("dns".to_owned()),
            ..OpenContext::with_timeout(deadline.saturating_duration_since(Instant::now()))
        };
        let stream = timeout_at(deadline, self.group.open_dns(&ctx))
            .await
            .map_err(timed_out)??;
        let channel = Channel::start(stream);
        *current = Some(channel.clone());
        Ok(channel)
    }
}

#[derive(Default)]
struct Pending {
    closed: bool,
    next_token: u64,
    waiting: HashMap<u16, Waiting>,
}

struct Waiting {
    token: u64,
    tx: oneshot::Sender<Vec<u8>>,
}

#[derive(Default)]
struct Shared {
    pending: Mutex<Pending>,
    retired: Notify,
    /// Responses received so far.
    received: AtomicU64,
}

impl Shared {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One open stream. Its background task ends when the stream does, or when the last
/// reference to the channel is dropped.
struct Channel {
    shared: Arc<Shared>,
    outgoing: mpsc::Sender<Vec<u8>>,
    opened: Instant,
    retired: AtomicBool,
}

impl Channel {
    fn start(stream: BoxedStream) -> Arc<Self> {
        let (outgoing, queue) = mpsc::channel(WRITE_QUEUE);
        let shared = Arc::<Shared>::default();
        tokio::spawn(drive(stream, queue, shared.clone()));
        Arc::new(Self {
            shared,
            outgoing,
            opened: Instant::now(),
            retired: AtomicBool::new(false),
        })
    }

    fn is_usable(&self) -> bool {
        !self.retired.load(Ordering::Relaxed)
            && self.opened.elapsed() < MAX_STREAM_AGE
            && !self.shared.pending().closed
    }

    async fn exchange(&self, query: &Query, deadline: Instant) -> Result<Answer, TransportError> {
        let (registration, mut response) = self.register(random_id)?;
        let received = self.shared.received.load(Ordering::Relaxed);
        let first_deadline = deadline.min(Instant::now() + SILENCE_TIMEOUT);
        let timed_out = TransportError::DeadlineExceeded { stage: DNS_STAGE };

        match timeout_at(
            first_deadline,
            self.outgoing.send(query.encode_upstream(registration.id)),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(TransportError::SessionClosed),
            Err(_) => {
                self.retire();
                return Err(timed_out);
            }
        }
        let message = match timeout_at(first_deadline, &mut response).await {
            Ok(message) => message,
            Err(_) if self.shared.received.load(Ordering::Relaxed) == received => {
                self.retire();
                return Err(timed_out);
            }
            // The stream works; only this name is slow.
            Err(_) => timeout_at(deadline, response)
                .await
                .map_err(|_| timed_out)?,
        }
        .map_err(|_| TransportError::SessionClosed)?;
        Answer::parse(&message, &query.question).map_err(|error| {
            TransportError::ProtocolViolation(format!("invalid DNS response: {error}"))
        })
    }

    /// Stops the stream, interrupting any queries still waiting on it.
    fn retire(&self) {
        self.retired.store(true, Ordering::Relaxed);
        self.shared.retired.notify_one();
    }

    /// Reserves an unused message ID. It is unpredictable because the relay uses it for
    /// its own upstream query.
    fn register(
        &self,
        mut next_id: impl FnMut() -> u16,
    ) -> Result<(Registration<'_>, oneshot::Receiver<Vec<u8>>), TransportError> {
        let mut pending = self.shared.pending();
        if pending.closed {
            return Err(TransportError::SessionClosed);
        }
        if pending.waiting.len() > usize::from(u16::MAX) / 2 {
            return Err(TransportError::LocalOverloaded("DNS query"));
        }
        let id = loop {
            let id = next_id();
            if !pending.waiting.contains_key(&id) {
                break id;
            }
        };
        let (sender, receiver) = oneshot::channel();
        let token = pending.next_token;
        pending.next_token += 1;
        pending.waiting.insert(id, Waiting { token, tx: sender });
        let registration = Registration {
            shared: &self.shared,
            id,
            token,
        };
        Ok((registration, receiver))
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.retire();
    }
}

struct Registration<'a> {
    shared: &'a Shared,
    id: u16,
    token: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut pending = self.shared.pending();
        if let std::collections::hash_map::Entry::Occupied(entry) = pending.waiting.entry(self.id)
            && entry.get().token == self.token
        {
            entry.remove();
        }
    }
}

async fn drive(stream: BoxedStream, mut queue: mpsc::Receiver<Vec<u8>>, shared: Arc<Shared>) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = async {
        while let Ok(Some(message)) = read_dns_frame(&mut reader).await {
            shared.received.fetch_add(1, Ordering::Relaxed);
            // Responses to abandoned queries are dropped.
            if let Some(id) = message.first_chunk::<2>()
                && let Some(waiting) = shared.pending().waiting.remove(&u16::from_be_bytes(*id))
            {
                let _ = waiting.tx.send(message);
            }
        }
    };
    let write = async {
        while let Some(message) = queue.recv().await {
            if !matches!(
                timeout(DNS_WRITE_TIMEOUT, write_dns_frame(&mut writer, &message)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    };
    tokio::select! {
        _ = shared.retired.notified() => {}
        () = read => {}
        () = write => {}
    }
    let mut pending = shared.pending();
    pending.closed = true;
    // Dropping the senders fails every waiting query at once.
    pending.waiting.clear();
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, duplex};

    use super::*;
    use crate::dns::wire::{
        TYPE_A,
        tests::{query_bytes, response_bytes},
    };

    fn query(name: &str) -> Query {
        Query::parse(&query_bytes(1, name, TYPE_A)).unwrap()
    }

    #[tokio::test]
    async fn dropping_an_old_registration_preserves_the_reused_id() {
        let (client, mut relay) = duplex(4096);
        let channel = Channel::start(Box::new(client));
        let id = 42;
        let (old, first_response) = channel.register(|| id).unwrap();
        let first = query_bytes(id, "first.example", TYPE_A);
        let first = response_bytes(&first, 0, &[]);
        write_dns_frame(&mut relay, &first).await.unwrap();
        assert_eq!(
            timeout(QUERY_TIMEOUT, first_response)
                .await
                .unwrap()
                .unwrap(),
            first
        );

        let (_new, second_response) = channel.register(|| id).unwrap();
        drop(old);
        let second = query_bytes(id, "second.example", TYPE_A);
        let second = response_bytes(&second, 0, &[]);
        write_dns_frame(&mut relay, &second).await.unwrap();
        assert_eq!(
            timeout(QUERY_TIMEOUT, second_response)
                .await
                .unwrap()
                .unwrap(),
            second
        );
    }

    #[tokio::test]
    async fn retiring_the_channel_cancels_a_blocked_write() {
        let (client, mut relay) = duplex(1);
        let channel = Channel::start(Box::new(client));
        let (registration, response) = channel.register(|| 42).unwrap();
        let message = query("blocked.example").encode_upstream(registration.id);
        channel.outgoing.send(message).await.unwrap();
        timeout(SILENCE_TIMEOUT, relay.read_u8())
            .await
            .unwrap()
            .unwrap();

        channel.retire();
        assert!(timeout(SILENCE_TIMEOUT, response).await.unwrap().is_err());
        assert!(channel.shared.pending().closed);
    }

    #[tokio::test]
    async fn responses_are_matched_to_queries_in_any_order() {
        let (client, mut relay) = duplex(4096);
        let channel = Channel::start(Box::new(client));
        let deadline = Instant::now() + Duration::from_secs(5);
        let relay_task = tokio::spawn(async move {
            let mut queries = Vec::new();
            for _ in 0..3 {
                queries.push(read_dns_frame(&mut relay).await.unwrap().unwrap());
            }
            // An unsolicited response is ignored.
            write_dns_frame(&mut relay, &[0; 12]).await.unwrap();
            for query in queries.iter().rev() {
                // The first byte of the name identifies the query.
                let ip = [192, 0, 2, query[13]];
                let response = response_bytes(query, 0, &[(TYPE_A, 60, &ip)]);
                write_dns_frame(&mut relay, &response).await.unwrap();
            }
            relay
        });
        let (a, b, c) = (query("a.example"), query("b.example"), query("c.example"));
        let (a, b, c) = tokio::join!(
            channel.exchange(&a, deadline),
            channel.exchange(&b, deadline),
            channel.exchange(&c, deadline),
        );
        for (answer, last) in [(a, b'a'), (b, b'b'), (c, b'c')] {
            assert_eq!(
                answer.unwrap().addresses,
                [std::net::IpAddr::from([192, 0, 2, last])]
            );
        }
        assert!(channel.is_usable());
        assert!(channel.shared.pending().waiting.is_empty());
        drop(relay_task.await.unwrap());
    }

    #[tokio::test]
    async fn the_end_of_the_stream_fails_waiting_queries_at_once() {
        let (client, mut relay) = duplex(4096);
        let channel = Channel::start(Box::new(client));
        let deadline = Instant::now() + Duration::from_secs(60);
        let relay_task = tokio::spawn(async move {
            read_dns_frame(&mut relay).await.unwrap().unwrap();
        });
        let started = Instant::now();
        assert_eq!(
            channel.exchange(&query("a.example"), deadline).await,
            Err(TransportError::SessionClosed)
        );
        assert!(started.elapsed() < SILENCE_TIMEOUT);
        assert!(!channel.is_usable());
        assert_eq!(
            channel.exchange(&query("a.example"), deadline).await,
            Err(TransportError::SessionClosed)
        );
        relay_task.await.unwrap();
    }

    /// A relay whose DNS streams are pipes. Every query is answered at once, except
    /// that the first `silent_streams` streams only read, and that `slow.example` is
    /// answered after `slow`.
    #[derive(Default)]
    struct PipeRelay {
        silent_streams: usize,
        slow: Duration,
        opened: AtomicUsize,
        /// How many queries each stream received.
        received: Arc<Mutex<Vec<usize>>>,
    }

    impl DnsStreams for PipeRelay {
        fn name(&self) -> &str {
            "pipe"
        }

        async fn open_dns(&self, _ctx: &OpenContext) -> Result<BoxedStream, TransportError> {
            let stream = self.opened.fetch_add(1, Ordering::Relaxed);
            let silent = stream < self.silent_streams;
            let (near, far) = duplex(4096);
            let (slow, received) = (self.slow, self.received.clone());
            received.lock().unwrap().push(0);
            tokio::spawn(async move {
                let (mut reader, writer) = tokio::io::split(far);
                let writer = Arc::new(tokio::sync::Mutex::new(writer));
                while let Ok(Some(query)) = read_dns_frame(&mut reader).await {
                    received.lock().unwrap()[stream] += 1;
                    if silent {
                        continue;
                    }
                    let writer = writer.clone();
                    tokio::spawn(async move {
                        if query[13..].starts_with(b"slow") {
                            tokio::time::sleep(slow).await;
                        }
                        let response = response_bytes(&query, 0, &[(TYPE_A, 60, &[192, 0, 2, 1])]);
                        let _ = write_dns_frame(&mut *writer.lock().await, &response).await;
                    });
                }
            });
            Ok(Box::new(near))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_stream_is_replaced_within_the_query_budget() {
        let relay = Arc::new(PipeRelay {
            silent_streams: 1,
            ..PipeRelay::default()
        });
        let tunnel = DnsTunnel::new(relay.clone(), None);

        let started = Instant::now();
        let answer = tunnel.resolve(&query("a.example")).await.unwrap();
        let took = started.elapsed();
        assert_eq!(answer.addresses.len(), 1);
        assert!(took >= SILENCE_TIMEOUT && took < QUERY_TIMEOUT, "{took:?}");
        assert_eq!(relay.opened.load(Ordering::Relaxed), 2);
        assert_eq!(*relay.received.lock().unwrap(), [1, 1]);

        // The replacement is kept.
        tunnel.resolve(&query("b.example")).await.unwrap();
        assert_eq!(relay.opened.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_stays_silent_fails_the_query_in_time() {
        let relay = Arc::new(PipeRelay {
            silent_streams: usize::MAX,
            ..PipeRelay::default()
        });
        let tunnel = DnsTunnel::new(relay.clone(), None);

        let started = Instant::now();
        assert_eq!(
            tunnel.resolve(&query("a.example")).await,
            Err(TransportError::DeadlineExceeded { stage: DNS_STAGE })
        );
        assert!(started.elapsed() <= QUERY_TIMEOUT);
        assert_eq!(relay.opened.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn one_slow_name_does_not_retire_the_stream() {
        let relay = Arc::new(PipeRelay {
            slow: SILENCE_TIMEOUT + Duration::from_secs(1),
            ..PipeRelay::default()
        });
        let tunnel = Arc::new(DnsTunnel::new(relay.clone(), None));

        let started = Instant::now();
        let slow = tokio::spawn({
            let tunnel = tunnel.clone();
            async move { tunnel.resolve(&query("slow.example")).await }
        });
        // Other names keep being answered while that one waits.
        for name in ["a.example", "b.example", "c.example"] {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tunnel.resolve(&query(name)).await.unwrap();
        }
        slow.await.unwrap().unwrap();
        assert!(started.elapsed() > SILENCE_TIMEOUT);
        tunnel.resolve(&query("d.example")).await.unwrap();
        assert_eq!(relay.opened.load(Ordering::Relaxed), 1);
        assert_eq!(*relay.received.lock().unwrap(), [5]);
    }

    #[tokio::test]
    async fn dropping_the_channel_ends_the_stream() {
        let (client, mut relay) = duplex(4096);
        drop(Channel::start(Box::new(client)));
        assert!(read_dns_frame(&mut relay).await.unwrap().is_none());
    }
}
