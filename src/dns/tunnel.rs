//! DNS queries over one persistent, multiplexed `cmd = DNS` stream.

use std::{
    collections::HashMap,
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

/// Resolves names through the relay group. Never falls back to another resolver.
pub(super) struct DnsTunnel {
    group: Arc<RelayGroup>,
    current: tokio::sync::Mutex<Option<Arc<Channel>>>,
    failing: AtomicBool,
    log: Option<Arc<RingLog>>,
}

impl DnsTunnel {
    pub fn new(group: Arc<RelayGroup>, log: Option<Arc<RingLog>>) -> Self {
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
        // Queries still waiting on the old stream keep it alive until they finish.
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

    /// Stops the stream and releases any queries still waiting on it.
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

    #[tokio::test]
    async fn dropping_the_channel_ends_the_stream() {
        let (client, mut relay) = duplex(4096);
        drop(Channel::start(Box::new(client)));
        assert!(read_dns_frame(&mut relay).await.unwrap().is_none());
    }
}
