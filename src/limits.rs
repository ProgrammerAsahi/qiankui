//! Concurrency admission limits and accept-loop resilience helpers.
//!
//! Every limit is enforced with a non-blocking semaphore acquisition: when a layer is
//! saturated the new work is rejected immediately instead of queueing, so an overload
//! never stalls an accept loop or grows an unbounded set of waiting tasks.

use std::{io, sync::Arc, time::Duration};

use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError},
    time::Instant,
};

use crate::status::RingLog;

/// Default idle timeout for an established bidirectional stream.
pub const DEFAULT_BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Default time an HTTP/2 connection may stay open before its first authenticated stream.
pub const DEFAULT_H2_UNAUTHENTICATED_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Default time an HTTP/2 connection may stay open with no stream in flight.
pub const DEFAULT_H2_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Default number of local connections one listener serves at a time.
pub const DEFAULT_MAX_INBOUND_CONNECTIONS: usize = 256;
/// Upper bound for a configured `max_inbound_connections`; each connection needs at least
/// two file descriptors.
pub const MAX_INBOUND_CONNECTIONS: usize = 16_384;
/// Shortest time between two reports of dropped connections from one listener.
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// Server-side limits for the relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayLimits {
    /// TCP connections accepted and not yet closed, across every stage.
    pub max_accepted_connections: usize,
    /// TLS handshakes in progress.
    pub max_tls_handshakes: usize,
    /// Connections that passed authentication and are dialing or bridging.
    pub max_authenticated_connections: usize,
    /// Streams bridged to an outbound connection.
    pub max_active_streams: usize,
    /// Outbound dials (resolution plus connect) in progress.
    pub max_pending_dials: usize,
    /// DNS resolutions in progress.
    pub max_dns_lookups: usize,
    /// Idle timeout for established streams.
    pub bridge_idle_timeout: Duration,
    /// How long an HTTP/2 connection with no stream in flight may stay open before it
    /// has carried an authenticated stream, measured from connection setup.
    pub h2_unauthenticated_idle_timeout: Duration,
    /// How long an HTTP/2 connection that has carried an authenticated stream may stay
    /// open with no stream in flight.
    pub h2_idle_timeout: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_accepted_connections: 1024,
            max_tls_handshakes: 128,
            max_authenticated_connections: 512,
            max_active_streams: 512,
            max_pending_dials: 128,
            max_dns_lookups: 64,
            bridge_idle_timeout: DEFAULT_BRIDGE_IDLE_TIMEOUT,
            h2_unauthenticated_idle_timeout: DEFAULT_H2_UNAUTHENTICATED_IDLE_TIMEOUT,
            h2_idle_timeout: DEFAULT_H2_IDLE_TIMEOUT,
        }
    }
}

impl RelayLimits {
    pub fn validate(&self) -> Result<(), LimitsError> {
        for (name, value) in [
            ("max_accepted_connections", self.max_accepted_connections),
            ("max_tls_handshakes", self.max_tls_handshakes),
            (
                "max_authenticated_connections",
                self.max_authenticated_connections,
            ),
            ("max_active_streams", self.max_active_streams),
            ("max_pending_dials", self.max_pending_dials),
            ("max_dns_lookups", self.max_dns_lookups),
        ] {
            check_count(name, value)?;
        }
        check_timeout(self.bridge_idle_timeout)?;
        for (name, value) in [
            (
                "h2_unauthenticated_idle_timeout",
                self.h2_unauthenticated_idle_timeout,
            ),
            ("h2_idle_timeout", self.h2_idle_timeout),
        ] {
            if value.is_zero() {
                return Err(LimitsError::InvalidDuration(name));
            }
        }
        Ok(())
    }
}

/// Client-side limits, applied to each local listener separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientLimits {
    /// Local connections accepted and not yet closed.
    pub max_inbound_connections: usize,
    /// Idle timeout for established streams.
    pub bridge_idle_timeout: Duration,
    /// Overall budget for opening one upstream stream, across every relay attempted.
    pub stream_open_timeout: Duration,
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNECTIONS,
            bridge_idle_timeout: DEFAULT_BRIDGE_IDLE_TIMEOUT,
            stream_open_timeout: Duration::from_secs(30),
        }
    }
}

impl ClientLimits {
    pub fn validate(&self) -> Result<(), LimitsError> {
        check_count("max_inbound_connections", self.max_inbound_connections)?;
        check_timeout(self.bridge_idle_timeout)?;
        if self.stream_open_timeout.is_zero() {
            return Err(LimitsError::InvalidOpenTimeout);
        }
        Ok(())
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum LimitsError {
    #[error("{0} must be between 1 and {max}", max = Semaphore::MAX_PERMITS)]
    InvalidCount(&'static str),
    #[error("bridge idle timeout must be greater than zero")]
    InvalidTimeout,
    #[error("stream open timeout must be greater than zero")]
    InvalidOpenTimeout,
    #[error("{0} must be greater than zero")]
    InvalidDuration(&'static str),
}

fn check_count(name: &'static str, value: usize) -> Result<(), LimitsError> {
    if value == 0 || value > Semaphore::MAX_PERMITS {
        return Err(LimitsError::InvalidCount(name));
    }
    Ok(())
}

fn check_timeout(timeout: Duration) -> Result<(), LimitsError> {
    if timeout.is_zero() {
        return Err(LimitsError::InvalidTimeout);
    }
    Ok(())
}

/// Returned when a layer has no free capacity.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("{0} limit reached")]
pub struct Overloaded(pub &'static str);

/// A named, fixed-capacity admission gate.
#[derive(Clone, Debug)]
pub struct Admission {
    name: &'static str,
    capacity: usize,
    semaphore: Arc<Semaphore>,
}

impl Admission {
    /// Creates a gate; `capacity` is clamped to `1..=Semaphore::MAX_PERMITS`.
    pub fn new(name: &'static str, capacity: usize) -> Self {
        let capacity = capacity.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            name,
            capacity,
            semaphore: Arc::new(Semaphore::new(capacity)),
        }
    }

    /// Takes one slot without waiting. The slot is released when the permit drops.
    pub fn try_acquire(&self) -> Result<OwnedSemaphorePermit, Overloaded> {
        match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => Ok(permit),
            Err(TryAcquireError::NoPermits | TryAcquireError::Closed) => Err(Overloaded(self.name)),
        }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }
}

/// Gates shared by the dialing policy.
#[derive(Clone, Debug)]
pub struct DialAdmission {
    pub pending_dials: Admission,
    pub dns_lookups: Admission,
}

impl DialAdmission {
    pub fn new(limits: &RelayLimits) -> Self {
        Self {
            pending_dials: Admission::new("pending dials", limits.max_pending_dials),
            dns_lookups: Admission::new("DNS lookups", limits.max_dns_lookups),
        }
    }
}

/// All relay gates, layered as accepted -> TLS handshake -> authenticated -> active stream.
#[derive(Clone, Debug)]
pub struct RelayAdmission {
    pub accepted: Admission,
    pub tls_handshakes: Admission,
    pub authenticated: Admission,
    pub active_streams: Admission,
    pub dial: DialAdmission,
}

impl RelayAdmission {
    pub fn new(limits: &RelayLimits) -> Self {
        Self {
            accepted: Admission::new("accepted connections", limits.max_accepted_connections),
            tls_handshakes: Admission::new("TLS handshakes", limits.max_tls_handshakes),
            authenticated: Admission::new(
                "authenticated connections",
                limits.max_authenticated_connections,
            ),
            active_streams: Admission::new("active streams", limits.max_active_streams),
            dial: DialAdmission::new(limits),
        }
    }
}

/// Returns true when an `accept()` failure is temporary and the loop should keep going.
///
/// Covers descriptor exhaustion (`EMFILE`, `ENFILE`), connections that died in the
/// backlog (including network errors already pending on them), interrupted calls, and
/// spurious wakeups.
pub fn is_transient_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    error.raw_os_error().is_some_and(is_transient_os_error)
}

#[cfg(unix)]
fn is_transient_os_error(code: i32) -> bool {
    // Values shared by Linux, macOS and the BSDs.
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    const ENOBUFS_LINUX: i32 = 105;
    const ENOBUFS_BSD: i32 = 55;
    const ENOMEM: i32 = 12;
    match code {
        ENFILE | EMFILE | ENOMEM => true,
        ENOBUFS_LINUX if cfg!(target_os = "linux") => true,
        ENOBUFS_BSD if !cfg!(target_os = "linux") => true,
        _ => is_pending_network_error(code),
    }
}

/// Network errors already pending on a new connection, which `accept` reports as its
/// own failure (see accept(2)). The listener itself is fine.
#[cfg(target_os = "linux")]
fn is_pending_network_error(code: i32) -> bool {
    matches!(
        code,
        libc::EPROTO
            | libc::ENETDOWN
            | libc::EHOSTDOWN
            | libc::ENONET
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::ENOPROTOOPT
            | libc::EOPNOTSUPP
    )
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_pending_network_error(code: i32) -> bool {
    // ENETDOWN, ENETUNREACH, EHOSTDOWN and EHOSTUNREACH are shared by macOS and the
    // BSDs; EPROTO is not.
    const EPROTO_APPLE: i32 = 100;
    matches!(code, 50 | 51 | 64 | 65) || (cfg!(target_vendor = "apple") && code == EPROTO_APPLE)
}

#[cfg(windows)]
fn is_transient_os_error(code: i32) -> bool {
    const WSAEMFILE: i32 = 10024;
    const WSAENOBUFS: i32 = 10055;
    matches!(code, WSAEMFILE | WSAENOBUFS)
}

#[cfg(not(any(unix, windows)))]
fn is_transient_os_error(_code: i32) -> bool {
    false
}

/// Bounded exponential backoff for transient accept failures.
#[derive(Debug)]
pub struct AcceptBackoff {
    current: Duration,
}

impl AcceptBackoff {
    pub const MIN: Duration = Duration::from_millis(50);
    pub const MAX: Duration = Duration::from_millis(500);

    pub fn new() -> Self {
        Self { current: Self::MIN }
    }

    /// Returns the delay to wait now and doubles the next one, up to [`Self::MAX`].
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 2).min(Self::MAX);
        delay
    }

    pub fn reset(&mut self) {
        self.current = Self::MIN;
    }
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Accepts the next connection, sleeping through transient failures.
///
/// Only non-transient errors are returned to the caller.
pub async fn accept_resilient(
    listener: &tokio::net::TcpListener,
    backoff: &mut AcceptBackoff,
) -> io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(accepted) => {
                backoff.reset();
                return Ok(accepted);
            }
            Err(error) if is_transient_accept_error(&error) => {
                tokio::time::sleep(backoff.next_delay()).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Reports connections that one listener dropped because all of its slots were taken.
///
/// The first drop is reported at once, later ones at most once per minute with their
/// number, so an overload cannot push everything else out of the log.
#[derive(Debug, Default)]
pub struct DropReporter {
    log: Option<Arc<RingLog>>,
    listener: String,
    dropped: u64,
    reported: Option<Instant>,
}

impl DropReporter {
    /// `log` of `None` reports nothing.
    pub fn new(listener: impl Into<String>, log: Option<Arc<RingLog>>) -> Self {
        Self {
            log,
            listener: listener.into(),
            ..Self::default()
        }
    }

    /// Counts one dropped connection; `limit` is the number of slots.
    pub fn record(&mut self, limit: usize) {
        self.record_at(limit, Instant::now());
    }

    fn record_at(&mut self, limit: usize, now: Instant) {
        let Some(log) = &self.log else {
            return;
        };
        self.dropped += 1;
        if self
            .reported
            .is_some_and(|last| now.duration_since(last) < DROP_REPORT_INTERVAL)
        {
            return;
        }
        log.warn(&format!(
            "inbound {}: dropped {} connection(s); all {limit} slots (max_inbound_connections) are in use",
            self.listener, self.dropped
        ));
        self.dropped = 0;
        self.reported = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_connections_are_reported_at_a_limited_rate() {
        let log = Arc::new(RingLog::new(8));
        let mut drops = DropReporter::new("lan", Some(log.clone()));
        let start = Instant::now();
        for _ in 0..100 {
            drops.record_at(256, start);
        }
        assert_eq!(log.len(), 1);
        let later = start + DROP_REPORT_INTERVAL;
        drops.record_at(256, later);
        drops.record_at(256, later);
        let messages: Vec<_> = log
            .entries()
            .into_iter()
            .map(|entry| entry.message)
            .collect();
        assert_eq!(messages.len(), 2, "{messages:?}");
        assert!(messages[0].contains("inbound lan: dropped 1 connection"));
        // The 99 drops that were not reported yet, and the one that triggered the report.
        assert!(messages[1].contains("dropped 100 connection"));
        assert!(messages[1].contains("all 256 slots"));
        // Without a log there is nothing to do.
        DropReporter::default().record(1);
    }

    #[test]
    fn admission_rejects_immediately_when_full_and_recovers() {
        let gate = Admission::new("test", 2);
        let first = gate.try_acquire().unwrap();
        let second = gate.try_acquire().unwrap();
        assert_eq!(gate.try_acquire().unwrap_err(), Overloaded("test"));
        assert_eq!(gate.available(), 0);
        drop(first);
        let third = gate.try_acquire().unwrap();
        assert!(gate.try_acquire().is_err());
        drop((second, third));
        assert_eq!(gate.available(), gate.capacity());
    }

    #[test]
    fn admission_clones_share_capacity() {
        let gate = Admission::new("shared", 1);
        let clone = gate.clone();
        let _permit = gate.try_acquire().unwrap();
        assert!(clone.try_acquire().is_err());
    }

    #[test]
    fn defaults_are_valid_and_zero_is_rejected() {
        assert!(RelayLimits::default().validate().is_ok());
        assert!(ClientLimits::default().validate().is_ok());
        let limits = RelayLimits {
            max_dns_lookups: 0,
            ..RelayLimits::default()
        };
        assert_eq!(
            limits.validate(),
            Err(LimitsError::InvalidCount("max_dns_lookups"))
        );
        let limits = ClientLimits {
            bridge_idle_timeout: Duration::ZERO,
            ..ClientLimits::default()
        };
        assert_eq!(limits.validate(), Err(LimitsError::InvalidTimeout));
        let limits = RelayLimits {
            h2_idle_timeout: Duration::ZERO,
            ..RelayLimits::default()
        };
        assert_eq!(
            limits.validate(),
            Err(LimitsError::InvalidDuration("h2_idle_timeout"))
        );
        let defaults = RelayLimits::default();
        assert_eq!(
            defaults.h2_unauthenticated_idle_timeout,
            Duration::from_secs(20)
        );
        assert_eq!(defaults.h2_idle_timeout, Duration::from_secs(120));
    }

    #[test]
    fn classifies_transient_accept_errors() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
        ] {
            assert!(
                is_transient_accept_error(&io::Error::from(kind)),
                "{kind:?}"
            );
        }
        #[cfg(unix)]
        {
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(24)));
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(23)));
        }
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::AddrInUse,
        ] {
            assert!(
                !is_transient_accept_error(&io::Error::from(kind)),
                "{kind:?}"
            );
        }
        #[cfg(unix)]
        assert!(!is_transient_accept_error(&io::Error::from_raw_os_error(9)));
    }

    // U11: accept(2) reports pending network errors of the new socket through accept
    // itself on Linux; they must not stop the listener.
    #[cfg(target_os = "linux")]
    #[test]
    fn network_errnos_are_transient_accept_errors() {
        for (name, code) in [
            ("EPROTO", libc::EPROTO),
            ("ENETDOWN", libc::ENETDOWN),
            ("EHOSTDOWN", libc::EHOSTDOWN),
            ("ENONET", libc::ENONET),
            ("EHOSTUNREACH", libc::EHOSTUNREACH),
            ("ENETUNREACH", libc::ENETUNREACH),
            ("ENOPROTOOPT", libc::ENOPROTOOPT),
            ("EOPNOTSUPP", libc::EOPNOTSUPP),
        ] {
            assert!(
                is_transient_accept_error(&io::Error::from_raw_os_error(code)),
                "{name}"
            );
        }
        for (name, code) in [
            ("EBADF", libc::EBADF),
            ("EINVAL", libc::EINVAL),
            ("EFAULT", libc::EFAULT),
            ("ENOTSOCK", libc::ENOTSOCK),
        ] {
            assert!(
                !is_transient_accept_error(&io::Error::from_raw_os_error(code)),
                "{name}"
            );
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_network_errnos_are_transient_accept_errors() {
        for (name, code) in [
            ("ENETDOWN", 50),
            ("ENETUNREACH", 51),
            ("EHOSTDOWN", 64),
            ("EHOSTUNREACH", 65),
            ("EPROTO", 100),
        ] {
            assert!(
                is_transient_accept_error(&io::Error::from_raw_os_error(code)),
                "{name}"
            );
        }
        for (name, code) in [("EBADF", 9), ("EINVAL", 22)] {
            assert!(
                !is_transient_accept_error(&io::Error::from_raw_os_error(code)),
                "{name}"
            );
        }
    }

    #[test]
    fn backoff_is_bounded_and_resets() {
        let mut backoff = AcceptBackoff::new();
        let delays: Vec<_> = (0..6).map(|_| backoff.next_delay()).collect();
        assert_eq!(delays[0], AcceptBackoff::MIN);
        assert!(delays.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(*delays.last().unwrap(), AcceptBackoff::MAX);
        backoff.reset();
        assert_eq!(backoff.next_delay(), AcceptBackoff::MIN);
    }
}
