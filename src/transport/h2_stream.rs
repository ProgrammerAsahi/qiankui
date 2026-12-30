//! `h2-stream`: v2 streams multiplexed over a small pool of HTTP/2 sessions.
//!
//! Each stream is an HTTP/2 `POST <path>` whose request body starts with the v2
//! preamble and whose response body starts with the 1-byte in-band status (see
//! `docs/PROTOCOL.md`). Up to `max_connections` TLS sessions are kept open; each one is
//! driven by a background task that also sends HTTP/2 `PING` keepalives so that a
//! silently dropped connection (NAT or load-balancer idle eviction) is detected.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, Bytes};
use h2::{Ping, Reason, RecvStream, SendStream, client::SendRequest};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header::CONTENT_TYPE};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{Mutex, Notify},
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;

use super::tls::{RelayEndpoint, authority, build_connector, classify_tls_error, connect_any};
use crate::{
    Target,
    auth::Token,
    bootstrap::BootstrapResolver,
    error::{TARGET_DIAL_STAGE, TransportError},
    protocol::{Command, PING_NONCE_BYTES, StreamStatus, encode_preamble},
    transport::{
        BoxedStream, CaMode, DatagramMode, OpenContext, OpenError, StreamOpener,
        TransportCapabilities,
    },
};

/// Request path used when none is configured.
pub const DEFAULT_PATH: &str = "/qiankui/v2";
/// Header that carries `Bearer <token>` when none is configured.
pub const DEFAULT_AUTH_HEADER: &str = "authorization";
/// Upper bound on a configured request path.
pub const MAX_PATH_BYTES: usize = 256;
/// Upper bound on `max_connections`.
pub const MAX_CONNECTIONS: usize = 8;
/// Upper bound on `max_concurrent_streams`.
pub const MAX_CONCURRENT_STREAMS: usize = 1024;

/// Largest chunk handed to HTTP/2 by a single `poll_write`.
const MAX_WRITE_CHUNK: usize = 64 * 1024;
/// Smallest flow-control window HTTP/2 permits as an initial setting.
pub const MIN_WINDOW: u32 = 65_535;
/// Largest flow-control window HTTP/2 permits.
pub const MAX_WINDOW: u32 = (1 << 31) - 1;
/// Largest `initial_stream_window` accepted; one stalled stream can buffer this much.
pub const MAX_STREAM_WINDOW: u32 = 16 * 1024 * 1024;
/// Router builds trade single-stream throughput for memory: every stalled stream can
/// hold one full stream window.
pub const DEFAULT_STREAM_WINDOW: u32 = if cfg!(feature = "router") {
    64 * 1024
} else {
    256 * 1024
};
/// Covers the default number of concurrent streams.
pub const DEFAULT_CONNECTION_WINDOW: u32 = if cfg!(feature = "router") {
    2 * 1024 * 1024
} else {
    8 * 1024 * 1024
};
/// Bound on the size of response headers accepted from the relay.
const MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
const STATUS_STAGE: &str = "relay_status";

/// Validates an `h2-stream` request path.
///
/// The path must start with `/`, be at most [`MAX_PATH_BYTES`] long, and consist of
/// visible ASCII without a query or fragment.
pub fn validate_path(path: &str) -> Result<(), TransportError> {
    if !path.starts_with('/')
        || path.len() > MAX_PATH_BYTES
        || !path.bytes().all(|byte| byte.is_ascii_graphic())
        || path.contains(['?', '#'])
    {
        return Err(TransportError::InvalidConfig(format!(
            "path must start with '/', contain only visible ASCII without '?' or '#', and be at most {MAX_PATH_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Parses the name of the header that carries the bearer token.
///
/// Rejects names that HTTP/2 forbids or that the protocol already uses.
pub fn parse_auth_header(name: &str) -> Result<HeaderName, TransportError> {
    let invalid = || TransportError::InvalidConfig(format!("auth header {name:?} is not usable"));
    if name.is_empty() {
        return Err(invalid());
    }
    let header = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
    const RESERVED: [&str; 9] = [
        "connection",
        "content-length",
        "content-type",
        "host",
        "keep-alive",
        "proxy-connection",
        "te",
        "transfer-encoding",
        "upgrade",
    ];
    if RESERVED.contains(&header.as_str()) {
        return Err(invalid());
    }
    Ok(header)
}

/// Settings for the `h2-stream` carrier.
#[derive(Clone, Debug)]
pub struct H2StreamOptions {
    /// `https://host[:port]` of the relay or its front door.
    pub endpoint: String,
    /// Request path routed to the relay.
    pub path: String,
    /// Header carrying `Bearer <token>`.
    pub auth_header: String,
    pub token: Token,
    pub ca_path: Option<PathBuf>,
    /// Defaults to [`CaMode::SystemAndCustom`] with a CA file, else [`CaMode::System`].
    pub ca_mode: Option<CaMode>,
    /// TLS server name (and HTTP authority) to present instead of the endpoint host.
    pub sni_override: Option<String>,
    pub insecure: bool,
    /// Upper bound for reaching the relay, including session establishment.
    pub connect_timeout: Duration,
    pub resolver: Arc<BootstrapResolver>,
    /// Linux `SO_MARK` for connections to the relay.
    pub outbound_mark: Option<u32>,
    /// HTTP/2 sessions kept open to the relay.
    pub max_connections: usize,
    /// Streams opened concurrently on one session (further capped by the relay).
    pub max_concurrent_streams: usize,
    /// Received bytes one stream may buffer until they are read.
    pub initial_stream_window: u32,
    /// Raised to `max_concurrent_streams * initial_stream_window` (capped at the HTTP/2
    /// maximum) when smaller, so unread streams can never exhaust the connection
    /// window and freeze every other stream on the session.
    pub initial_connection_window: u32,
    /// Mean interval between keepalive `PING` frames (jittered by ±20%).
    pub ping_interval: Duration,
    /// A session whose `PING` is not acknowledged within this time is closed.
    pub ping_timeout: Duration,
}

impl H2StreamOptions {
    pub fn new(endpoint: impl Into<String>, token: Token) -> Self {
        Self {
            endpoint: endpoint.into(),
            path: DEFAULT_PATH.to_owned(),
            auth_header: DEFAULT_AUTH_HEADER.to_owned(),
            token,
            ca_path: None,
            ca_mode: None,
            sni_override: None,
            insecure: false,
            connect_timeout: Duration::from_secs(10),
            resolver: Arc::new(BootstrapResolver::system()),
            outbound_mark: None,
            max_connections: 2,
            max_concurrent_streams: 32,
            initial_stream_window: DEFAULT_STREAM_WINDOW,
            initial_connection_window: DEFAULT_CONNECTION_WINDOW,
            ping_interval: Duration::from_secs(30),
            ping_timeout: Duration::from_secs(10),
        }
    }
}

/// A snapshot of one pooled session, for status output and tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionInfo {
    /// Monotonically increasing per transport; a new value means a new connection.
    pub epoch: u64,
    pub active_streams: usize,
    pub closed: bool,
}

/// The `h2-stream` carrier. Clones share one session pool.
#[derive(Clone)]
pub struct H2StreamTransport {
    inner: Arc<Inner>,
}

struct Inner {
    endpoint: RelayEndpoint,
    uri: Uri,
    auth_header: HeaderName,
    auth_value: HeaderValue,
    connector: TlsConnector,
    connect_timeout: Duration,
    resolver: Arc<BootstrapResolver>,
    outbound_mark: Option<u32>,
    max_streams: usize,
    stream_window: u32,
    connection_window: u32,
    ping_interval: Duration,
    ping_timeout: Duration,
    slots: Vec<Mutex<Option<Arc<Session>>>>,
    released: Arc<Notify>,
    next_epoch: AtomicU64,
    /// Lets a test hold one open between sending its request and its preamble.
    #[cfg(test)]
    preamble_gate: std::sync::Mutex<Option<PreambleGate>>,
}

#[cfg(test)]
struct PreambleGate {
    reached: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

struct Session {
    epoch: u64,
    sender: SendRequest<Bytes>,
    active: AtomicUsize,
    closed: Arc<AtomicBool>,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// One stream slot on a session; released (and waiters woken) on drop.
struct StreamPermit {
    session: Arc<Session>,
    released: Arc<Notify>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.session.active.fetch_sub(1, Ordering::AcqRel);
        self.released.notify_waiters();
    }
}

enum OpenFailure {
    /// The session cannot carry new streams; another session may be tried.
    Retry(TransportError),
    /// The session did not answer in time; it is presumed dead.
    Timeout(TransportError),
    Fatal(TransportError),
}

/// The connection window that keeps `max_streams` full stream windows from starving
/// the rest of the session, capped at the HTTP/2 maximum.
pub fn required_connection_window(max_streams: usize, stream_window: u32) -> u32 {
    u32::try_from(max_streams)
        .unwrap_or(u32::MAX)
        .saturating_mul(stream_window)
        .min(MAX_WINDOW)
}

fn invalid(message: impl Into<String>) -> TransportError {
    TransportError::InvalidConfig(message.into())
}

impl H2StreamTransport {
    pub fn from_options(options: H2StreamOptions) -> Result<Self, TransportError> {
        let endpoint = RelayEndpoint::parse(&options.endpoint, options.sni_override.as_deref())?;
        if options.connect_timeout.is_zero() {
            return Err(invalid("relay connect timeout must be greater than zero"));
        }
        validate_path(&options.path)?;
        let auth_header = parse_auth_header(&options.auth_header)?;
        if !(1..=MAX_CONNECTIONS).contains(&options.max_connections) {
            return Err(invalid(format!(
                "max_connections must be between 1 and {MAX_CONNECTIONS}"
            )));
        }
        if !(1..=MAX_CONCURRENT_STREAMS).contains(&options.max_concurrent_streams) {
            return Err(invalid(format!(
                "max_concurrent_streams must be between 1 and {MAX_CONCURRENT_STREAMS}"
            )));
        }
        for (name, value, max) in [
            (
                "initial_stream_window",
                options.initial_stream_window,
                MAX_STREAM_WINDOW,
            ),
            (
                "initial_connection_window",
                options.initial_connection_window,
                MAX_WINDOW,
            ),
        ] {
            if !(MIN_WINDOW..=max).contains(&value) {
                return Err(invalid(format!(
                    "{name} must be between {MIN_WINDOW} and {max}"
                )));
            }
        }
        let connection_window = options
            .initial_connection_window
            .max(required_connection_window(
                options.max_concurrent_streams,
                options.initial_stream_window,
            ));
        if options.ping_interval.is_zero() || options.ping_timeout.is_zero() {
            return Err(invalid(
                "ping interval and timeout must be greater than zero",
            ));
        }

        let connector = build_connector(
            options.ca_path.as_deref(),
            options.ca_mode,
            options.insecure,
            &[b"h2", b"http/1.1"],
        )?;
        let host = options.sni_override.as_deref().unwrap_or(&endpoint.host);
        // The HTTP authority names the TLS server; the default port is left implicit.
        let mut request_authority = authority(host, endpoint.port);
        if endpoint.port == 443 {
            request_authority.truncate(request_authority.len() - ":443".len());
        }
        let uri = format!("https://{request_authority}{}", options.path)
            .parse::<Uri>()
            .map_err(|_| invalid("relay request URI is invalid"))?;
        let mut auth_value = HeaderValue::from_str(&format!("Bearer {}", options.token.expose()))
            .map_err(|_| invalid("token cannot be sent in an HTTP header"))?;
        // Keep the credential out of the HPACK dynamic table (`never_indexed`).
        auth_value.set_sensitive(true);

        Ok(Self {
            inner: Arc::new(Inner {
                endpoint,
                uri,
                auth_header,
                auth_value,
                connector,
                connect_timeout: options.connect_timeout,
                resolver: options.resolver,
                outbound_mark: options.outbound_mark,
                max_streams: options.max_concurrent_streams,
                stream_window: options.initial_stream_window,
                connection_window,
                ping_interval: options.ping_interval,
                ping_timeout: options.ping_timeout,
                slots: (0..options.max_connections)
                    .map(|_| Mutex::new(None))
                    .collect(),
                released: Arc::new(Notify::new()),
                next_epoch: AtomicU64::new(0),
                #[cfg(test)]
                preamble_gate: Default::default(),
            }),
        })
    }

    /// The relay socket authority, with IPv6 literals bracketed exactly once.
    pub fn relay_authority(&self) -> String {
        self.inner.endpoint.authority()
    }

    pub fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            multiplex: true,
            datagram: DatagramMode::Unsupported,
        }
    }

    /// The sessions currently held by the pool.
    pub async fn sessions(&self) -> Vec<SessionInfo> {
        let mut sessions = Vec::new();
        for slot in &self.inner.slots {
            if let Some(session) = slot.lock().await.as_ref() {
                sessions.push(SessionInfo {
                    epoch: session.epoch,
                    active_streams: session.active.load(Ordering::Acquire),
                    closed: session.is_closed(),
                });
            }
        }
        sessions
    }

    /// Opens a tunnelled TCP stream (`cmd = TCP`).
    ///
    /// Reaching the relay (session establishment and response headers) is bounded by
    /// the earlier of `ctx.deadline` and the connect timeout; the in-band status, which
    /// the relay sends only after dialing the target, is awaited until `ctx.deadline`.
    pub async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        self.open_tcp_detailed(target, ctx)
            .await
            .map_err(|failure| failure.error)
    }

    /// Like [`Self::open_tcp`], but a failure also names the session epoch it is
    /// attributed to, so that streams lost to one dead session count as one fault.
    pub async fn open_tcp_detailed(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, OpenError> {
        let stream = self
            .open(&Command::Tcp(target), ctx, false, TARGET_DIAL_STAGE)
            .await?;
        Ok(Box::new(stream))
    }

    /// The connection window actually advertised, after raising it to cover every
    /// concurrent stream window.
    pub fn connection_window(&self) -> u32 {
        self.inner.connection_window
    }

    /// Opens a `cmd = DNS` stream that carries length-prefixed DNS messages
    /// (see [`crate::protocol::write_dns_frame`] and [`crate::protocol::read_dns_frame`]).
    pub async fn open_dns(&self, ctx: &OpenContext) -> Result<BoxedStream, TransportError> {
        self.open_dns_detailed(ctx)
            .await
            .map_err(|failure| failure.error)
    }

    /// Like [`Self::open_dns`], but a failure also names the session it belongs to.
    pub async fn open_dns_detailed(&self, ctx: &OpenContext) -> Result<BoxedStream, OpenError> {
        let stream = self.open(&Command::Dns, ctx, false, STATUS_STAGE).await?;
        Ok(Box::new(stream))
    }

    /// Sends a `cmd = PING` probe and returns the round-trip time of the stream,
    /// including session establishment when no session was open.
    pub async fn ping(&self, ctx: &OpenContext) -> Result<Duration, TransportError> {
        let nonce = random_u64().to_be_bytes();
        let started = Instant::now();
        let mut stream = self
            .open(&Command::Ping(nonce), ctx, true, STATUS_STAGE)
            .await
            .map_err(|failure| failure.error)?;
        let mut echoed = [0_u8; PING_NONCE_BYTES];
        match timeout_at(ctx.deadline, stream.read_exact(&mut echoed)).await {
            Err(_) => Err(TransportError::DeadlineExceeded {
                stage: STATUS_STAGE,
            }),
            Ok(Err(error)) => Err(stream_read_error(&error)),
            Ok(Ok(_)) if echoed != nonce => Err(TransportError::ProtocolViolation(
                "relay echoed a different PING nonce".into(),
            )),
            Ok(Ok(_)) => Ok(started.elapsed()),
        }
    }

    /// Opens one stream, trying other sessions when one turns out to be closed.
    ///
    /// A reused session that does not answer before the relay deadline is presumed
    /// dead: it is closed at once and, if `ctx.deadline` leaves time, the open is
    /// retried once on a freshly established session.
    async fn open(
        &self,
        command: &Command,
        ctx: &OpenContext,
        end_of_request: bool,
        status_stage: &'static str,
    ) -> Result<H2TunnelStream, OpenError> {
        let inner = &self.inner;
        let mut relay_deadline = ctx.deadline.min(Instant::now() + inner.connect_timeout);
        let preamble = encode_preamble(command, 0);
        let mut last = OpenError::from(TransportError::SessionClosed);
        let mut prefer_fresh = false;
        let mut timeout_retried = false;
        // One attempt per slot, plus the single retry after a timed-out session.
        for _ in 0..inner.slots.len() + 2 {
            let (permit, fresh) = inner
                .checkout(relay_deadline, ctx.pool_wait, prefer_fresh)
                .await?;
            let epoch = Some(permit.session.epoch);
            let (send, recv) = match inner
                .start_stream(
                    &permit.session,
                    preamble.clone(),
                    end_of_request,
                    relay_deadline,
                )
                .await
            {
                Ok(halves) => halves,
                Err(OpenFailure::Retry(error)) => {
                    permit.session.mark_closed();
                    last = OpenError::new(error, epoch);
                    continue;
                }
                Err(OpenFailure::Timeout(error)) => {
                    permit.session.mark_closed();
                    let failure = OpenError::new(error, epoch);
                    if fresh || timeout_retried || Instant::now() >= ctx.deadline {
                        return Err(failure);
                    }
                    timeout_retried = true;
                    prefer_fresh = true;
                    relay_deadline = ctx.deadline.min(Instant::now() + inner.connect_timeout);
                    last = failure;
                    continue;
                }
                Err(OpenFailure::Fatal(error)) => return Err(OpenError::new(error, None)),
            };
            let mut stream = H2TunnelStream::new(send, recv);
            stream.write_closed = end_of_request;
            stream.cancel_on_drop = true;
            stream.permit = Some(permit);

            let mut status = [0_u8; 1];
            match timeout_at(ctx.deadline, stream.read_exact(&mut status)).await {
                Err(_) => {
                    return Err(OpenError::new(
                        TransportError::DeadlineExceeded {
                            stage: status_stage,
                        },
                        None,
                    ));
                }
                Ok(Err(error)) => {
                    let reset = error
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<h2::Error>())
                        .is_some_and(h2::Error::is_reset);
                    let error = stream_read_error(&error);
                    let failed_epoch = (error == TransportError::SessionClosed && !reset)
                        .then(|| stream.permit.as_ref().map(|permit| permit.session.epoch))
                        .flatten();
                    return Err(OpenError::new(error, failed_epoch));
                }
                Ok(Ok(_)) => {}
            }
            // In-band statuses are independent answers from a live session.
            parse_status(status[0]).map_err(OpenError::from)?;
            return Ok(stream);
        }
        Err(last)
    }
}

impl StreamOpener for H2StreamTransport {
    async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        H2StreamTransport::open_tcp(self, target, ctx).await
    }

    async fn open_tcp_detailed(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, OpenError> {
        H2StreamTransport::open_tcp_detailed(self, target, ctx).await
    }
}

fn stream_read_error(error: &io::Error) -> TransportError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        TransportError::ProtocolViolation("relay ended the stream before responding".into())
    } else {
        TransportError::SessionClosed
    }
}

impl Inner {
    /// Reserves a stream slot, reusing a live session with spare capacity, otherwise
    /// establishing a session in an empty slot (one establishment per slot at a time),
    /// otherwise waiting for a slot to be released.
    ///
    /// `pool_wait` bounds that wait further, but not the time to establish a session.
    /// With `prefer_fresh`, an empty slot is filled with a new session before any live
    /// session is reused. Returns whether the permit is on a session established here.
    async fn checkout(
        &self,
        deadline: Instant,
        pool_wait: Option<Duration>,
        mut prefer_fresh: bool,
    ) -> Result<(StreamPermit, bool), TransportError> {
        let mut full_until = None;
        'outer: loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();

            let mut locked = false;
            for slot in &self.slots {
                // A connector may hold this lock while another session has capacity.
                let Ok(mut guard) = slot.try_lock() else {
                    locked = true;
                    continue;
                };
                if let Some(session) = guard.as_ref() {
                    if session.is_closed() {
                        // In-flight streams keep the session alive until they drain.
                        *guard = None;
                    } else if !prefer_fresh && let Some(permit) = self.try_reserve(session) {
                        return Ok((permit, false));
                    }
                }
            }
            for slot in &self.slots {
                let Ok(mut guard) = slot.try_lock() else {
                    continue;
                };
                if let Some(session) = guard.as_ref()
                    && !session.is_closed()
                {
                    if !prefer_fresh && let Some(permit) = self.try_reserve(session) {
                        return Ok((permit, false));
                    }
                    continue;
                }
                let session = self.connect(deadline).await?;
                *guard = Some(session.clone());
                if let Some(permit) = self.try_reserve(&session) {
                    return Ok((permit, true));
                }
            }
            if locked {
                for slot in &self.slots {
                    let mut guard = tokio::select! {
                        () = released.as_mut() => continue 'outer,
                        guard = lock_slot(slot, deadline) => guard?,
                    };
                    if let Some(session) = guard.as_ref()
                        && !session.is_closed()
                    {
                        if !prefer_fresh && let Some(permit) = self.try_reserve(session) {
                            return Ok((permit, false));
                        }
                        continue;
                    }
                    let session = self.connect(deadline).await?;
                    *guard = Some(session.clone());
                    if let Some(permit) = self.try_reserve(&session) {
                        return Ok((permit, true));
                    }
                }
            }
            if prefer_fresh {
                // Every slot holds a live session: reuse one instead.
                prefer_fresh = false;
                continue;
            }
            let full_until = *full_until.get_or_insert_with(|| {
                pool_wait.map_or(deadline, |wait| deadline.min(Instant::now() + wait))
            });
            if timeout_at(full_until, released).await.is_err() {
                return Err(TransportError::LocalOverloaded("h2 stream"));
            }
        }
    }

    fn try_reserve(&self, session: &Arc<Session>) -> Option<StreamPermit> {
        let limit = self
            .max_streams
            .min(session.sender.current_max_send_streams());
        session
            .active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < limit).then_some(active + 1)
            })
            .ok()?;
        Some(StreamPermit {
            session: session.clone(),
            released: self.released.clone(),
        })
    }

    async fn connect(&self, deadline: Instant) -> Result<Arc<Session>, TransportError> {
        let addrs = self
            .resolver
            .resolve(&self.endpoint.host, self.endpoint.port, deadline)
            .await?;
        let tcp = connect_any(&addrs, deadline, self.outbound_mark).await?;
        let tls = match timeout_at(
            deadline,
            self.connector
                .connect(self.endpoint.server_name.clone(), tcp),
        )
        .await
        {
            Err(_) => return Err(TransportError::DeadlineExceeded { stage: "relay_tls" }),
            Ok(Err(error)) => return Err(classify_tls_error(&error)),
            Ok(Ok(tls)) => tls,
        };
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(TransportError::ProtocolViolation(
                "relay did not negotiate HTTP/2 (ALPN h2)".into(),
            ));
        }

        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(self.stream_window)
            .initial_connection_window_size(self.connection_window)
            .max_header_list_size(MAX_HEADER_LIST_BYTES);
        let (sender, connection) =
            match timeout_at(deadline, builder.handshake::<_, Bytes>(tls)).await {
                Err(_) => return Err(TransportError::DeadlineExceeded { stage: "relay_h2" }),
                Ok(Err(error)) => {
                    return Err(TransportError::RelayConnectFailed(format!(
                        "HTTP/2 handshake failed: {error}"
                    )));
                }
                Ok(Ok(parts)) => parts,
            };

        let closed = Arc::new(AtomicBool::new(false));
        tokio::spawn(drive_session(
            connection,
            closed.clone(),
            self.released.clone(),
            self.ping_interval,
            self.ping_timeout,
        ));
        Ok(Arc::new(Session {
            epoch: self.next_epoch.fetch_add(1, Ordering::Relaxed) + 1,
            sender,
            active: AtomicUsize::new(0),
            closed,
        }))
    }

    fn build_request(&self) -> Request<()> {
        let mut request = Request::new(());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = self.uri.clone();
        let headers = request.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(self.auth_header.clone(), self.auth_value.clone());
        request
    }

    #[cfg(test)]
    async fn hold_before_preamble(&self) {
        let gate = self.preamble_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            let _ = gate.reached.send(());
            let _ = gate.release.await;
        }
    }

    async fn start_stream(
        &self,
        session: &Session,
        preamble: Bytes,
        end_of_request: bool,
        deadline: Instant,
    ) -> Result<(SendStream<Bytes>, RecvStream), OpenFailure> {
        let sender = session.sender.clone();
        let mut sender = match timeout_at(deadline, sender.ready()).await {
            Err(_) => {
                return Err(OpenFailure::Timeout(TransportError::DeadlineExceeded {
                    stage: "relay_stream",
                }));
            }
            Ok(Err(error)) => return Err(open_failure(error)),
            Ok(Ok(sender)) => sender,
        };
        let (response, mut body) = sender
            .send_request(self.build_request(), false)
            .map_err(open_failure)?;
        #[cfg(test)]
        self.hold_before_preamble().await;
        // The preamble is small and bounded, so buffering it ahead of capacity is safe.
        body.reserve_capacity(preamble.len());
        if body.send_data(preamble, end_of_request).is_err() {
            return Err(classify_aborted_preamble_send(session, response, deadline).await);
        }

        let response = match timeout_at(deadline, response).await {
            Err(_) => {
                return Err(OpenFailure::Timeout(TransportError::DeadlineExceeded {
                    stage: "relay_response",
                }));
            }
            Ok(Err(error)) => return Err(open_failure(error)),
            Ok(Ok(response)) => response,
        };
        if response.status() != StatusCode::OK {
            body.send_reset(Reason::CANCEL);
            return Err(OpenFailure::Fatal(TransportError::UnexpectedResponse {
                status: response.status().as_u16(),
            }));
        }
        Ok((body, response.into_body()))
    }
}

async fn lock_slot(
    slot: &Mutex<Option<Arc<Session>>>,
    deadline: Instant,
) -> Result<tokio::sync::MutexGuard<'_, Option<Arc<Session>>>, TransportError> {
    timeout_at(deadline, slot.lock())
        .await
        .map_err(|_| TransportError::DeadlineExceeded {
            stage: "relay_session",
        })
}

fn open_failure(error: h2::Error) -> OpenFailure {
    if error.is_go_away() || error.is_io() || error.reason() == Some(Reason::REFUSED_STREAM) {
        OpenFailure::Retry(TransportError::SessionClosed)
    } else {
        OpenFailure::Fatal(TransportError::ProtocolViolation(format!(
            "HTTP/2 stream failed: {error}"
        )))
    }
}

/// Interprets the in-band status byte that starts a response body.
fn parse_status(byte: u8) -> Result<(), TransportError> {
    StreamStatus::from_u8(byte)
        .ok_or_else(|| {
            TransportError::ProtocolViolation(format!("unknown stream status {byte:#04x}"))
        })?
        .into_result()
}

/// Inspects the paired response future when sending the request preamble fails because the
/// stream or session closed between `send_request` and `send_data`.
async fn classify_aborted_preamble_send(
    session: &Session,
    response: h2::client::ResponseFuture,
    deadline: Instant,
) -> OpenFailure {
    match timeout_at(deadline, response).await {
        Ok(Ok(response)) if response.status() != StatusCode::OK => {
            OpenFailure::Fatal(TransportError::UnexpectedResponse {
                status: response.status().as_u16(),
            })
        }
        Ok(Ok(response)) => {
            // 200 OK headers arrived before send_data failed. A relay that refuses a stream
            // without reading it has sent the reason as the status byte. Otherwise inspect
            // how the response body ends, so a single-stream RST_STREAM does not evict a
            // healthy session, while a dead session still retries and attributes its epoch.
            let mut recv = response.into_body();
            let mut status_seen = false;
            loop {
                match timeout_at(deadline, recv.data()).await {
                    Ok(Some(Ok(data))) => {
                        if let Some(&byte) = data.first()
                            && !std::mem::replace(&mut status_seen, true)
                            && let Err(error) = parse_status(byte)
                        {
                            return OpenFailure::Fatal(error);
                        }
                    }
                    Ok(Some(Err(error))) => {
                        return if error.is_io() || error.is_go_away() || session.is_closed() {
                            OpenFailure::Retry(TransportError::SessionClosed)
                        } else if error.is_reset() {
                            OpenFailure::Fatal(TransportError::SessionClosed)
                        } else {
                            open_failure(error)
                        };
                    }
                    Ok(None) => {
                        return if session.is_closed() {
                            OpenFailure::Retry(TransportError::SessionClosed)
                        } else {
                            OpenFailure::Fatal(TransportError::SessionClosed)
                        };
                    }
                    Err(_) => {
                        return OpenFailure::Timeout(TransportError::DeadlineExceeded {
                            stage: "relay_response",
                        });
                    }
                }
            }
        }
        Ok(Err(error)) => open_failure(error),
        Err(_) => OpenFailure::Timeout(TransportError::DeadlineExceeded {
            stage: "relay_response",
        }),
    }
}

/// Drives one HTTP/2 connection and sends jittered keepalive `PING`s until the
/// connection ends or a `PING` goes unanswered.
async fn drive_session<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    closed: Arc<AtomicBool>,
    released: Arc<Notify>,
    interval: Duration,
    ping_timeout: Duration,
) where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let ping_pong = connection.ping_pong();
    let keepalive = async move {
        let Some(mut ping_pong) = ping_pong else {
            return std::future::pending().await;
        };
        loop {
            sleep(jittered(interval)).await;
            match timeout(ping_timeout, ping_pong.ping(Ping::opaque())).await {
                Ok(Ok(_)) => {}
                _ => return,
            }
        }
    };
    tokio::select! {
        _ = &mut connection => {}
        () = keepalive => {}
    }
    closed.store(true, Ordering::Release);
    released.notify_waiters();
}

/// `interval` scaled by a uniformly random factor in `[0.8, 1.2)`.
fn jittered(interval: Duration) -> Duration {
    let fifth = interval / 5;
    let spread = u64::try_from((fifth * 2).as_nanos())
        .unwrap_or(u64::MAX)
        .max(1);
    interval - fifth + Duration::from_nanos(random_u64() % spread)
}

/// A non-cryptographic random value for nonces and jitter.
fn random_u64() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    hasher.write_u128(now.as_nanos());
    hasher.finish()
}

/// A full-duplex byte stream over one HTTP/2 stream, used by both client and relay.
///
/// Flow control is strict in both directions: received capacity is released only as
/// bytes are copied into the caller's buffer, and writes wait for send capacity before
/// handing data to HTTP/2, so neither side ever buffers more than its window.
pub struct H2TunnelStream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    buffered: Bytes,
    read_closed: bool,
    write_closed: bool,
    cancel_on_drop: bool,
    permit: Option<StreamPermit>,
}

impl H2TunnelStream {
    pub fn new(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            buffered: Bytes::new(),
            read_closed: false,
            write_closed: false,
            cancel_on_drop: false,
            permit: None,
        }
    }

    /// Resets the stream immediately, releasing its window and stream slot.
    pub fn reset(&mut self) {
        self.send.send_reset(Reason::CANCEL);
        self.read_closed = true;
        self.write_closed = true;
        self.buffered.clear();
    }

    /// Waits until the peer resets the stream (including after half-closing its send side).
    pub async fn wait_reset(&mut self) {
        let _ = std::future::poll_fn(|cx| self.send.poll_reset(cx)).await;
    }
}

fn h2_to_io(error: h2::Error) -> io::Error {
    if error.is_io() {
        let error = error
            .into_io()
            .unwrap_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe));
        // TLS reports a connection cut without `close_notify` as `UnexpectedEof`, which
        // on a stream would read as a response that merely ended early.
        return if error.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(io::ErrorKind::BrokenPipe, error)
        } else {
            error
        };
    }
    let kind = if error.is_reset() || error.is_go_away() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, error)
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.buffered.is_empty() {
                let count = buf.remaining().min(this.buffered.len());
                buf.put_slice(&this.buffered[..count]);
                this.buffered.advance(count);
                // Only bytes actually handed to the caller reopen the peer's window.
                let _ = this.recv.flow_control().release_capacity(count);
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.recv.poll_data(cx)) {
                Some(Ok(chunk)) => this.buffered = chunk,
                Some(Err(error)) if error.reason() == Some(Reason::NO_ERROR) => {
                    this.read_closed = true;
                }
                Some(Err(error)) => return Poll::Ready(Err(h2_to_io(error))),
                None => this.read_closed = true,
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let wanted = buf.len().min(MAX_WRITE_CHUNK);
        this.send.reserve_capacity(wanted);
        loop {
            let capacity = this.send.capacity();
            if capacity > 0 {
                let count = capacity.min(wanted);
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..count]), false)
                    .map_err(h2_to_io)?;
                return Poll::Ready(Ok(count));
            }
            match ready!(this.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(error)) => return Poll::Ready(Err(h2_to_io(error))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Data is handed to HTTP/2 only once window capacity exists; the connection
        // task writes it out without further buffering.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        this.write_closed = true;
        // An empty DATA frame with END_STREAM half-closes the stream; reads continue.
        match this.send.send_data(Bytes::new(), true) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) if error.reason() == Some(Reason::NO_ERROR) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(h2_to_io(error))),
        }
    }
}

impl Drop for H2TunnelStream {
    fn drop(&mut self) {
        // Dropping both handles makes HTTP/2 reset an unfinished stream implicitly;
        // the client resets explicitly so the slot and window are reclaimed at once.
        if self.cancel_on_drop && !(self.read_closed && self.write_closed) {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tls::client_tls_config;

    const TOKEN: &str = "an-h2-client-test-token-0123456789";

    fn options(endpoint: &str) -> H2StreamOptions {
        H2StreamOptions::new(endpoint, Token::parse(TOKEN).unwrap())
    }

    async fn pooled_duplex(
        transport: &H2StreamTransport,
        server: h2::server::Builder,
    ) -> (
        Arc<Session>,
        h2::server::Connection<tokio::io::DuplexStream, Bytes>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let ((sender, connection), server) = tokio::try_join!(
            h2::client::handshake(client_io),
            server.handshake(server_io),
        )
        .unwrap();
        let closed = Arc::new(AtomicBool::new(false));
        tokio::spawn(drive_session(
            connection,
            closed.clone(),
            transport.inner.released.clone(),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ));
        (
            Arc::new(Session {
                epoch: 1,
                sender,
                active: AtomicUsize::new(0),
                closed,
            }),
            server,
        )
    }

    async fn duplex_tunnel(window: u32) -> (H2TunnelStream, SendStream<Bytes>, RecvStream) {
        let transport = H2StreamTransport::from_options(options("https://127.0.0.1:1")).unwrap();
        let mut builder = h2::server::Builder::new();
        builder.initial_window_size(window);
        let (session, mut server) = pooled_duplex(&transport, builder).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, send) = sender.send_request(Request::new(()), false).unwrap();
        let (request, mut respond) = server.accept().await.unwrap().unwrap();
        let server_send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| server.poll_closed(cx)).await;
        });
        let tunnel = H2TunnelStream::new(send, response.await.unwrap().into_body());
        (tunnel, server_send, request.into_body())
    }

    #[tokio::test]
    async fn u24_writes_only_the_window_the_peer_releases() {
        use tokio::io::AsyncWriteExt;

        const WINDOW: u32 = 8;
        const RELEASED: usize = 5;
        let (mut client, _send, mut recv) = duplex_tunnel(WINDOW).await;
        client.write_all(&[1; WINDOW as usize]).await.unwrap();
        assert_eq!(
            recv.data().await.unwrap().unwrap(),
            &[1; WINDOW as usize][..]
        );

        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut client)
                .poll_write(&mut cx, &[2; 16])
                .is_pending()
        );
        recv.flow_control().release_capacity(RELEASED).unwrap();
        assert_eq!(client.write(&[2; 16]).await.unwrap(), RELEASED);
        assert_eq!(recv.data().await.unwrap().unwrap(), &[2; RELEASED][..]);
        assert!(Pin::new(&mut client).poll_write(&mut cx, &[3]).is_pending());
    }

    #[tokio::test]
    async fn u25_cancel_resets_the_stream_and_no_error_preserves_end_stream_data() {
        let (mut client, mut send, _recv) = duplex_tunnel(65_535).await;
        send.send_reset(Reason::CANCEL);
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );

        let (mut client, mut send, _recv) = duplex_tunnel(65_535).await;
        send.send_data(Bytes::from_static(b"buffered"), true)
            .unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'b');
        assert_eq!(&client.buffered[..], b"uffered");
        send.send_reset(Reason::NO_ERROR);
        assert_eq!(
            std::future::poll_fn(|cx| client.send.poll_reset(cx))
                .await
                .unwrap(),
            Reason::NO_ERROR
        );
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).await.unwrap(), 7);
        assert_eq!(rest, b"uffered");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn u26_checkout_skips_a_locked_slot_to_reuse_a_healthy_sibling() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 2,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, _server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let _reconnecting = transport.inner.slots[0].lock().await;
        *transport.inner.slots[1].lock().await = Some(session.clone());
        let mut checkout = std::pin::pin!(transport.inner.checkout(
            Instant::now() + Duration::from_secs(2),
            None,
            false,
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let Poll::Ready(Ok((permit, fresh))) = checkout.as_mut().poll(&mut cx) else {
            panic!("checkout waited for slot 0 despite capacity in slot 1");
        };
        assert!(!fresh);
        assert!(Arc::ptr_eq(&permit.session, &session));
    }

    #[tokio::test]
    async fn checkout_wakes_on_sibling_release_while_another_slot_connects() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 2,
            max_concurrent_streams: 1,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, _server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let _reconnecting = transport.inner.slots[0].lock().await;
        *transport.inner.slots[1].lock().await = Some(session.clone());
        let held = transport
            .inner
            .try_reserve(&session)
            .expect("slot 1 holds one stream");
        let mut checkout = std::pin::pin!(transport.inner.checkout(
            Instant::now() + Duration::from_secs(2),
            Some(Duration::ZERO),
            false,
        ));
        let woken = Arc::new(AtomicBool::new(false));
        struct FlagWaker(Arc<AtomicBool>);
        impl std::task::Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let waker = std::task::Waker::from(Arc::new(FlagWaker(woken.clone())));
        let mut cx = Context::from_waker(&waker);
        // Deterministically advance checkout until it is parked on the blocked wait.
        assert!(checkout.as_mut().poll(&mut cx).is_pending());
        assert!(!woken.load(Ordering::Acquire));

        drop(held);
        assert!(woken.load(Ordering::Acquire));
        let (permit, fresh) = timeout(Duration::from_millis(500), checkout)
            .await
            .expect("checkout did not wake on sibling release")
            .unwrap();
        assert!(!fresh);
        assert!(Arc::ptr_eq(&permit.session, &session));
        // Slot 0 stayed locked throughout; permit came from sibling slot 1.
        drop(_reconnecting);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn session_drop_deduplicates_concurrent_opens_under_multithread() {
        use crate::selector::{GroupFailurePolicy, HealthState, RelayGroup, SelectorPolicy};

        for _ in 0..40 {
            let transport = H2StreamTransport::from_options(H2StreamOptions {
                max_connections: 1,
                max_concurrent_streams: 64,
                ..options("https://127.0.0.1:1")
            })
            .unwrap();
            let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
            let expected_epoch = session.epoch;
            *transport.inner.slots[0].lock().await = Some(session);

            let (all_accepted_tx, all_accepted_rx) = tokio::sync::oneshot::channel();
            let server_task = tokio::spawn(async move {
                let mut ping = server.ping_pong().unwrap();
                let mut streams = Vec::with_capacity(32);
                let mut req_bodies = Vec::with_capacity(32);
                for _ in 0..32 {
                    let (req, mut respond) = server.accept().await.unwrap().unwrap();
                    req_bodies.push(req.into_body());
                    let send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    streams.push(send);
                }
                // Wait for every client task to finish sending its preamble before dropping,
                // keeping request bodies alive so h2 does not send early RST_STREAMs.
                let read_preambles = async {
                    for body in &mut req_bodies {
                        let chunk = body.data().await.unwrap().unwrap();
                        assert!(!chunk.is_empty());
                    }
                };
                tokio::select! {
                    () = read_preambles => {}
                    result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
                }
                // Wait for the client to process all 32 response header frames before dropping.
                tokio::select! {
                    result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                    result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
                }
                let _ = all_accepted_tx.send(());
                drop(streams);
                drop(req_bodies);
                drop(server);
            });

            let group = Arc::new(
                RelayGroup::new(
                    "mt-drop",
                    vec![("primary".into(), transport.clone())],
                    SelectorPolicy::default(),
                    GroupFailurePolicy::Reject,
                )
                .unwrap(),
            );
            let mut handles = Vec::with_capacity(32);
            for _ in 0..32 {
                let transport = transport.clone();
                handles.push(tokio::spawn(async move {
                    let ctx = OpenContext::with_timeout(Duration::from_secs(3));
                    transport.open_dns_detailed(&ctx).await.err().unwrap()
                }));
            }
            all_accepted_rx.await.unwrap();
            server_task.await.unwrap();

            for handle in handles {
                let err = handle.await.unwrap();
                assert_eq!(err.error, TransportError::SessionClosed);
                assert_eq!(err.session_epoch, Some(expected_epoch));
                group.report_failure("primary", &err.error, err.session_epoch);
            }
            assert_ne!(group.health("primary"), Some(HealthState::Open));
        }
    }

    #[tokio::test]
    async fn aborted_preamble_send_distinguishes_session_drop_from_http_error() {
        // 1. Server sends 200 OK and drops the connection before the client calls send_data:
        //    send_data fails with "user error: inactive stream", which must classify as SessionClosed.
        let transport = H2StreamTransport::from_options(options("https://127.0.0.1:1")).unwrap();
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, mut body) = sender.send_request(Request::new(()), false).unwrap();
        let server_task = tokio::spawn(async move {
            let mut ping = server.ping_pong().unwrap();
            let (_req, mut respond) = server.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
            drop(send);
            drop(server);
        });
        server_task.await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        timeout(Duration::from_secs(2), async {
            while !session.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session did not mark itself closed after peer drop");
        assert!(body.send_data(Bytes::from_static(b"x"), false).is_err());
        assert!(matches!(
            classify_aborted_preamble_send(&session, response, deadline).await,
            OpenFailure::Retry(TransportError::SessionClosed)
        ));

        // 2. Server answers 502 and resets the half-open request stream before send_data:
        //    preserve UnexpectedResponse without closing the live session.
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, mut body) = sender.send_request(Request::new(()), false).unwrap();
        let server_task = tokio::spawn(async move {
            let mut ping = server.ping_pong().unwrap();
            let (req, mut respond) = server.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(
                    http::Response::builder().status(502).body(()).unwrap(),
                    true,
                )
                .unwrap();
            drop(send);
            drop(respond);
            drop(req);
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
            server
        });
        let _server = server_task.await.unwrap();
        assert!(body.send_data(Bytes::from_static(b"x"), false).is_err());
        assert!(matches!(
            classify_aborted_preamble_send(
                &session,
                response,
                Instant::now() + Duration::from_secs(2)
            )
            .await,
            OpenFailure::Fatal(TransportError::UnexpectedResponse { status: 502 })
        ));
        assert!(!session.is_closed());

        // 3. Server drops the connection before answering at all: response carries the IO error.
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, mut body) = sender.send_request(Request::new(()), false).unwrap();
        let server_task = tokio::spawn(async move {
            let (_req, _respond) = server.accept().await.unwrap().unwrap();
            drop(server);
        });
        server_task.await.unwrap();
        timeout(Duration::from_secs(2), async {
            while !session.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session did not mark itself closed after abrupt peer drop");
        assert!(body.send_data(Bytes::from_static(b"x"), false).is_err());
        assert!(matches!(
            classify_aborted_preamble_send(
                &session,
                response,
                Instant::now() + Duration::from_secs(2)
            )
            .await,
            OpenFailure::Retry(TransportError::SessionClosed)
        ));

        // 4. Server flushes 200 OK then resets only this stream while keeping the session alive:
        //    must return Fatal(SessionClosed) so open() does not close a healthy session.
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, mut body) = sender.send_request(Request::new(()), false).unwrap();
        let server_task = tokio::spawn(async move {
            let mut ping = server.ping_pong().unwrap();
            let (_req, mut respond) = server.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
            send.send_reset(Reason::CANCEL);
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
            server
        });
        let _server = server_task.await.unwrap();
        assert!(body.send_data(Bytes::from_static(b"x"), false).is_err());
        assert!(matches!(
            classify_aborted_preamble_send(
                &session,
                response,
                Instant::now() + Duration::from_secs(2)
            )
            .await,
            OpenFailure::Fatal(TransportError::SessionClosed)
        ));
        assert!(!session.is_closed());

        // 5. Server sends 200 OK with END_STREAM and drops the half-open request stream while
        //    keeping the session alive: must also return Fatal(SessionClosed), not Retry.
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        let mut sender = session.sender.clone().ready().await.unwrap();
        let (response, mut body) = sender.send_request(Request::new(()), false).unwrap();
        let server_task = tokio::spawn(async move {
            let mut ping = server.ping_pong().unwrap();
            let (req, mut respond) = server.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            drop(send);
            drop(respond);
            drop(req);
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
            server
        });
        let _server = server_task.await.unwrap();
        assert!(body.send_data(Bytes::from_static(b"x"), false).is_err());
        assert!(matches!(
            classify_aborted_preamble_send(
                &session,
                response,
                Instant::now() + Duration::from_secs(2)
            )
            .await,
            OpenFailure::Fatal(TransportError::SessionClosed)
        ));
        assert!(!session.is_closed());
    }

    type H2Server = h2::server::Connection<tokio::io::DuplexStream, Bytes>;

    /// Waits until the client has processed everything the server queued so far.
    async fn flush_to_client(server: &mut H2Server, ping: &mut h2::PingPong) {
        // The first PING may overtake queued frames; the second cannot.
        for _ in 0..2 {
            tokio::select! {
                result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
            }
        }
    }

    /// Opens a DNS stream that the server refuses before the preamble is sent, the way
    /// the relay refuses one it has no capacity for: `200`, `data` with `END_STREAM`, and
    /// the unread request stream dropped.
    async fn open_refused_before_preamble(
        transport: &H2StreamTransport,
        server: &mut H2Server,
        ping: &mut h2::PingPong,
        data: &[u8],
    ) -> OpenError {
        let (reached, at_gate) = tokio::sync::oneshot::channel();
        let (release, held) = tokio::sync::oneshot::channel();
        *transport.inner.preamble_gate.lock().unwrap() = Some(PreambleGate {
            reached,
            release: held,
        });
        let context = OpenContext::with_timeout(Duration::from_secs(5));
        let relay = async {
            at_gate.await.unwrap();
            let (request, mut respond) = server.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::copy_from_slice(data), true).unwrap();
            drop((send, respond, request));
            flush_to_client(server, ping).await;
            release.send(()).unwrap();
        };
        let (opened, ()) = tokio::join!(transport.open_dns_detailed(&context), relay);
        opened.err().expect("the stream was refused")
    }

    #[tokio::test]
    async fn overload_status_that_overtakes_the_preamble_keeps_the_session() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        *transport.inner.slots[0].lock().await = Some(session.clone());
        let mut ping = server.ping_pong().unwrap();

        let overloaded = [StreamStatus::Overloaded.as_u8()];
        let failure =
            open_refused_before_preamble(&transport, &mut server, &mut ping, &overloaded).await;
        assert_eq!(failure.error, TransportError::RelayOverloaded);
        assert_eq!(failure.session_epoch, None);
        assert!(!session.is_closed());

        // The next request is carried by the very same connection.
        let server_task = tokio::spawn(async move {
            let (_request, mut respond) = server.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from_static(&[0]), false).unwrap();
            let next = server.accept().await;
            panic!(
                "unexpected request or end of connection: {}",
                next.is_some()
            );
        });
        let context = OpenContext::with_timeout(Duration::from_secs(5));
        let _stream = transport.open_dns(&context).await.unwrap();
        assert_eq!(
            transport.sessions().await,
            [SessionInfo {
                epoch: session.epoch,
                active_streams: 1,
                closed: false,
            }]
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn every_early_status_is_mapped_like_an_in_band_one() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        *transport.inner.slots[0].lock().await = Some(session.clone());
        let mut ping = server.ping_pong().unwrap();

        for (data, expected) in [
            (&[0x01][..], TransportError::PolicyDenied),
            (&[0x02], TransportError::TargetDnsFailed),
            (&[0x03], TransportError::TargetConnectFailed),
            (&[0x04], TransportError::UnsupportedCapability("v2 command")),
            (&[0x05], TransportError::RelayOverloaded),
            (
                &[0x7f],
                TransportError::ProtocolViolation("unknown stream status 0x7f".into()),
            ),
            // Nothing that explains why the request half is gone.
            (&[0x00], TransportError::SessionClosed),
            (&[], TransportError::SessionClosed),
        ] {
            let failure =
                open_refused_before_preamble(&transport, &mut server, &mut ping, data).await;
            assert_eq!(failure.error, expected, "{data:?}");
            assert_eq!(failure.session_epoch, None, "{data:?}");
            assert!(!session.is_closed(), "{data:?}");
        }
    }

    #[tokio::test]
    async fn u27_only_a_dead_h2_session_has_an_epoch_on_stream_failure() {
        use tokio::sync::mpsc;

        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        *transport.inner.slots[0].lock().await = Some(session.clone());
        let (headers_sent, mut headers) = mpsc::channel(1);
        let (proceed, mut server_steps) = mpsc::channel(1);
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (_request, mut respond) = server.accept().await.unwrap().unwrap();
                respond
                    .send_response(
                        http::Response::builder().status(502).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
            }
            let mut ping = server.ping_pong().unwrap();
            for reset in [true, false] {
                let (_request, mut respond) = server.accept().await.unwrap().unwrap();
                let mut body = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                tokio::select! {
                    result = ping.ping(Ping::opaque()) => { result.unwrap(); }
                    result = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("{result:?}"),
                };
                headers_sent.send(()).await.unwrap();
                assert_eq!(server_steps.recv().await, Some(()));
                if reset {
                    body.send_reset(Reason::CANCEL);
                }
            }
        });
        let context = OpenContext::with_timeout(Duration::from_secs(3));
        for _ in 0..3 {
            let error = transport.open_dns_detailed(&context).await.err().unwrap();
            assert_eq!(
                error.error,
                TransportError::UnexpectedResponse { status: 502 }
            );
            assert_eq!(
                error.session_epoch, None,
                "502 was returned by a live session"
            );
            assert!(!session.is_closed());
        }
        for epoch in [None, Some(session.epoch)] {
            let mut open = std::pin::pin!(transport.open_dns_detailed(&context));
            tokio::select! {
                result = &mut open => panic!("open completed before the status body: {:?}", result.err()),
                signal = headers.recv() => assert_eq!(signal, Some(())),
            }
            // The PING acknowledgement proves the response headers reached the client.
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(open.as_mut().poll(&mut cx).is_pending());
            proceed.send(()).await.unwrap();
            let error = open.await.err().unwrap();
            assert_eq!(error.error, TransportError::SessionClosed);
            assert_eq!(error.session_epoch, epoch);
            assert_eq!(session.is_closed(), epoch.is_some());
        }
        server_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn live_h2_502_responses_open_the_group_breaker() {
        use crate::selector::{GroupFailurePolicy, HealthState, RelayGroup, SelectorPolicy};

        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let (session, mut server) = pooled_duplex(&transport, h2::server::Builder::new()).await;
        *transport.inner.slots[0].lock().await = Some(session.clone());
        let server_task = tokio::spawn(async move {
            while let Some(Ok((_request, mut respond))) = server.accept().await {
                let response = http::Response::builder().status(502).body(()).unwrap();
                respond.send_response(response, true).unwrap();
            }
        });
        let policy = SelectorPolicy {
            base_cooldown: Duration::from_secs(2),
            min_state_hold: Duration::ZERO,
            jitter_percent: 0,
            ..SelectorPolicy::default()
        };
        let group = RelayGroup::new(
            "live-session",
            vec![("primary".into(), transport)],
            policy.clone(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();
        let open = || async {
            let target = Target::new("example.test", 443).unwrap();
            let ctx = OpenContext::with_timeout(Duration::from_secs(3));
            group.open_tcp(target, &ctx).await.err().unwrap()
        };
        for _ in 0..3 {
            assert_eq!(
                open().await,
                TransportError::UnexpectedResponse { status: 502 }
            );
        }
        assert!(!session.is_closed());
        assert_eq!(group.health("primary"), Some(HealthState::Open));
        assert!(matches!(
            open().await,
            TransportError::RelayConnectFailed(_)
        ));
        tokio::time::advance(policy.base_cooldown).await;
        assert_eq!(
            open().await,
            TransportError::UnexpectedResponse { status: 502 }
        );
        assert_eq!(group.member_health()[0].openings, 2);
        tokio::time::advance(policy.base_cooldown).await;
        assert!(matches!(
            open().await,
            TransportError::RelayConnectFailed(_)
        ));
        tokio::time::advance(policy.base_cooldown).await;
        assert_eq!(
            open().await,
            TransportError::UnexpectedResponse { status: 502 }
        );
        assert!(!session.is_closed());
        server_task.abort();
    }

    #[tokio::test]
    async fn cancelling_32_in_flight_h2_opens_releases_every_stream_permit() {
        const STREAMS: usize = 32;
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            max_concurrent_streams: STREAMS,
            initial_stream_window: MIN_WINDOW,
            initial_connection_window: MIN_WINDOW,
            ..options("https://127.0.0.1:1")
        })
        .unwrap();
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(STREAMS as u32);
        let (session, mut server) = pooled_duplex(&transport, builder).await;
        *transport.inner.slots[0].lock().await = Some(session);
        let mut opens = tokio::task::JoinSet::new();
        let ctx = OpenContext::with_timeout(Duration::from_secs(3));
        for _ in 0..STREAMS {
            let (transport, ctx) = (transport.clone(), ctx.clone());
            opens.spawn(async move { transport.open_dns(&ctx).await });
        }
        let mut pending = Vec::new();
        for _ in 0..STREAMS {
            let (request, response) = timeout_at(ctx.deadline, server.accept())
                .await
                .expect("client must open every stream")
                .unwrap()
                .unwrap();
            pending.push((request, response));
        }
        assert_eq!(transport.sessions().await[0].active_streams, STREAMS);
        opens.abort_all();
        while let Some(joined) = opens.join_next().await {
            assert!(matches!(joined, Err(error) if error.is_cancelled()));
        }
        assert_eq!(transport.sessions().await[0].active_streams, 0);
        drop(pending);
    }

    #[test]
    fn defaults_match_the_specification() {
        let options = options("https://relay.example");
        assert_eq!(options.path, "/qiankui/v2");
        assert_eq!(options.auth_header, "authorization");
        assert_eq!(options.max_connections, 2);
        assert_eq!(options.max_concurrent_streams, 32);
        let (stream_window, connection_window) = if cfg!(feature = "router") {
            (64 * 1024, 2 * 1024 * 1024)
        } else {
            (256 * 1024, 8 * 1024 * 1024)
        };
        assert_eq!(options.initial_stream_window, stream_window);
        assert_eq!(options.initial_connection_window, connection_window);
        assert!(
            u64::from(options.initial_connection_window)
                >= options.max_concurrent_streams as u64 * u64::from(options.initial_stream_window)
        );
        assert_eq!(options.ping_interval, Duration::from_secs(30));
        assert_eq!(options.ping_timeout, Duration::from_secs(10));
        let transport = H2StreamTransport::from_options(options).unwrap();
        assert_eq!(transport.connection_window(), connection_window);
        assert!(transport.capabilities().multiplex);
        assert_eq!(transport.capabilities().datagram, DatagramMode::Unsupported);
        assert_eq!(transport.relay_authority(), "relay.example:443");
    }

    #[test]
    fn tls_offers_h2_and_never_sends_early_data() {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config =
            client_tls_config(provider, None, CaMode::System, false, &[b"h2", b"http/1.1"])
                .unwrap();
        assert!(!config.enable_early_data);
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn requests_mark_the_credential_never_indexed() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            auth_header: "X-Relay-Auth".to_owned(),
            path: "/edge/tunnel".to_owned(),
            ..options("https://relay.example:8443")
        })
        .unwrap();
        let request = transport.inner.build_request();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            request.uri().to_string(),
            "https://relay.example:8443/edge/tunnel"
        );
        assert_eq!(
            request.headers()[CONTENT_TYPE],
            HeaderValue::from_static("application/octet-stream")
        );
        let credential = &request.headers()["x-relay-auth"];
        assert!(credential.is_sensitive());
        assert_eq!(credential.to_str().unwrap(), format!("Bearer {TOKEN}"));
        assert!(!request.headers().contains_key("authorization"));
    }

    #[test]
    fn sni_override_sets_the_request_authority() {
        let transport = H2StreamTransport::from_options(H2StreamOptions {
            sni_override: Some("front.example.net".to_owned()),
            ..options("https://[2001:db8::1]")
        })
        .unwrap();
        assert_eq!(
            transport.inner.build_request().uri().to_string(),
            "https://front.example.net/qiankui/v2"
        );
        assert_eq!(transport.relay_authority(), "[2001:db8::1]:443");
    }

    #[test]
    fn validates_paths() {
        for path in ["/", "/qiankui/v2", "/a-b_c.d~e/%20"] {
            assert!(validate_path(path).is_ok(), "{path}");
        }
        let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        for path in [
            "",
            "qiankui",
            "/with space",
            "/query?x=1",
            "/frag#x",
            "/é",
            "/tab\t",
            long.as_str(),
        ] {
            assert!(validate_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn validates_auth_header_names() {
        assert_eq!(
            parse_auth_header("Authorization").unwrap().as_str(),
            "authorization"
        );
        assert_eq!(
            parse_auth_header("x-edge-key").unwrap().as_str(),
            "x-edge-key"
        );
        for name in [
            "",
            ":path",
            "bad header",
            "x\u{e9}",
            "connection",
            "Content-Type",
            "host",
            "te",
        ] {
            assert!(parse_auth_header(name).is_err(), "{name}");
        }
    }

    #[test]
    fn rejects_invalid_options() {
        let cases = [
            H2StreamOptions {
                max_connections: 0,
                ..options("https://relay.example")
            },
            H2StreamOptions {
                max_connections: MAX_CONNECTIONS + 1,
                ..options("https://relay.example")
            },
            H2StreamOptions {
                max_concurrent_streams: 0,
                ..options("https://relay.example")
            },
            H2StreamOptions {
                initial_stream_window: 1024,
                ..options("https://relay.example")
            },
            H2StreamOptions {
                ping_interval: Duration::ZERO,
                ..options("https://relay.example")
            },
            H2StreamOptions {
                path: "relative".to_owned(),
                ..options("https://relay.example")
            },
            H2StreamOptions {
                auth_header: "bad header".to_owned(),
                ..options("https://relay.example")
            },
            H2StreamOptions {
                connect_timeout: Duration::ZERO,
                ..options("https://relay.example")
            },
            options("http://relay.example"),
            options("https://relay.example/path"),
        ];
        for case in cases {
            assert!(
                matches!(
                    H2StreamTransport::from_options(case),
                    Err(TransportError::InvalidConfig(_))
                ),
                "invalid options must be rejected"
            );
        }
    }

    #[test]
    fn connection_window_covers_every_concurrent_stream_window() {
        let raised = H2StreamTransport::from_options(H2StreamOptions {
            max_concurrent_streams: 64,
            initial_stream_window: 512 * 1024,
            initial_connection_window: MIN_WINDOW,
            ..options("https://relay.example")
        })
        .unwrap();
        assert_eq!(raised.connection_window(), 32 * 1024 * 1024);

        // A larger configured window is kept as is.
        let kept = H2StreamTransport::from_options(H2StreamOptions {
            max_concurrent_streams: 2,
            initial_stream_window: MIN_WINDOW,
            initial_connection_window: 4 * 1024 * 1024,
            ..options("https://relay.example")
        })
        .unwrap();
        assert_eq!(kept.connection_window(), 4 * 1024 * 1024);

        // The product is capped at the HTTP/2 maximum.
        let capped = H2StreamTransport::from_options(H2StreamOptions {
            max_concurrent_streams: MAX_CONCURRENT_STREAMS,
            initial_stream_window: MAX_STREAM_WINDOW,
            ..options("https://relay.example")
        })
        .unwrap();
        assert_eq!(capped.connection_window(), MAX_WINDOW);
        assert_eq!(
            required_connection_window(usize::MAX, MAX_WINDOW),
            MAX_WINDOW
        );
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let interval = Duration::from_secs(30);
        for _ in 0..1000 {
            let value = jittered(interval);
            assert!(value >= Duration::from_secs(24) && value < Duration::from_secs(36));
        }
        assert!(jittered(Duration::from_nanos(1)) >= Duration::from_nanos(1));
        assert_ne!(random_u64(), random_u64());
    }
}
