//! The remote relay: legacy HTTP/1.1 `CONNECT` (v1) and HTTP/2 v2 streams.
//!
//! In TLS mode ALPN selects the protocol per connection (`h2` serves v2 streams,
//! anything else the v1 `CONNECT` handler), so v0.1 clients keep working. In `h2c`
//! mode the relay speaks plaintext HTTP/2 with prior knowledge for a local reverse
//! proxy (such as Caddy) that terminates public TLS.
//!
//! An optional second listener (`compat`) serves third-party VLESS-over-WebSocket
//! clients under the same policy and admission limits.

mod compat;

pub use compat::{CompatRelayConfig, serve_compat, serve_compat_with_shutdown};

use std::{
    collections::HashMap,
    future::Future,
    io::{self, IoSlice},
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, bail};
use bytes::Bytes;
use h2::{RecvStream, server::SendResponse};
use http::{
    HeaderName, HeaderValue, Method, Request, Response, StatusCode,
    header::{CONTENT_LENGTH, CONTENT_TYPE},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use crate::{
    Target,
    auth::CredentialStore,
    bridge::bridge_with_idle_timeout,
    http_head::read_header,
    limits::{AcceptBackoff, Admission, RelayAdmission, RelayLimits, accept_resilient},
    policy::{Policy, PolicyError},
    protocol::{
        Command, MAX_DNS_MESSAGE_BYTES, ProtocolError, StreamStatus, read_dns_frame, read_preamble,
        write_dns_frame,
    },
    sniff::PrefixedStream,
    socket::abort_on_close,
    transport::{
        DEFAULT_AUTH_HEADER, DEFAULT_PATH, H2TunnelStream, parse_auth_header, validate_path,
    },
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Resolver used by `cmd = DNS` streams when none is configured.
pub const DEFAULT_DNS_UPSTREAM: &str = "1.1.1.1:53";
/// How long in-flight connections may drain after a shutdown request.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Concurrent streams a client may open on one HTTP/2 connection.
const H2_MAX_CONCURRENT_STREAMS: u32 = 128;
const H2_STREAM_WINDOW: u32 = 128 * 1024;
/// Large enough for every concurrent stream to fill its window: streams whose reader
/// has paused can then never exhaust the connection window and freeze the others.
const H2_CONNECTION_WINDOW: u32 = H2_MAX_CONCURRENT_STREAMS * H2_STREAM_WINDOW;
/// How long an idle-closed connection may take to acknowledge `GOAWAY` before it is
/// dropped outright.
const H2_IDLE_CLOSE_GRACE: Duration = Duration::from_secs(2);
const H2_MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
/// Most bytes kept from a native client that sends before its target is connected.
const MAX_EARLY_BYTES: usize = 16 * 1024;
/// Upper bound for one upstream DNS exchange, including a TCP retry.
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// DNS queries in flight on one `cmd = DNS` stream.
const MAX_DNS_QUERIES_PER_STREAM: usize = 16;
const DNS_HEADER_BYTES: usize = 12;
/// Upper bound for writing one DNS response back (or waiting for a query slot), so a
/// client that stops reading cannot pin its stream's permits.
const DNS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Body of the generic response to anything that is not an authenticated tunnel.
const NOT_FOUND_BODY: &[u8] = concat!(
    "<!DOCTYPE html>\n",
    "<html>\n",
    "<head><title>404 Not Found</title></head>\n",
    "<body>\n",
    "<h1>Not Found</h1>\n",
    "<p>The requested URL was not found on this server.</p>\n",
    "</body>\n",
    "</html>\n",
)
.as_bytes();

#[derive(Clone)]
pub struct RelayConfig {
    /// `None` serves plaintext HTTP/2 (`h2c`) behind a TLS-terminating front door.
    acceptor: Option<ReloadableAcceptor>,
    credentials: CredentialStore,
    policy: Policy,
    limits: RelayLimits,
    admission: RelayAdmission,
    path: String,
    auth_header: HeaderName,
    dns_upstream: SocketAddr,
    drain_timeout: Duration,
}

impl RelayConfig {
    /// Builds a TLS relay with [`RelayLimits::default`].
    ///
    /// `credentials` accepts a [`CredentialStore`] or a single [`crate::auth::Token`].
    pub fn new(
        certificate_path: &Path,
        key_path: &Path,
        credentials: impl Into<CredentialStore>,
        policy: Policy,
    ) -> anyhow::Result<Self> {
        let acceptor = ReloadableAcceptor::load(certificate_path, key_path)?;
        Ok(Self::build(Some(acceptor), credentials.into(), policy))
    }

    /// Serves HTTP/2 only, which ends the HTTP/1.1 `CONNECT` carrier of older clients.
    ///
    /// Connections that do not negotiate `h2` are closed without an answer, so a probe
    /// cannot tell from `400` or `401` that a proxy is listening. A plaintext (`h2c`)
    /// relay never serves anything else.
    pub fn with_h2_only(mut self, h2_only: bool) -> anyhow::Result<Self> {
        if let Some(acceptor) = &mut self.acceptor {
            *acceptor = ReloadableAcceptor::load_with(
                &acceptor.certificate_path,
                &acceptor.key_path,
                h2_only,
            )?;
        }
        Ok(self)
    }

    /// Builds a plaintext HTTP/2 (prior knowledge) relay for a local reverse proxy.
    ///
    /// Only the v2 protocol is served; bind it to a loopback or private address.
    pub fn h2c(credentials: impl Into<CredentialStore>, policy: Policy) -> Self {
        Self::build(None, credentials.into(), policy)
    }

    fn build(
        acceptor: Option<ReloadableAcceptor>,
        credentials: CredentialStore,
        policy: Policy,
    ) -> Self {
        let limits = RelayLimits::default();
        let admission = RelayAdmission::new(&limits);
        Self {
            acceptor,
            credentials,
            policy: policy.with_admission(admission.dial.clone()),
            limits,
            admission,
            path: DEFAULT_PATH.to_owned(),
            auth_header: HeaderName::from_static(DEFAULT_AUTH_HEADER),
            dns_upstream: DEFAULT_DNS_UPSTREAM.parse().expect("valid default"),
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }

    /// Replaces the admission limits. Must be called before serving.
    pub fn with_limits(mut self, limits: RelayLimits) -> anyhow::Result<Self> {
        limits.validate()?;
        let admission = RelayAdmission::new(&limits);
        self.policy = self.policy.with_admission(admission.dial.clone());
        self.admission = admission;
        self.limits = limits;
        Ok(self)
    }

    /// Sets the HTTP/2 request path that carries v2 streams.
    pub fn with_path(mut self, path: impl Into<String>) -> anyhow::Result<Self> {
        let path = path.into();
        validate_path(&path)?;
        self.path = path;
        Ok(self)
    }

    /// Sets the header that carries `Bearer <token>` on v2 streams.
    pub fn with_auth_header(mut self, name: &str) -> anyhow::Result<Self> {
        self.auth_header = parse_auth_header(name)?;
        Ok(self)
    }

    /// Sets the trusted resolver that `cmd = DNS` queries are forwarded to.
    pub fn with_dns_upstream(mut self, upstream: SocketAddr) -> Self {
        self.dns_upstream = upstream;
        self
    }

    /// Sets how long in-flight connections may drain after a shutdown request.
    pub fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    pub fn limits(&self) -> &RelayLimits {
        &self.limits
    }

    pub fn is_h2c(&self) -> bool {
        self.acceptor.is_none()
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn dns_upstream(&self) -> SocketAddr {
        self.dns_upstream
    }

    /// The reloadable TLS acceptor, or `None` in `h2c` mode.
    ///
    /// The handle shares state with every clone of this config, so reloading it
    /// affects a relay that is already serving.
    pub fn tls(&self) -> Option<&ReloadableAcceptor> {
        self.acceptor.as_ref()
    }
}

/// A TLS acceptor whose certificate and key can be replaced while serving.
///
/// Each new connection takes the acceptor that is current when its handshake
/// starts; connections that are already established keep their session untouched.
#[derive(Clone)]
pub struct ReloadableAcceptor {
    current: Arc<RwLock<TlsAcceptor>>,
    certificate_path: PathBuf,
    key_path: PathBuf,
    h2_only: bool,
}

impl ReloadableAcceptor {
    /// Loads and validates the certificate chain and private key at the given paths.
    pub fn load(certificate_path: &Path, key_path: &Path) -> anyhow::Result<Self> {
        Self::load_with(certificate_path, key_path, false)
    }

    fn load_with(certificate_path: &Path, key_path: &Path, h2_only: bool) -> anyhow::Result<Self> {
        let config = server_tls_config(certificate_path, key_path, h2_only)?;
        Ok(Self {
            current: Arc::new(RwLock::new(TlsAcceptor::from(Arc::new(config)))),
            certificate_path: certificate_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            h2_only,
        })
    }

    /// Re-reads the certificate and key from their original paths and swaps them in.
    ///
    /// The new configuration is fully built and validated first. On any error the
    /// previous certificate stays active and the error is returned.
    pub fn reload(&self) -> anyhow::Result<()> {
        let config = server_tls_config(&self.certificate_path, &self.key_path, self.h2_only)?;
        *self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = TlsAcceptor::from(Arc::new(config));
        Ok(())
    }

    pub fn certificate_path(&self) -> &Path {
        &self.certificate_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// The acceptor for the next handshake.
    fn current(&self) -> TlsAcceptor {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

fn server_tls_config(
    certificate_path: &Path,
    key_path: &Path,
    h2_only: bool,
) -> anyhow::Result<ServerConfig> {
    let certificates = CertificateDer::pem_file_iter(certificate_path)
        .context("could not open TLS certificate")?
        .collect::<Result<Vec<_>, _>>()
        .context("could not parse TLS certificate")?;
    if certificates.is_empty() {
        bail!("TLS certificate file contains no certificates");
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .context("could not open or parse TLS private key")?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("could not configure TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .context("TLS certificate and private key do not match")?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    if !h2_only {
        config.alpn_protocols.push(b"http/1.1".to_vec());
    }
    // 0-RTT data is replayable; tunnel requests must never be accepted from it.
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    Ok(config)
}

/// Accepts connections until a non-transient listener error occurs.
///
/// Connections beyond `max_accepted_connections` are closed immediately; transient
/// accept failures such as descriptor exhaustion are retried with bounded backoff.
pub async fn serve(listener: TcpListener, config: Arc<RelayConfig>) -> io::Result<()> {
    let (_never, shutdown) = watch::channel(false);
    serve_with_shutdown(listener, config, shutdown).await
}

/// Like [`serve`], but stops gracefully once `shutdown` becomes `true`.
///
/// The listener is closed first, HTTP/2 connections receive `GOAWAY` so their
/// in-flight streams can finish, and whatever is still running after the configured
/// drain timeout is aborted.
pub async fn serve_with_shutdown(
    listener: TcpListener,
    config: Arc<RelayConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut backoff = AcceptBackoff::new();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = accept_resilient(&listener, &mut backoff) => {
                let (stream, _) = accepted?;
                let Ok(accepted) = config.admission.accepted.try_acquire() else {
                    drop(stream);
                    continue;
                };
                let config = config.clone();
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let _accepted = accepted;
                    handle_connection(stream, config, shutdown).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            () = shutdown_requested(&mut shutdown) => break,
        }
    }
    drop(listener);
    let _ = timeout(config.drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.shutdown().await;
    Ok(())
}

/// Resolves once a shutdown is requested; never resolves if the sender is gone.
async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    if shutdown.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// A TCP stream that, while armed, is closed with `RST` instead of `FIN` when dropped.
///
/// A bridge is armed for as long as its transfer is incomplete, so that no way of ending
/// it early (an error, or the task being aborted at the drain timeout) lets the peer take
/// a truncated stream for a complete one.
struct AbortOnDropTcp {
    stream: TcpStream,
    armed: bool,
}

impl AbortOnDropTcp {
    /// Starts disarmed: dropping it closes the stream normally.
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            armed: false,
        }
    }
}

impl Drop for AbortOnDropTcp {
    fn drop(&mut self) {
        if self.armed {
            abort_on_close(&self.stream);
        }
    }
}

impl AsyncRead for AbortOnDropTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for AbortOnDropTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, data)
    }

    // TLS counts on vectored writes: its last attempt to send an alert is a single one.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

/// A client transport whose socket can be armed as an [`AbortOnDropTcp`].
trait ArmAbort {
    fn set_armed(&mut self, armed: bool);
}

impl ArmAbort for AbortOnDropTcp {
    fn set_armed(&mut self, armed: bool) {
        self.armed = armed;
    }
}

impl ArmAbort for tokio_rustls::server::TlsStream<AbortOnDropTcp> {
    fn set_armed(&mut self, armed: bool) {
        self.get_mut().0.set_armed(armed);
    }
}

/// An in-memory pipe has no reset.
#[cfg(test)]
impl ArmAbort for tokio::io::DuplexStream {
    fn set_armed(&mut self, _armed: bool) {}
}

async fn handle_connection(
    stream: TcpStream,
    config: Arc<RelayConfig>,
    shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let stream = AbortOnDropTcp::new(stream);
    let Ok(handshake) = config.admission.tls_handshakes.try_acquire() else {
        return;
    };
    let Some(acceptor) = config.acceptor.as_ref().map(ReloadableAcceptor::current) else {
        serve_h2(stream, handshake, &config, shutdown).await;
        return;
    };
    let mut tls = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        _ => return,
    };
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        serve_h2(tls, handshake, &config, shutdown).await;
    } else if !acceptor
        .config()
        .alpn_protocols
        .contains(&b"http/1.1".to_vec())
    {
        // The handshake already failed for clients that offered other protocols; this one
        // offered none.
        let _ = timeout(HANDSHAKE_TIMEOUT, tls.shutdown()).await;
    } else {
        drop(handshake);
        serve_h1(tls, &config).await;
    }
}

/// Serves one HTTP/2 connection, one task per stream, until it closes.
///
/// A connection with no stream in flight is closed with `GOAWAY` once it has been idle
/// for [`RelayLimits::h2_idle_timeout`], or, before its first authenticated stream,
/// [`RelayLimits::h2_unauthenticated_idle_timeout`] after it was set up, so idle or
/// half-open connections cannot hold an accepted-connection permit forever.
async fn serve_h2<T>(
    io: T,
    handshake: OwnedSemaphorePermit,
    config: &Arc<RelayConfig>,
    mut shutdown: watch::Receiver<bool>,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_header_list_size(H2_MAX_HEADER_LIST_BYTES);
    let mut connection = match timeout(HANDSHAKE_TIMEOUT, builder.handshake::<_, Bytes>(io)).await {
        Ok(Ok(connection)) => connection,
        _ => return,
    };
    drop(handshake);

    let established = Instant::now();
    let mut idle_since = established;
    let authenticated = Arc::new(AtomicBool::new(false));
    let mut streams = JoinSet::new();
    let mut draining = false;
    let mut close_by: Option<Instant> = None;
    loop {
        let idle_deadline = if authenticated.load(Ordering::Acquire) {
            idle_since + config.limits.h2_idle_timeout
        } else {
            // Rejected requests are not activity: the unauthenticated budget is fixed.
            established + config.limits.h2_unauthenticated_idle_timeout
        };
        let idle = streams.is_empty() && !draining;
        let close_deadline = close_by.unwrap_or(idle_deadline);
        tokio::select! {
            request = connection.accept() => match request {
                Some(Ok((request, respond))) => {
                    let config = config.clone();
                    let authenticated = authenticated.clone();
                    streams.spawn(async move {
                        handle_h2_stream(request, respond, &config, &authenticated).await;
                    });
                }
                Some(Err(_)) | None => break,
            },
            Some(_) = streams.join_next(), if !streams.is_empty() => {
                if streams.is_empty() {
                    idle_since = Instant::now();
                    if close_by.is_some() {
                        // Give the last response time to flush before dropping the peer.
                        close_by = Some(idle_since + H2_IDLE_CLOSE_GRACE);
                    }
                }
            }
            () = shutdown_requested(&mut shutdown), if !draining => {
                draining = true;
                // Sends GOAWAY; `accept` keeps driving in-flight streams until they end.
                connection.graceful_shutdown();
            }
            () = sleep_until(idle_deadline), if idle => {
                draining = true;
                connection.graceful_shutdown();
                close_by = Some(Instant::now() + H2_IDLE_CLOSE_GRACE);
            }
            // A peer that never acknowledges GOAWAY is dropped once nothing is in flight.
            () = sleep_until(close_deadline), if close_by.is_some() && streams.is_empty() => break,
        }
    }
    // Streams cannot make progress without the connection; abort any leftovers.
    streams.shutdown().await;
}

fn is_tunnel_request<B>(request: &Request<B>, config: &RelayConfig) -> bool {
    request.method() == Method::POST
        && request.uri().path_and_query().map(|value| value.as_str()) == Some(config.path.as_str())
        && config
            .credentials
            .verify_bearer(
                request
                    .headers()
                    .get(&config.auth_header)
                    .and_then(|value| value.to_str().ok()),
            )
            .is_some()
}

/// Answers like an ordinary web server that has nothing at this URL.
///
/// Unauthenticated and non-tunnel requests all get this same response, so the relay
/// never discloses that it is a proxy.
fn send_not_found(mut respond: SendResponse<Bytes>, head: bool) {
    let mut response = Response::new(());
    *response.status_mut() = StatusCode::NOT_FOUND;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(NOT_FOUND_BODY.len()));
    if let Ok(mut body) = respond.send_response(response, head)
        && !head
    {
        // The body is a small constant, so it is bounded without reserving capacity.
        let _ = body.send_data(Bytes::from_static(NOT_FOUND_BODY), true);
    }
}

async fn handle_h2_stream(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: &RelayConfig,
    authenticated_once: &AtomicBool,
) {
    if !is_tunnel_request(&request, config) {
        send_not_found(respond, request.method() == Method::HEAD);
        return;
    }
    authenticated_once.store(true, Ordering::Release);
    let authenticated = config.admission.authenticated.try_acquire();
    let active = config.admission.active_streams.try_acquire();

    let mut response = Response::new(());
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let Ok(send) = respond.send_response(response, false) else {
        return;
    };
    let mut tunnel = H2TunnelStream::new(send, request.into_body());
    let (Ok(_authenticated), Ok(_active)) = (authenticated, active) else {
        finish_with_status(&mut tunnel, StreamStatus::Overloaded).await;
        return;
    };

    let command = match timeout(HEADER_TIMEOUT, read_preamble(&mut tunnel)).await {
        Ok(Ok(command)) => command,
        Ok(Err(ProtocolError::UnsupportedCommand(_))) => {
            finish_with_status(&mut tunnel, StreamStatus::UnsupportedCommand).await;
            return;
        }
        _ => {
            tunnel.reset();
            return;
        }
    };

    match command {
        Command::Tcp(target) => relay_tcp(tunnel, &target, config).await,
        Command::Dns => {
            if write_status(&mut tunnel, StreamStatus::Ok).await.is_ok() {
                relay_dns(tunnel, config).await;
            }
        }
        Command::Ping(nonce) => {
            let mut reply = [0_u8; 9];
            reply[0] = StreamStatus::Ok.as_u8();
            reply[1..].copy_from_slice(&nonce);
            let _ = tunnel.write_all(&reply).await;
            let _ = tunnel.shutdown().await;
        }
    }
}

async fn write_status(tunnel: &mut H2TunnelStream, status: StreamStatus) -> io::Result<()> {
    tunnel.write_all(&[status.as_u8()]).await?;
    tunnel.flush().await
}

/// Reports a failure status and ends the response stream.
async fn finish_with_status(tunnel: &mut H2TunnelStream, status: StreamStatus) {
    if write_status(tunnel, status).await.is_ok() {
        let _ = tunnel.shutdown().await;
    }
}

trait Abandonable: AsyncRead + Unpin {
    fn wait_abandoned(&mut self) -> impl Future<Output = ()> {
        std::future::pending()
    }
}

impl Abandonable for H2TunnelStream {
    async fn wait_abandoned(&mut self) {
        self.wait_reset().await;
    }
}

impl<S: AsyncRead + Unpin> Abandonable for BufReader<S> {}

#[cfg(test)]
impl Abandonable for tokio::io::DuplexStream {}

/// Runs `dial` for as long as the client waits for it, so that a dial nobody wants any
/// more releases its permits at once. Returns `None` once the client has given up.
///
/// The client can only be watched by reading from it until `max_early_bytes` or EOF;
/// for HTTP/2 streams, once reading stops it continues watching for stream resets.
/// With `end_is_abandonment`, the end of the client's data means that it gave up;
/// otherwise it is a half-close, and only an error or reset does.
async fn dial_while_wanted<C, F>(
    client: &mut C,
    end_is_abandonment: bool,
    max_early_bytes: usize,
    early: &mut Vec<u8>,
    dial: F,
) -> Option<F::Output>
where
    C: Abandonable,
    F: Future,
{
    let abandoned = async {
        let mut chunk = [0_u8; 1024];
        while early.len() < max_early_bytes {
            let room = chunk.len().min(max_early_bytes - early.len());
            match client.read(&mut chunk[..room]).await {
                Ok(0) if end_is_abandonment => return,
                Ok(0) => break,
                Ok(read) => early.extend_from_slice(&chunk[..read]),
                Err(_) => return,
            }
        }
        client.wait_abandoned().await;
    };
    tokio::select! {
        biased;
        () = abandoned => None,
        output = dial => Some(output),
    }
}

async fn relay_tcp(mut tunnel: H2TunnelStream, target: &Target, config: &RelayConfig) {
    let deadline = Instant::now() + config.policy.connect_timeout();
    let mut early = Vec::new();
    let dial = config.policy.dial_with_deadline(target, deadline);
    // An HTTP/2 client may half-close before the answer; giving up resets the stream.
    let Some(dialed) =
        dial_while_wanted(&mut tunnel, false, MAX_EARLY_BYTES, &mut early, dial).await
    else {
        return;
    };
    let mut outbound = match dialed {
        Ok(outbound) => AbortOnDropTcp::new(outbound),
        Err(error) => {
            finish_with_status(&mut tunnel, StreamStatus::from_policy_error(&error)).await;
            return;
        }
    };
    outbound.set_armed(true);
    if write_status(&mut tunnel, StreamStatus::Ok).await.is_err() {
        return;
    }
    let mut tunnel = PrefixedStream::new(early, tunnel);
    let bridged = bridge_with_idle_timeout(
        &mut tunnel,
        &mut outbound,
        config.limits.bridge_idle_timeout,
    )
    .await;
    if bridged.is_ok() {
        outbound.set_armed(false);
    }
}

/// Serves length-prefixed DNS queries until the client half-closes the stream.
///
/// Up to [`MAX_DNS_QUERIES_PER_STREAM`] queries are forwarded concurrently; responses
/// are written back as they complete and may arrive out of order (DNS message IDs
/// correlate them).
async fn relay_dns<S>(tunnel: S, config: &RelayConfig)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(tunnel);
    let writer = Arc::new(Mutex::new(writer));
    let slots = Arc::new(Semaphore::new(MAX_DNS_QUERIES_PER_STREAM));
    // Signalled when a response cannot be written back in time.
    let stalled = Arc::new(Notify::new());
    let mut queries = JoinSet::new();
    loop {
        while queries.try_join_next().is_some() {}
        let read = timeout(
            config.limits.bridge_idle_timeout,
            read_dns_frame(&mut reader),
        );
        let query = tokio::select! {
            read = read => match read {
                Ok(Ok(Some(query))) if query.len() >= DNS_HEADER_BYTES => query,
                Ok(Ok(None)) => break,
                // Idle, malformed, or reset: abandon the stream and every pending query.
                _ => return,
            },
            // The client stopped reading: abandon the stream and release its permits.
            () = stalled.notified() => return,
        };
        let slot = tokio::select! {
            slot = timeout(DNS_WRITE_TIMEOUT, slots.clone().acquire_owned()) => slot,
            () = stalled.notified() => return,
        };
        let Ok(Ok(slot)) = slot else {
            return;
        };
        let writer = writer.clone();
        let stalled = stalled.clone();
        let upstream = config.dns_upstream;
        let lookups = config.admission.dial.dns_lookups.clone();
        queries.spawn(async move {
            let _slot = slot;
            let response = forward_dns(&query, upstream, &lookups).await;
            let written = timeout(DNS_WRITE_TIMEOUT, async {
                let mut writer = writer.lock().await;
                write_dns_frame(&mut *writer, &response).await
            })
            .await;
            if !matches!(written, Ok(Ok(()))) {
                // `notify_one` keeps the signal until the stream loop observes it.
                stalled.notify_one();
            }
        });
    }
    // Each query is bounded by the upstream and write timeouts.
    while queries.join_next().await.is_some() {}
    let _ = writer.lock().await.shutdown().await;
}

/// Forwards one query to the trusted upstream, answering SERVFAIL on any failure.
async fn forward_dns(query: &[u8], upstream: SocketAddr, lookups: &Admission) -> Vec<u8> {
    let Ok(_lookup) = lookups.try_acquire() else {
        return servfail(query);
    };
    match timeout(DNS_QUERY_TIMEOUT, query_upstream(query, upstream)).await {
        Ok(Ok(response)) => response,
        _ => servfail(query),
    }
}

async fn query_upstream(query: &[u8], upstream: SocketAddr) -> io::Result<Vec<u8>> {
    let local: SocketAddr = if upstream.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    // A connected socket only receives datagrams from the upstream address.
    socket.connect(upstream).await?;
    socket.send(query).await?;
    let mut buffer = vec![0_u8; MAX_DNS_MESSAGE_BYTES + 1];
    loop {
        let received = socket.recv(&mut buffer).await?;
        let response = &buffer[..received];
        if !is_response_to(response, query) {
            continue;
        }
        let truncated = response[2] & 0x02 != 0;
        if truncated || received > MAX_DNS_MESSAGE_BYTES {
            return query_upstream_tcp(query, upstream).await;
        }
        return Ok(response.to_vec());
    }
}

async fn query_upstream_tcp(query: &[u8], upstream: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    let mut request = Vec::with_capacity(2 + query.len());
    request.extend_from_slice(&(query.len() as u16).to_be_bytes());
    request.extend_from_slice(query);
    stream.write_all(&request).await?;
    let length = usize::from(stream.read_u16().await?);
    if !(DNS_HEADER_BYTES..=MAX_DNS_MESSAGE_BYTES).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response size is out of bounds",
        ));
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    if !is_response_to(&response, query) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response does not match the query",
        ));
    }
    Ok(response)
}

fn is_response_to(response: &[u8], query: &[u8]) -> bool {
    response.len() >= DNS_HEADER_BYTES && response[..2] == query[..2] && response[2] & 0x80 != 0
}

/// A SERVFAIL response that echoes the query's ID, opcode, RD flag, and sections.
fn servfail(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    // QR = 1, keep OPCODE and RD, clear AA and TC.
    response[2] = 0x80 | (query[2] & 0x79);
    // RA = 1, RCODE = 2 (SERVFAIL).
    response[3] = 0x80 | 0x02;
    response
}

/// Serves one legacy HTTP/1.1 `CONNECT` request.
async fn serve_h1<S>(tls: S, config: &RelayConfig)
where
    S: AsyncRead + AsyncWrite + Unpin + ArmAbort,
{
    let mut stream = BufReader::new(tls);

    let header = match timeout(HEADER_TIMEOUT, read_header(&mut stream)).await {
        Ok(Ok(header)) => header,
        _ => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };
    let request = match parse_request(&header) {
        Ok(request) => request,
        Err(_) => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };

    if config
        .credentials
        .verify_bearer(request.authorization.as_deref())
        .is_none()
    {
        respond_and_close(&mut stream, 401, "Unauthorized").await;
        return;
    }
    let Ok(_authenticated) = config.admission.authenticated.try_acquire() else {
        respond_and_close(&mut stream, 503, "Service Unavailable").await;
        return;
    };

    let target = match Target::parse_authority(&request.authority) {
        Ok(target) => target,
        Err(_) => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };

    let deadline = Instant::now() + config.policy.connect_timeout();
    let mut early = Vec::new();
    let dial = config.policy.dial_with_deadline(&target, deadline);
    // A CONNECT client that closes before the answer has given up.
    let Some(dialed) =
        dial_while_wanted(&mut stream, true, MAX_EARLY_BYTES, &mut early, dial).await
    else {
        return;
    };
    let mut outbound = match dialed {
        Ok(outbound) => AbortOnDropTcp::new(outbound),
        Err(PolicyError::PortDenied | PolicyError::AddressDenied) => {
            respond_and_close(&mut stream, 403, "Forbidden").await;
            return;
        }
        Err(PolicyError::Overloaded(_)) => {
            respond_and_close(&mut stream, 503, "Service Unavailable").await;
            return;
        }
        Err(PolicyError::TimedOut) => {
            respond_and_close(&mut stream, 504, "Gateway Timeout").await;
            return;
        }
        Err(PolicyError::ResolveFailed | PolicyError::ConnectFailed) => {
            respond_and_close(&mut stream, 502, "Bad Gateway").await;
            return;
        }
    };

    let Ok(_active) = config.admission.active_streams.try_acquire() else {
        respond_and_close(&mut stream, 503, "Service Unavailable").await;
        return;
    };
    outbound.set_armed(true);
    stream.get_mut().set_armed(true);
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || stream.flush().await.is_err()
    {
        return;
    }
    let mut tunnel = PrefixedStream::new(early, &mut stream);
    let bridged = bridge_with_idle_timeout(
        &mut tunnel,
        &mut outbound,
        config.limits.bridge_idle_timeout,
    )
    .await;
    if bridged.is_ok() {
        outbound.set_armed(false);
        stream.get_mut().set_armed(false);
    }
}

struct ConnectRequest {
    authority: String,
    authorization: Option<String>,
}

fn parse_request(header: &[u8]) -> anyhow::Result<ConnectRequest> {
    if !header.is_ascii() {
        bail!("HTTP header is not ASCII");
    }
    let header = std::str::from_utf8(header).expect("ASCII is valid UTF-8");
    let mut lines = header.split("\r\n");
    let request_line = lines.next().context("HTTP request line is missing")?;
    let mut parts = request_line.split(' ');
    let method = parts.next();
    let authority = parts.next();
    let version = parts.next();
    if method != Some("CONNECT")
        || authority.is_none()
        || version != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        bail!("only HTTP/1.1 CONNECT is accepted");
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').context("HTTP header is malformed")?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || headers.contains_key(&name) {
            bail!("HTTP header is duplicated or unnamed");
        }
        headers.insert(name, value.trim().to_owned());
    }

    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|value| value != "0")
    {
        bail!("CONNECT request body is not accepted");
    }

    Ok(ConnectRequest {
        authority: authority.unwrap().to_owned(),
        authorization: headers.remove("authorization"),
    })
}

async fn respond_and_close<S>(stream: &mut S, status: u16, reason: &str)
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Connection: close\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::auth::Token;

    const TOKEN: &str = "a-relay-test-token-0123456789";

    fn write_certificate(directory: &Path) -> (PathBuf, PathBuf) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = directory.join("cert.pem");
        let key = directory.join("key.pem");
        std::fs::write(&certificate, cert.pem()).unwrap();
        std::fs::write(&key, signing_key.serialize_pem()).unwrap();
        (certificate, key)
    }

    fn policy() -> Policy {
        Policy::new([443].into_iter().collect(), false, Duration::from_secs(1)).unwrap()
    }

    fn relay_config(directory: &Path) -> RelayConfig {
        let (certificate, key) = write_certificate(directory);
        RelayConfig::new(&certificate, &key, Token::parse(TOKEN).unwrap(), policy()).unwrap()
    }

    fn request(method: Method, uri: &str, auth: Option<(&str, &str)>) -> Request<()> {
        let mut request = Request::new(());
        *request.method_mut() = method;
        *request.uri_mut() = uri.parse().unwrap();
        if let Some((name, value)) = auth {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        request
    }

    #[test]
    fn only_authenticated_posts_to_the_path_are_tunnels() {
        let config = RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy());
        assert!(config.is_h2c());
        assert_eq!(config.path(), DEFAULT_PATH);
        let bearer = format!("Bearer {TOKEN}");
        let good = ("authorization", bearer.as_str());
        let url = "https://relay.example/qiankui/v2";
        assert!(is_tunnel_request(
            &request(Method::POST, url, Some(good)),
            &config
        ));
        for rejected in [
            request(Method::GET, url, Some(good)),
            request(Method::POST, "https://relay.example/", Some(good)),
            request(
                Method::POST,
                "https://relay.example/qiankui/v2?x=1",
                Some(good),
            ),
            request(
                Method::POST,
                "https://relay.example/qiankui/v2/",
                Some(good),
            ),
            request(Method::POST, url, None),
            request(
                Method::POST,
                url,
                Some(("authorization", "Bearer wrong-token-0123456789")),
            ),
            request(Method::POST, url, Some(("x-relay-auth", bearer.as_str()))),
        ] {
            assert!(!is_tunnel_request(&rejected, &config), "{rejected:?}");
        }

        let custom = RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy())
            .with_path("/edge")
            .unwrap()
            .with_auth_header("X-Relay-Auth")
            .unwrap();
        assert!(is_tunnel_request(
            &request(
                Method::POST,
                "https://relay.example/edge",
                Some(("x-relay-auth", bearer.as_str()))
            ),
            &custom
        ));
        assert!(!is_tunnel_request(
            &request(Method::POST, "https://relay.example/edge", Some(good)),
            &custom
        ));
    }

    #[test]
    fn rejects_invalid_paths_and_auth_headers() {
        let config = || RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy());
        assert!(config().with_path("no-slash").is_err());
        assert!(config().with_path("/a b").is_err());
        assert!(config().with_auth_header("").is_err());
        assert!(config().with_auth_header("bad header").is_err());
    }

    #[tokio::test]
    async fn a_dial_keeps_what_the_client_sends_meanwhile() {
        let (mut client, mut relay) = tokio::io::duplex(64);
        let (connect, connected) = tokio::sync::oneshot::channel::<()>();
        let dialing = tokio::spawn(async move {
            let mut early = Vec::new();
            let dialed =
                dial_while_wanted(&mut relay, false, MAX_EARLY_BYTES, &mut early, connected).await;
            (dialed.is_some(), early)
        });
        // More than the pipe holds, so it is read while the dial is still running; the
        // half-close that follows does not end the dial.
        client.write_all(&[7; 200]).await.unwrap();
        client.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        assert!(!dialing.is_finished());
        connect.send(()).unwrap();
        let (dialed, early) = dialing.await.unwrap();
        assert!(dialed);
        assert_eq!(early, [7; 200]);
    }

    #[tokio::test]
    async fn a_dial_ends_with_a_client_that_gives_up() {
        let never = std::future::pending::<()>;
        // The end of the data means that an HTTP/1.1 client gave up.
        let (client, mut relay) = tokio::io::duplex(64);
        drop(client);
        let mut early = Vec::new();
        let dialed =
            dial_while_wanted(&mut relay, true, MAX_EARLY_BYTES, &mut early, never()).await;
        assert!(dialed.is_none());

        // A reset stream or connection reports an error.
        let mut broken = reset_reader();
        let dialed =
            dial_while_wanted(&mut broken, false, MAX_EARLY_BYTES, &mut early, never()).await;
        assert!(dialed.is_none());
    }

    #[tokio::test]
    async fn a_dial_reads_a_bounded_amount_of_early_data() {
        let (mut client, mut relay) = tokio::io::duplex(4 * MAX_EARLY_BYTES);
        client.write_all(&[1; 2 * MAX_EARLY_BYTES]).await.unwrap();
        let mut early = Vec::new();
        let dialed = dial_while_wanted(
            &mut relay,
            false,
            MAX_EARLY_BYTES,
            &mut early,
            tokio::task::yield_now(),
        )
        .await;
        assert!(dialed.is_some());
        assert_eq!(early.len(), MAX_EARLY_BYTES);
    }

    /// A reader that fails like a reset stream.
    fn reset_reader() -> impl Abandonable {
        struct Reset;
        impl Abandonable for Reset {}
        impl AsyncRead for Reset {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        Reset
    }

    #[test]
    fn servfail_echoes_the_query_identity() {
        let query = [0xab, 0xcd, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1, 7, 7];
        let response = servfail(&query);
        assert_eq!(&response[..2], &[0xab, 0xcd]);
        assert_eq!(response[2], 0x81);
        assert_eq!(response[3] & 0x0f, 2);
        assert_eq!(&response[4..], &query[4..]);
        assert!(is_response_to(&response, &query));
        assert!(!is_response_to(&query, &query));
        assert!(!is_response_to(&response[..11], &query));
        let mut other = response.clone();
        other[1] ^= 1;
        assert!(!is_response_to(&other, &query));
    }

    #[test]
    fn server_disables_early_data() {
        let temporary = tempfile::tempdir().unwrap();
        let (certificate, key) = write_certificate(temporary.path());
        let config = server_tls_config(&certificate, &key, false).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.send_half_rtt_data);
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(
            relay_config(temporary.path()).limits(),
            &RelayLimits::default()
        );
    }

    #[test]
    fn reload_swaps_in_a_new_valid_certificate() {
        let temporary = tempfile::tempdir().unwrap();
        let (certificate, key) = write_certificate(temporary.path());
        let acceptor = ReloadableAcceptor::load(&certificate, &key).unwrap();
        let before = acceptor.current().config().clone();

        write_certificate(temporary.path());
        acceptor.reload().unwrap();
        let after = acceptor.current().config().clone();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.max_early_data_size, 0);
        assert_eq!(
            after.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn h2_only_survives_a_reload() {
        let temporary = tempfile::tempdir().unwrap();
        write_certificate(temporary.path());
        let config = relay_config(temporary.path()).with_h2_only(true).unwrap();
        let tls = config.tls().unwrap();
        for _ in 0..2 {
            let current = tls.current().config().clone();
            assert_eq!(current.alpn_protocols, vec![b"h2".to_vec()]);
            assert_eq!(current.max_early_data_size, 0);
            tls.reload().unwrap();
        }
    }

    #[test]
    fn failed_reload_keeps_the_previous_certificate() {
        let temporary = tempfile::tempdir().unwrap();
        let (certificate, key) = write_certificate(temporary.path());
        let acceptor = ReloadableAcceptor::load(&certificate, &key).unwrap();
        let before = acceptor.current().config().clone();
        let original_key = std::fs::read(&key).unwrap();

        // A new certificate whose key has not been written yet (a half-finished renewal).
        let other = tempfile::tempdir().unwrap();
        let (new_certificate, _) = write_certificate(other.path());
        std::fs::copy(&new_certificate, &certificate).unwrap();
        let error = acceptor.reload().unwrap_err();
        assert!(format!("{error:#}").contains("do not match"), "{error:#}");

        std::fs::write(&key, b"-----BEGIN PRIVATE KEY-----\ngarbage\n").unwrap();
        assert!(acceptor.reload().is_err());
        std::fs::write(&certificate, b"").unwrap();
        std::fs::write(&key, &original_key).unwrap();
        assert!(acceptor.reload().is_err());
        std::fs::remove_file(&certificate).unwrap();
        assert!(acceptor.reload().is_err());

        assert!(Arc::ptr_eq(&before, acceptor.current().config()));
    }

    #[test]
    fn h2c_has_no_tls_acceptor() {
        let config = RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy());
        assert!(config.tls().is_none());
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path());
        let tls = config.tls().unwrap();
        assert!(tls.certificate_path().ends_with("cert.pem"));
        assert!(tls.key_path().ends_with("key.pem"));
    }

    #[test]
    fn rejects_invalid_limits() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path());
        assert!(
            config
                .with_limits(RelayLimits {
                    max_active_streams: 0,
                    ..RelayLimits::default()
                })
                .is_err()
        );
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_accept_limit() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path())
            .with_limits(RelayLimits {
                max_accepted_connections: 1,
                ..RelayLimits::default()
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(config)));

        // The first connection occupies the only slot while its TLS handshake is pending.
        let _first = TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut second = TcpStream::connect(address).await.unwrap();
        let mut buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(2), second.read(&mut buffer))
            .await
            .expect("overloaded connection must be closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert!(!server.is_finished());
        server.abort();
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_handshake_limit() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path())
            .with_limits(RelayLimits {
                max_tls_handshakes: 1,
                ..RelayLimits::default()
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(config)));

        let _first = TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = TcpStream::connect(address).await.unwrap();
        let mut buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(2), second.read(&mut buffer))
            .await
            .expect("connection beyond the handshake limit must be closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)));
        server.abort();
    }

    #[test]
    fn parses_connect_requests_strictly() {
        let request = parse_request(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
              Authorization: Bearer abc\r\n\r\n",
        )
        .unwrap();
        assert_eq!(request.authority, "example.com:443");
        assert_eq!(request.authorization.as_deref(), Some("Bearer abc"));
        for invalid in [
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT example.com:443 HTTP/1.0\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nA: 1\r\na: 2\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(parse_request(invalid).is_err());
        }
    }

    fn dns_message(id: u16, flags: u8, marker: u8) -> Vec<u8> {
        let [high, low] = id.to_be_bytes();
        vec![high, low, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, marker]
    }

    /// A UDP and TCP upstream sharing one port.
    async fn dns_sockets() -> (UdpSocket, TcpListener, SocketAddr) {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(address).await {
                return (udp, tcp, address);
            }
        }
    }

    /// Answers one UDP query with `datagrams`, and one TCP query with `tcp_answer`.
    async fn forward_through(
        datagrams: Vec<Vec<u8>>,
        tcp_answer: Option<Vec<u8>>,
        lookups: &Admission,
    ) -> Vec<u8> {
        let query = dns_message(0x1234, 0x01, 0);
        let (udp, tcp, address) = dns_sockets().await;
        let held = lookups.clone();
        let expected = query.clone();
        let upstream = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (length, peer) = udp.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], expected);
            assert_eq!(held.available(), held.capacity() - 1);
            for datagram in datagrams {
                udp.send_to(&datagram, peer).await.unwrap();
            }
            if let Some(answer) = tcp_answer {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let length = usize::from(stream.read_u16().await.unwrap());
                let mut received = vec![0_u8; length];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected);
                stream.write_u16(answer.len() as u16).await.unwrap();
                // The relay may hang up as soon as it has seen the length.
                let _ = stream.write_all(&answer).await;
            }
        });
        let response = forward_dns(&query, address, lookups).await;
        upstream.await.unwrap();
        response
    }

    // U18
    #[tokio::test]
    async fn dns_forwarding_accepts_only_matching_answers_and_bounded_tcp_retries() {
        let lookups = Admission::new("DNS lookups", 2);
        let valid = dns_message(0x1234, 0x81, 1);
        let response = forward_through(
            vec![
                dns_message(0x4321, 0x81, 2),
                dns_message(0x1234, 0x01, 3),
                valid.clone(),
            ],
            None,
            &lookups,
        )
        .await;
        assert_eq!(response, valid);
        assert_eq!(lookups.available(), 2);

        let truncated = dns_message(0x1234, 0x83, 4);
        let complete = dns_message(0x1234, 0x81, 5);
        let response =
            forward_through(vec![truncated.clone()], Some(complete.clone()), &lookups).await;
        assert_eq!(response, complete);
        assert_eq!(lookups.available(), 2);

        let mut oversized = dns_message(0x1234, 0x81, 6);
        oversized.resize(MAX_DNS_MESSAGE_BYTES + 1, 0);
        assert_eq!(oversized.len(), 4097);
        let response = forward_through(vec![truncated], Some(oversized), &lookups).await;
        assert_eq!(response, servfail(&dns_message(0x1234, 0x01, 0)));
        assert_eq!(lookups.available(), 2);
    }

    /// Runs the HTTP/1.1 handler on one request and returns its whole answer.
    async fn h1_answer(config: &RelayConfig, request: &[u8]) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let exchange = async {
            client.write_all(request).await.unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            answer
        };
        tokio::join!(serve_h1(server, config), exchange).1
    }

    // U19
    #[tokio::test]
    async fn ambiguous_connect_requests_are_rejected_as_bad_requests() {
        let config = RelayConfig::h2c(Token::parse(TOKEN).unwrap(), policy());
        let auth = format!("Authorization: Bearer {TOKEN}\r\n");
        let request = |line: &str, headers: &str| format!("{line}\r\n{headers}\r\n").into_bytes();
        let line = "CONNECT example.com:443 HTTP/1.1";

        // The harness reaches authentication and policy: a denied port is a 403.
        let control = request("CONNECT example.com:22 HTTP/1.1", &auth);
        assert!(
            h1_answer(&config, &control)
                .await
                .starts_with("HTTP/1.1 403 ")
        );

        for (what, bytes) in [
            (
                "duplicate Authorization",
                request(line, &format!("{auth}{auth}")),
            ),
            (
                "duplicate Authorization in another case",
                request(line, &format!("{auth}authorization: Bearer other\r\n")),
            ),
            (
                "non-ASCII header",
                request(line, &format!("{auth}X-Name: caf\u{e9}\r\n")),
            ),
            (
                "absolute URI",
                request("CONNECT http://example.com:443/ HTTP/1.1", &auth),
            ),
            (
                "absolute URI without a path",
                request("CONNECT https://example.com:443 HTTP/1.1", &auth),
            ),
            (
                "double space before the authority",
                request("CONNECT  example.com:443 HTTP/1.1", &auth),
            ),
            (
                "double space before the version",
                request("CONNECT example.com:443  HTTP/1.1", &auth),
            ),
            ("trailing space", request(&format!("{line} "), &auth)),
            ("leading space", request(&format!(" {line}"), &auth)),
        ] {
            let answer = h1_answer(&config, &bytes).await;
            assert!(
                answer.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "{what}: {answer:?}"
            );
        }
    }
}
