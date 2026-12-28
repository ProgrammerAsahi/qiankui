mod h2_stream;
mod http_connect;
mod tls;

use std::{future::Future, net::IpAddr, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{Target, error::TransportError};

pub use h2_stream::{
    DEFAULT_AUTH_HEADER, DEFAULT_CONNECTION_WINDOW, DEFAULT_PATH, DEFAULT_STREAM_WINDOW,
    H2StreamOptions, H2StreamTransport, H2TunnelStream, MAX_CONCURRENT_STREAMS, MAX_CONNECTIONS,
    MAX_PATH_BYTES, MAX_STREAM_WINDOW, MAX_WINDOW, MIN_WINDOW, SessionInfo, parse_auth_header,
    required_connection_window, validate_path,
};
pub use http_connect::{HttpConnectOptions, HttpConnectTransport};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {
    /// Signals an abnormal teardown (such as TCP zero-linger RST or HTTP/2 stream reset)
    /// when a bridged transfer fails, so the peer does not mistake truncation for EOF.
    fn abort_on_close(&mut self) {}
}

impl AsyncStream for tokio::net::TcpStream {
    fn abort_on_close(&mut self) {
        crate::socket::abort_on_close(self);
    }
}

impl AsyncStream for H2TunnelStream {
    fn abort_on_close(&mut self) {
        self.reset();
    }
}

impl AsyncStream for tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    fn abort_on_close(&mut self) {
        crate::socket::abort_on_close(self.get_ref().0);
    }
}

impl<S: AsyncStream> AsyncStream for tokio::io::BufReader<S> {
    fn abort_on_close(&mut self) {
        self.get_mut().abort_on_close();
    }
}

impl AsyncStream for tokio::io::DuplexStream {}

impl AsyncStream for tokio::io::Empty {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Per-request context shared by every stage of opening a stream.
#[derive(Clone, Debug)]
pub struct OpenContext {
    /// Absolute deadline for the whole open, across every relay attempted.
    pub deadline: Instant,
    /// Optional identifier of the route (inbound or group) that issued the request.
    pub route_id: Option<String>,
    /// The local client the stream is opened for, when known.
    pub source_ip: Option<IpAddr>,
    /// How long to wait for a stream slot while the session pool of a relay is full;
    /// `None` waits as long as the relay may take to connect. Relay groups shorten it
    /// while another member may have room.
    pub pool_wait: Option<Duration>,
}

impl OpenContext {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            route_id: None,
            source_ip: None,
            pool_wait: None,
        }
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramMode {
    Unsupported,
    ReliableStream,
    UnreliableDatagram,
}

/// Which roots are trusted when verifying a relay certificate.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaMode {
    /// Public web PKI roots only.
    #[default]
    System,
    /// Only certificates from the configured CA file (pinning a private CA).
    CustomOnly,
    /// Public web PKI roots plus the configured CA file.
    SystemAndCustom,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportCapabilities {
    pub multiplex: bool,
    pub datagram: DatagramMode,
}

/// A failed open, with the pooled session it failed on (if any).
///
/// Every stream that fails because one multiplexed session died reports that
/// session's `session_epoch`, so a health tracker can count the dead session as a
/// single fault instead of one fault per stream that happened to share it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenError {
    pub error: TransportError,
    /// The epoch of the session the failure is attributed to.
    pub session_epoch: Option<u64>,
}

impl OpenError {
    pub fn new(error: TransportError, session_epoch: Option<u64>) -> Self {
        Self {
            error,
            session_epoch,
        }
    }
}

impl From<TransportError> for OpenError {
    fn from(error: TransportError) -> Self {
        Self::new(error, None)
    }
}

/// Anything that can open a TCP stream to a target: a single carrier or a relay group.
pub trait StreamOpener: Send + Sync + 'static {
    fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> impl Future<Output = Result<BoxedStream, TransportError>> + Send;

    /// Like [`Self::open_tcp`], but also reports which session a failure belongs to.
    ///
    /// The default attributes failures to no session.
    fn open_tcp_detailed(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> impl Future<Output = Result<BoxedStream, OpenError>> + Send {
        async move { self.open_tcp(target, ctx).await.map_err(OpenError::from) }
    }
}

/// A concrete relay carrier. Enum dispatch keeps carriers storable in groups without
/// trait objects, and new carriers can be added behind Cargo features.
#[derive(Clone)]
pub enum Carrier {
    H1Connect(HttpConnectTransport),
    H2Stream(H2StreamTransport),
}

impl Carrier {
    pub fn capabilities(&self) -> TransportCapabilities {
        match self {
            Self::H1Connect(transport) => transport.capabilities(),
            Self::H2Stream(transport) => transport.capabilities(),
        }
    }

    /// The relay endpoint, for logs and status output.
    pub fn endpoint(&self) -> String {
        match self {
            Self::H1Connect(transport) => transport.relay_authority(),
            Self::H2Stream(transport) => transport.relay_authority(),
        }
    }

    /// Checks end to end that the relay answers, and returns how long it took.
    ///
    /// `h2-stream` relays echo an authenticated `PING`; `h1-connect` relays only have to
    /// complete a TLS handshake.
    pub async fn probe(&self, ctx: &OpenContext) -> Result<Duration, TransportError> {
        match self {
            Self::H1Connect(transport) => transport.probe(ctx).await,
            Self::H2Stream(transport) => transport.ping(ctx).await,
        }
    }
}

impl From<HttpConnectTransport> for Carrier {
    fn from(transport: HttpConnectTransport) -> Self {
        Self::H1Connect(transport)
    }
}

impl From<H2StreamTransport> for Carrier {
    fn from(transport: H2StreamTransport) -> Self {
        Self::H2Stream(transport)
    }
}

impl StreamOpener for Carrier {
    async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        match self {
            Self::H1Connect(transport) => transport.open_tcp(target, ctx).await,
            Self::H2Stream(transport) => transport.open_tcp(target, ctx).await,
        }
    }

    async fn open_tcp_detailed(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, OpenError> {
        match self {
            Self::H1Connect(transport) => transport
                .open_tcp(target, ctx)
                .await
                .map_err(OpenError::from),
            Self::H2Stream(transport) => transport.open_tcp_detailed(target, ctx).await,
        }
    }
}
