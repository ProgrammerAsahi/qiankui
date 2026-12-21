mod h2_stream;
mod http_connect;
mod tls;

use std::{future::Future, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{Target, error::TransportError};

pub use h2_stream::{
    DEFAULT_AUTH_HEADER, DEFAULT_PATH, H2StreamOptions, H2StreamTransport, H2TunnelStream,
    MAX_CONCURRENT_STREAMS, MAX_CONNECTIONS, MAX_PATH_BYTES, SessionInfo, parse_auth_header,
    validate_path,
};
pub use http_connect::{HttpConnectOptions, HttpConnectTransport};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Per-request context shared by every stage of opening a stream.
#[derive(Clone, Debug)]
pub struct OpenContext {
    /// Absolute deadline for the whole open, across every relay attempted.
    pub deadline: Instant,
    /// Optional identifier of the route (inbound or group) that issued the request.
    pub route_id: Option<String>,
}

impl OpenContext {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            route_id: None,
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

/// Anything that can open a TCP stream to a target: a single carrier or a relay group.
pub trait StreamOpener: Send + Sync + 'static {
    fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> impl Future<Output = Result<BoxedStream, TransportError>> + Send;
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
}
