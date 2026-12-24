//! Structured errors shared by transports, the relay selector, and local inbounds.
//!
//! Every failure carries enough classification to answer three questions without
//! string matching: who is at fault ([`ErrorScope`]), whether the failure should count
//! against the relay's health, and whether another relay may be tried before any
//! payload byte has been exchanged.

use thiserror::Error;

/// Deadline stage reported when the relay could not reach the target in time.
pub const TARGET_DIAL_STAGE: &str = "target_dial";

/// The component a failure is attributed to.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ErrorScope {
    /// The requested destination (denied, unresolvable, or unreachable).
    Target,
    /// The credential presented to the relay.
    Credential,
    /// A single stream on an otherwise healthy session.
    Stream,
    /// A shared session that carries several streams.
    Session,
    /// The relay endpoint itself.
    Relay,
    /// The local client (configuration, capacity, or cancellation).
    Local,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum TransportError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("{0} is not supported by this transport")]
    UnsupportedCapability(&'static str),
    #[error("could not resolve the relay endpoint: {0}")]
    BootstrapDnsFailed(String),
    #[error("could not connect to the relay: {0}")]
    RelayConnectFailed(String),
    #[error("relay TLS identity verification failed: {0}")]
    TlsIdentityFailed(String),
    #[error("relay rejected the credential (HTTP 401)")]
    AuthenticationRejected,
    #[error("relay returned unexpected HTTP {status}")]
    UnexpectedResponse { status: u16 },
    #[error("relay protocol violation: {0}")]
    ProtocolViolation(String),
    #[error("relay policy denied the destination (HTTP 403)")]
    PolicyDenied,
    #[error("relay could not resolve the destination")]
    TargetDnsFailed,
    #[error("relay could not connect to the destination")]
    TargetConnectFailed,
    #[error("relay is overloaded (HTTP 503)")]
    RelayOverloaded,
    #[error("local {0} limit reached")]
    LocalOverloaded(&'static str),
    #[error("relay session closed")]
    SessionClosed,
    #[error("deadline exceeded during {stage}")]
    DeadlineExceeded { stage: &'static str },
    #[error("operation cancelled")]
    Cancelled,
}

impl TransportError {
    pub fn scope(&self) -> ErrorScope {
        match self {
            Self::InvalidConfig(_)
            | Self::UnsupportedCapability(_)
            | Self::LocalOverloaded(_)
            | Self::Cancelled => ErrorScope::Local,
            Self::AuthenticationRejected => ErrorScope::Credential,
            Self::PolicyDenied | Self::TargetDnsFailed | Self::TargetConnectFailed => {
                ErrorScope::Target
            }
            Self::DeadlineExceeded { stage } if is_target_stage(stage) => ErrorScope::Target,
            Self::SessionClosed => ErrorScope::Session,
            Self::BootstrapDnsFailed(_)
            | Self::RelayConnectFailed(_)
            | Self::TlsIdentityFailed(_)
            | Self::UnexpectedResponse { .. }
            | Self::ProtocolViolation(_)
            | Self::RelayOverloaded
            | Self::DeadlineExceeded { .. } => ErrorScope::Relay,
        }
    }

    /// Whether this failure is evidence that the relay (or its session) is unhealthy.
    ///
    /// Destination, policy, credential, and local failures never trip a relay's
    /// circuit breaker: the relay answered correctly.
    pub fn counts_against_relay(&self) -> bool {
        matches!(self.scope(), ErrorScope::Relay | ErrorScope::Session)
    }

    /// Whether another relay may be tried for the same request, provided no payload
    /// byte has been exchanged yet.
    ///
    /// Destination and policy failures would fail the same way on any relay, and
    /// identity or credential failures must surface instead of being masked. A local
    /// limit only concerns the pool of one relay, so another relay may have room.
    pub fn is_retryable_before_data(&self) -> bool {
        match self {
            Self::BootstrapDnsFailed(_)
            | Self::RelayConnectFailed(_)
            | Self::UnexpectedResponse { .. }
            | Self::ProtocolViolation(_)
            | Self::RelayOverloaded
            | Self::LocalOverloaded(_)
            | Self::SessionClosed => true,
            Self::DeadlineExceeded { stage } => !is_target_stage(stage),
            Self::InvalidConfig(_)
            | Self::UnsupportedCapability(_)
            | Self::TlsIdentityFailed(_)
            | Self::AuthenticationRejected
            | Self::PolicyDenied
            | Self::TargetDnsFailed
            | Self::TargetConnectFailed
            | Self::Cancelled => false,
        }
    }

    /// The RFC 1928 reply code reported to a SOCKS5 client.
    pub fn to_socks5_reply(&self) -> u8 {
        match self {
            Self::PolicyDenied => 0x02,
            Self::TargetDnsFailed | Self::DeadlineExceeded { .. } => 0x04,
            Self::TargetConnectFailed => 0x05,
            Self::UnsupportedCapability(_) => 0x07,
            _ => 0x01,
        }
    }
}

fn is_target_stage(stage: &str) -> bool {
    stage.starts_with("target")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<TransportError> {
        vec![
            TransportError::InvalidConfig("x".into()),
            TransportError::UnsupportedCapability("udp"),
            TransportError::BootstrapDnsFailed("x".into()),
            TransportError::RelayConnectFailed("x".into()),
            TransportError::TlsIdentityFailed("x".into()),
            TransportError::AuthenticationRejected,
            TransportError::UnexpectedResponse { status: 500 },
            TransportError::ProtocolViolation("x".into()),
            TransportError::PolicyDenied,
            TransportError::TargetDnsFailed,
            TransportError::TargetConnectFailed,
            TransportError::RelayOverloaded,
            TransportError::LocalOverloaded("inbound"),
            TransportError::SessionClosed,
            TransportError::DeadlineExceeded { stage: "relay_tls" },
            TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE,
            },
            TransportError::Cancelled,
        ]
    }

    #[test]
    fn relay_health_classification() {
        for error in all() {
            let expected = matches!(
                error,
                TransportError::RelayConnectFailed(_)
                    | TransportError::TlsIdentityFailed(_)
                    | TransportError::RelayOverloaded
                    | TransportError::SessionClosed
                    | TransportError::BootstrapDnsFailed(_)
                    | TransportError::UnexpectedResponse { .. }
                    | TransportError::ProtocolViolation(_)
                    | TransportError::DeadlineExceeded { stage: "relay_tls" }
            );
            assert_eq!(error.counts_against_relay(), expected, "{error:?}");
        }
    }

    #[test]
    fn retry_classification() {
        for error in all() {
            let never = matches!(
                error,
                TransportError::PolicyDenied
                    | TransportError::AuthenticationRejected
                    | TransportError::TlsIdentityFailed(_)
                    | TransportError::InvalidConfig(_)
                    | TransportError::UnsupportedCapability(_)
                    | TransportError::Cancelled
                    | TransportError::TargetDnsFailed
                    | TransportError::TargetConnectFailed
                    | TransportError::DeadlineExceeded {
                        stage: TARGET_DIAL_STAGE
                    }
            );
            assert_eq!(error.is_retryable_before_data(), !never, "{error:?}");
        }
    }

    #[test]
    fn socks5_reply_codes() {
        assert_eq!(TransportError::PolicyDenied.to_socks5_reply(), 0x02);
        assert_eq!(TransportError::TargetDnsFailed.to_socks5_reply(), 0x04);
        assert_eq!(TransportError::TargetConnectFailed.to_socks5_reply(), 0x05);
        assert_eq!(
            TransportError::UnsupportedCapability("udp").to_socks5_reply(),
            0x07
        );
        assert_eq!(
            TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE
            }
            .to_socks5_reply(),
            0x04
        );
        assert_eq!(
            TransportError::AuthenticationRejected.to_socks5_reply(),
            0x01
        );
        assert_eq!(
            TransportError::RelayConnectFailed("x".into()).to_socks5_reply(),
            0x01
        );
    }

    #[test]
    fn target_deadline_is_target_scoped() {
        let error = TransportError::DeadlineExceeded {
            stage: TARGET_DIAL_STAGE,
        };
        assert_eq!(error.scope(), ErrorScope::Target);
        assert!(!error.counts_against_relay());
    }
}
