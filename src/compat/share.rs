//! The `vless://` share URI understood by v2rayNG, v2rayN and compatible clients.

use std::fmt::Write as _;

use super::{CompatError, parse_uuid, validate_compat_path};
use crate::target::DomainName;

/// The TLS client fingerprint the importing client is asked to imitate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fingerprint {
    Chrome,
    /// Leaves the choice to the client.
    None,
}

/// The inputs of one share URI. Deliberately not `Debug`: it holds secrets.
#[derive(Clone, Copy)]
pub struct ShareParams<'a> {
    pub uuid: &'a str,
    /// The public domain name, used for the connection, SNI and the `Host` header.
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub label: &'a str,
    pub fingerprint: Fingerprint,
}

/// Renders the share URI. The result contains the client's secret.
pub fn share_uri(params: &ShareParams<'_>) -> Result<String, CompatError> {
    if parse_uuid(params.uuid).is_none() {
        return Err(CompatError::InvalidUuid(1));
    }
    let host = DomainName::parse(params.host).map_err(|_| CompatError::InvalidHost)?;
    if params.port == 0 {
        return Err(CompatError::InvalidPort);
    }
    let path = validate_compat_path(params.path)?;
    let fingerprint = match params.fingerprint {
        Fingerprint::Chrome => "&fp=chrome",
        Fingerprint::None => "",
    };
    Ok(format!(
        "vless://{uuid}@{host}:{port}?encryption=none&security=tls&type=ws&sni={host}&host={host}&path={path}{fingerprint}#{label}",
        uuid = params.uuid,
        port = params.port,
        path = percent_encode(&path),
        label = percent_encode(params.label),
    ))
}

/// Encodes everything outside the RFC 3986 unreserved set.
fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "a0b1c2d3-e4f5-0617-2839-4a5b6c7d8e9f";

    fn params() -> ShareParams<'static> {
        ShareParams {
            uuid: UUID,
            host: "relay.example.com",
            port: 443,
            path: "/secret",
            label: "qiankui-iphone",
            fingerprint: Fingerprint::Chrome,
        }
    }

    #[test]
    fn renders_the_exact_uri() {
        assert_eq!(
            share_uri(&params()).unwrap(),
            "vless://a0b1c2d3-e4f5-0617-2839-4a5b6c7d8e9f@relay.example.com:443?encryption=none&security=tls&type=ws&sni=relay.example.com&host=relay.example.com&path=%2Fsecret&fp=chrome#qiankui-iphone"
        );
        assert_eq!(
            share_uri(&ShareParams {
                port: 8443,
                fingerprint: Fingerprint::None,
                ..params()
            })
            .unwrap(),
            "vless://a0b1c2d3-e4f5-0617-2839-4a5b6c7d8e9f@relay.example.com:8443?encryption=none&security=tls&type=ws&sni=relay.example.com&host=relay.example.com&path=%2Fsecret#qiankui-iphone"
        );
    }

    #[test]
    fn percent_encodes_the_path_and_label() {
        let uri = share_uri(&ShareParams {
            path: "/a/b_c.d~e-f",
            label: "My Phone #1 &=?%/é手",
            fingerprint: Fingerprint::None,
            ..params()
        })
        .unwrap();
        assert!(
            uri.ends_with(
                "&path=%2Fa%2Fb_c.d~e-f#My%20Phone%20%231%20%26%3D%3F%25%2F%C3%A9%E6%89%8B"
            ),
            "{uri}"
        );
    }

    #[test]
    fn rejects_bad_inputs() {
        for host in [
            "192.0.2.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "2130706433",
            "0x7f.1",
            "",
            "exa mple.com",
            "example.com:443",
            "a@b.example",
            "example.com/x",
        ] {
            assert!(
                matches!(
                    share_uri(&ShareParams { host, ..params() }),
                    Err(CompatError::InvalidHost)
                ),
                "{host:?}"
            );
        }
        assert!(matches!(
            share_uri(&ShareParams {
                port: 0,
                ..params()
            }),
            Err(CompatError::InvalidPort)
        ));
        assert!(matches!(
            share_uri(&ShareParams {
                path: "/a?ed=2048",
                ..params()
            }),
            Err(CompatError::InvalidPath)
        ));
        assert!(matches!(
            share_uri(&ShareParams {
                uuid: "not-a-uuid",
                ..params()
            }),
            Err(CompatError::InvalidUuid(_))
        ));
    }
}
