//! Strongly-typed stream destinations.
//!
//! A [`Target`] is either an IP literal or a validated, normalized DNS name plus a
//! non-zero port. Construction is the only place where untrusted host text is
//! interpreted, so the rest of the crate never has to re-validate it.

use std::{
    borrow::Cow,
    fmt,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU16,
    str::FromStr,
};

use thiserror::Error;

/// Maximum length of a DNS name in presentation format, without the trailing root dot.
pub const MAX_DOMAIN_BYTES: usize = 253;
/// Maximum length of a single DNS label.
pub const MAX_LABEL_BYTES: usize = 63;
/// Upper bound on the length of an authority string accepted by [`Target::parse_authority`].
const MAX_AUTHORITY_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TargetError {
    #[error("target host is invalid")]
    InvalidHost,
    #[error("target port is invalid")]
    InvalidPort,
    #[error("target authority is invalid")]
    InvalidAuthority,
}

/// A validated, lowercase ASCII DNS name that is guaranteed not to be an IP literal.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DomainName(String);

impl DomainName {
    /// Validates and normalizes a DNS name.
    ///
    /// Accepts letters, digits, hyphens and underscores in labels of 1 to 63 bytes,
    /// with no leading or trailing hyphen. A single trailing root dot is removed.
    /// Names that are IP literals, or whose final label is numeric (which system
    /// resolvers may reinterpret as an IPv4 address, e.g. `2130706433` or `0x7f.1`),
    /// are rejected.
    pub fn parse(value: &str) -> Result<Self, TargetError> {
        let value = value.strip_suffix('.').unwrap_or(value);
        if value.is_empty() || value.len() > MAX_DOMAIN_BYTES || value.parse::<IpAddr>().is_ok() {
            return Err(TargetError::InvalidHost);
        }

        let mut last_label = "";
        for label in value.split('.') {
            if !is_valid_label(label) {
                return Err(TargetError::InvalidHost);
            }
            last_label = label;
        }
        if label_looks_numeric(last_label) {
            return Err(TargetError::InvalidHost);
        }

        Ok(Self(value.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_LABEL_BYTES
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// Mirrors the WHATWG URL "ends in a number" check.
fn label_looks_numeric(label: &str) -> bool {
    if label.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for DomainName {
    type Err = TargetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl AsRef<str> for DomainName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Destination {
    Ip(IpAddr),
    Domain(DomainName),
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(formatter),
            Self::Domain(domain) => domain.fmt(formatter),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Target {
    destination: Destination,
    port: NonZeroU16,
}

impl Target {
    /// Builds a target from an unbracketed host (IP literal or DNS name) and a port.
    pub fn new(host: impl AsRef<str>, port: u16) -> Result<Self, TargetError> {
        let port = NonZeroU16::new(port).ok_or(TargetError::InvalidPort)?;
        let host = host.as_ref();
        let destination = match host.parse::<IpAddr>() {
            Ok(ip) => Destination::Ip(ip),
            Err(_) => Destination::Domain(DomainName::parse(host)?),
        };
        Ok(Self { destination, port })
    }

    pub fn from_ip(ip: IpAddr, port: NonZeroU16) -> Self {
        Self {
            destination: Destination::Ip(ip),
            port,
        }
    }

    pub fn from_domain(domain: DomainName, port: NonZeroU16) -> Self {
        Self {
            destination: Destination::Domain(domain),
            port,
        }
    }

    /// Parses an HTTP CONNECT authority such as `example.com:443` or `[2001:db8::1]:443`.
    ///
    /// Bracketed hosts must contain a valid IPv6 address; unbracketed hosts must not
    /// contain colons.
    pub fn parse_authority(authority: &str) -> Result<Self, TargetError> {
        if authority.is_empty()
            || authority.len() > MAX_AUTHORITY_BYTES
            || !authority.bytes().all(|byte| byte.is_ascii_graphic())
            || authority.contains(['/', '\\'])
        {
            return Err(TargetError::InvalidAuthority);
        }

        let (destination, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, rest) = rest.split_once(']').ok_or(TargetError::InvalidAuthority)?;
            let ip = host
                .parse::<Ipv6Addr>()
                .map_err(|_| TargetError::InvalidAuthority)?;
            let port = rest
                .strip_prefix(':')
                .ok_or(TargetError::InvalidAuthority)?;
            (Destination::Ip(IpAddr::V6(ip)), port)
        } else {
            let (host, port) = authority
                .rsplit_once(':')
                .ok_or(TargetError::InvalidAuthority)?;
            if host.contains([':', '[', ']']) {
                return Err(TargetError::InvalidAuthority);
            }
            let destination = match host.parse::<IpAddr>() {
                Ok(ip) => Destination::Ip(ip),
                Err(_) => Destination::Domain(DomainName::parse(host)?),
            };
            (destination, port)
        };

        if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(TargetError::InvalidPort);
        }
        let port = port
            .parse::<u16>()
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(TargetError::InvalidPort)?;
        Ok(Self { destination, port })
    }

    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// The host without brackets, suitable for resolver or socket APIs.
    pub fn host_str(&self) -> Cow<'_, str> {
        match &self.destination {
            Destination::Ip(ip) => Cow::Owned(ip.to_string()),
            Destination::Domain(domain) => Cow::Borrowed(domain.as_str()),
        }
    }

    pub fn port(&self) -> u16 {
        self.port.get()
    }

    pub fn port_nz(&self) -> NonZeroU16 {
        self.port
    }

    /// The authority form (`host:port`, with IPv6 literals bracketed).
    pub fn authority(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.destination {
            Destination::Ip(IpAddr::V6(ip)) => write!(formatter, "[{ip}]:{}", self.port),
            destination => write!(formatter, "{destination}:{}", self.port),
        }
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_authority(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_round_trip() {
        let domain = Target::new("Example.COM", 443).unwrap();
        assert_eq!(domain.authority(), "example.com:443");
        assert_eq!(
            Target::parse_authority(&domain.authority()).unwrap(),
            domain
        );

        let ipv6 = Target::new("2001:4860:4860::8888", 443).unwrap();
        assert_eq!(ipv6.authority(), "[2001:4860:4860::8888]:443");
        assert_eq!(ipv6.host_str(), "2001:4860:4860::8888");
        assert_eq!(Target::parse_authority(&ipv6.authority()).unwrap(), ipv6);

        let ipv4 = Target::parse_authority("192.0.2.1:80").unwrap();
        assert_eq!(
            ipv4.destination(),
            &Destination::Ip("192.0.2.1".parse().unwrap())
        );
        assert_eq!(ipv4.port(), 80);
        assert_eq!(ipv4.port_nz().get(), 80);
    }

    #[test]
    fn authority_rejects_injection_and_invalid_ports() {
        for authority in [
            "",
            "example.com",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:+443",
            "example.com:443\r\nX-Test: yes",
            "example.com/path:443",
            "a:b:443",
            "::1:443",
            "[example.com]:443",
            "[192.0.2.1]:443",
            "[::1]",
            "[::1]443",
            "[::1]:",
            "[::1%eth0]:443",
            "ex ample.com:443",
        ] {
            assert!(Target::parse_authority(authority).is_err(), "{authority:?}");
        }
    }

    #[test]
    fn domain_names_are_validated_and_normalized() {
        assert_eq!(
            DomainName::parse("WWW.Example.org.").unwrap().as_str(),
            "www.example.org"
        );
        assert!(DomainName::parse("localhost").is_ok());
        assert!(DomainName::parse("_service.example.com").is_ok());
        assert!(DomainName::parse(&format!("{}.com", "a".repeat(63))).is_ok());

        for invalid in [
            "",
            ".",
            "..",
            "a..b",
            ".example.com",
            "-example.com",
            "example-.com",
            "exa mple.com",
            "example.com/",
            "example.com:80",
            "exämple.com",
            "tab\t.com",
            "127.0.0.1",
            "::1",
            "2130706433",
            "0x7f.1",
            "1.2.3",
        ] {
            assert!(DomainName::parse(invalid).is_err(), "{invalid:?}");
        }
        assert!(DomainName::parse(&format!("{}.com", "a".repeat(64))).is_err());
        let too_long = vec!["a".repeat(63); 4].join(".") + ".com";
        assert!(too_long.len() > MAX_DOMAIN_BYTES);
        assert!(DomainName::parse(&too_long).is_err());
    }

    #[test]
    fn new_distinguishes_ip_literals_from_names() {
        assert!(matches!(
            Target::new("127.0.0.1", 80).unwrap().destination(),
            Destination::Ip(IpAddr::V4(_))
        ));
        assert!(matches!(
            Target::new("::1", 80).unwrap().destination(),
            Destination::Ip(IpAddr::V6(_))
        ));
        assert!(matches!(
            Target::new("example.com", 80).unwrap().destination(),
            Destination::Domain(_)
        ));
        assert_eq!(
            Target::new("[::1]", 80).unwrap_err(),
            TargetError::InvalidHost
        );
        assert_eq!(
            Target::new("example.com", 0).unwrap_err(),
            TargetError::InvalidPort
        );
    }
}
