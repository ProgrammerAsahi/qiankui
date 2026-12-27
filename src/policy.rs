use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use thiserror::Error;
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};

use crate::{Destination, Target, limits::DialAdmission};

/// Upper bound on resolved addresses tried for a single dial.
const MAX_CANDIDATES: usize = 16;

#[derive(Clone, Debug)]
pub struct Policy {
    allowed_ports: Arc<HashSet<u16>>,
    allow_private: bool,
    connect_timeout: Duration,
    admission: Option<DialAdmission>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PolicyError {
    #[error("target port is not allowed")]
    PortDenied,
    #[error("target address is not allowed")]
    AddressDenied,
    #[error("target name could not be resolved")]
    ResolveFailed,
    #[error("target connection failed")]
    ConnectFailed,
    #[error("target connection deadline elapsed")]
    TimedOut,
    #[error("relay is overloaded: {0}")]
    Overloaded(&'static str),
}

impl Policy {
    pub fn new(
        allowed_ports: HashSet<u16>,
        allow_private: bool,
        connect_timeout: Duration,
    ) -> Result<Self, PolicyError> {
        if allowed_ports.is_empty() || allowed_ports.contains(&0) {
            return Err(PolicyError::PortDenied);
        }
        Ok(Self {
            allowed_ports: Arc::new(allowed_ports),
            allow_private,
            connect_timeout,
            admission: None,
        })
    }

    /// Bounds concurrent dials and DNS lookups with shared admission gates.
    pub fn with_admission(mut self, admission: DialAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn authorize_port(&self, port: u16) -> Result<(), PolicyError> {
        if self.allowed_ports.contains(&port) {
            Ok(())
        } else {
            Err(PolicyError::PortDenied)
        }
    }

    pub fn authorize_address(&self, address: IpAddr) -> bool {
        self.allow_private || is_public_address(address)
    }

    /// Checks the port, resolves the target before `deadline`, and returns only the socket
    /// addresses the policy permits. The caller must connect to these exact addresses and
    /// never re-resolve the name.
    pub async fn resolve_and_authorize(
        &self,
        target: &Target,
        deadline: Instant,
    ) -> Result<Vec<SocketAddr>, PolicyError> {
        self.authorize_port(target.port())?;
        let port = target.port();

        let resolved: Vec<SocketAddr> = match target.destination() {
            Destination::Ip(ip) => vec![SocketAddr::new(*ip, port)],
            Destination::Domain(domain) => {
                let _permit = match &self.admission {
                    Some(admission) => Some(
                        admission
                            .dns_lookups
                            .try_acquire()
                            .map_err(|overloaded| PolicyError::Overloaded(overloaded.0))?,
                    ),
                    None => None,
                };
                timeout_at(deadline, tokio::net::lookup_host((domain.as_str(), port)))
                    .await
                    .map_err(|_| PolicyError::TimedOut)?
                    .map_err(|_| PolicyError::ResolveFailed)?
                    .collect()
            }
        };
        if resolved.is_empty() {
            return Err(PolicyError::ResolveFailed);
        }
        self.permit(resolved)
    }

    /// Keeps the addresses the policy permits, without duplicates and capped at
    /// [`MAX_CANDIDATES`].
    fn permit(&self, resolved: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, PolicyError> {
        let mut permitted = Vec::new();
        for address in resolved {
            if self.authorize_address(address.ip()) && !permitted.contains(&address) {
                permitted.push(address);
                if permitted.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
        if permitted.is_empty() {
            return Err(PolicyError::AddressDenied);
        }
        Ok(permitted)
    }

    /// Dials the target, bounding resolution and every connect attempt by `deadline`.
    ///
    /// Each candidate gets an equal share of the remaining time (the last one gets all
    /// of it), so one unresponsive address cannot starve the others and the total never
    /// exceeds the deadline.
    pub async fn dial_with_deadline(
        &self,
        target: &Target,
        deadline: Instant,
    ) -> Result<TcpStream, PolicyError> {
        self.authorize_port(target.port())?;
        let _permit = match &self.admission {
            Some(admission) => Some(
                admission
                    .pending_dials
                    .try_acquire()
                    .map_err(|overloaded| PolicyError::Overloaded(overloaded.0))?,
            ),
            None => None,
        };

        let candidates = self.resolve_and_authorize(target, deadline).await?;
        let count = candidates.len();
        for (index, address) in candidates.into_iter().enumerate() {
            let now = Instant::now();
            if now >= deadline {
                return Err(PolicyError::TimedOut);
            }
            let left = u32::try_from(count - index).unwrap_or(u32::MAX);
            let attempt_deadline = now + (deadline - now) / left;
            if let Ok(Ok(stream)) = timeout_at(attempt_deadline, TcpStream::connect(address)).await
            {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
        }

        if Instant::now() >= deadline {
            Err(PolicyError::TimedOut)
        } else {
            Err(PolicyError::ConnectFailed)
        }
    }

    pub async fn dial(&self, target: &Target) -> Result<TcpStream, PolicyError> {
        self.dial_with_deadline(target, Instant::now() + self.connect_timeout)
            .await
    }
}

pub fn parse_allowed_ports(value: &str) -> Result<HashSet<u16>, PolicyError> {
    let mut ports = HashSet::new();
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() || !item.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PolicyError::PortDenied);
        }
        let port = item.parse::<u16>().map_err(|_| PolicyError::PortDenied)?;
        if port == 0 {
            return Err(PolicyError::PortDenied);
        }
        ports.insert(port);
    }
    if ports.is_empty() {
        return Err(PolicyError::PortDenied);
    }
    Ok(ports)
}

const fn v4_net(address: Ipv4Addr, prefix: u32) -> (u32, u32) {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (address.to_bits() & mask, mask)
}

const fn v6_net(address: Ipv6Addr, prefix: u32) -> (u128, u128) {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (address.to_bits() & mask, mask)
}

/// Non-public IPv4 ranges as `(network, mask)` pairs.
const BLOCKED_V4: [(u32, u32); 15] = [
    v4_net(Ipv4Addr::new(0, 0, 0, 0), 8),
    v4_net(Ipv4Addr::new(10, 0, 0, 0), 8),
    v4_net(Ipv4Addr::new(100, 64, 0, 0), 10),
    v4_net(Ipv4Addr::new(127, 0, 0, 0), 8),
    v4_net(Ipv4Addr::new(169, 254, 0, 0), 16),
    v4_net(Ipv4Addr::new(172, 16, 0, 0), 12),
    v4_net(Ipv4Addr::new(192, 0, 0, 0), 24),
    v4_net(Ipv4Addr::new(192, 0, 2, 0), 24),
    v4_net(Ipv4Addr::new(192, 88, 99, 0), 24),
    v4_net(Ipv4Addr::new(192, 168, 0, 0), 16),
    v4_net(Ipv4Addr::new(198, 18, 0, 0), 15),
    v4_net(Ipv4Addr::new(198, 51, 100, 0), 24),
    v4_net(Ipv4Addr::new(203, 0, 113, 0), 24),
    v4_net(Ipv4Addr::new(224, 0, 0, 0), 4),
    v4_net(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Non-public IPv6 ranges as `(network, mask)` pairs. IPv4-mapped and IPv4-compatible
/// addresses are checked against [`BLOCKED_V4`] instead.
const BLOCKED_V6: [(u128, u128); 14] = [
    v6_net(Ipv6Addr::UNSPECIFIED, 128),
    v6_net(Ipv6Addr::LOCALHOST, 128),
    v6_net(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    v6_net(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    v6_net(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    v6_net(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    v6_net(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    v6_net(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    v6_net(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    v6_net(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    v6_net(Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    v6_net(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    v6_net(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    v6_net(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
];

pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let value = address.to_bits();
            !BLOCKED_V4
                .iter()
                .any(|(network, mask)| value & mask == *network)
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public_address(IpAddr::V4(mapped));
            }
            let value = address.to_bits();
            if value >> 32 == 0 {
                // IPv4-compatible (deprecated), including :: and ::1.
                return is_public_address(IpAddr::V4(Ipv4Addr::from_bits(value as u32)));
            }
            !BLOCKED_V6
                .iter()
                .any(|(network, mask)| value & mask == *network)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    use super::*;
    use crate::{
        TargetError,
        limits::{Admission, RelayLimits},
    };

    #[test]
    fn parses_allowed_ports_strictly() {
        let ports = parse_allowed_ports("80, 443,8443").unwrap();
        assert!(ports.contains(&80));
        assert!(ports.contains(&443));
        assert!(ports.contains(&8443));
        assert!(parse_allowed_ports("80,0").is_err());
        assert!(parse_allowed_ports("80abc").is_err());
    }

    #[test]
    fn rejects_private_and_reserved_addresses() {
        for address in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "2001:db8::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
            "::192.168.1.1",
            "64:ff9b::c0a8:101",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2002:c0a8:101::",
            "3fff::1",
            "5f00::1",
            "fec0::1",
        ] {
            assert!(!is_public_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2001:200::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public_address(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn precomputed_masks_match_prefixes() {
        assert_eq!(
            v4_net(Ipv4Addr::new(172, 16, 9, 9), 12),
            (0xac10_0000, 0xfff0_0000)
        );
        assert_eq!(v4_net(Ipv4Addr::new(1, 2, 3, 4), 0), (0, 0));
        assert_eq!(v6_net(Ipv6Addr::LOCALHOST, 128), (1, u128::MAX));
        assert_eq!(
            v6_net(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 10).1 >> 118,
            0x3ff
        );
    }

    #[tokio::test]
    async fn enforces_port_and_address_policy_before_connecting() {
        let policy = Policy::new(
            [443].into_iter().collect(),
            false,
            Duration::from_millis(100),
        )
        .unwrap();
        assert_eq!(
            policy
                .dial(&Target::new("127.0.0.1", 80).unwrap())
                .await
                .unwrap_err(),
            PolicyError::PortDenied
        );
        assert_eq!(
            policy
                .dial(&Target::new("127.0.0.1", 443).unwrap())
                .await
                .unwrap_err(),
            PolicyError::AddressDenied
        );
        assert_eq!(
            policy
                .dial(&Target::new("localhost", 443).unwrap())
                .await
                .unwrap_err(),
            PolicyError::AddressDenied
        );
    }

    #[tokio::test]
    async fn resolves_ip_targets_without_dns_and_dials_validated_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = Policy::new([port].into_iter().collect(), true, Duration::from_secs(2))
            .unwrap()
            .with_admission(DialAdmission {
                pending_dials: Admission::new("pending dials", 1),
                // No DNS capacity is needed for IP literals.
                dns_lookups: Admission::new("DNS lookups", 1),
            });
        let target = Target::new("127.0.0.1", port).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            policy
                .resolve_and_authorize(&target, deadline)
                .await
                .unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], port))]
        );
        let stream = policy.dial_with_deadline(&target, deadline).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn overloaded_dial_and_dns_gates_reject_immediately() {
        let admission = DialAdmission::new(&RelayLimits {
            max_pending_dials: 1,
            max_dns_lookups: 1,
            ..RelayLimits::default()
        });
        let policy = Policy::new([443].into_iter().collect(), true, Duration::from_secs(1))
            .unwrap()
            .with_admission(admission.clone());
        let target = Target::new("localhost", 443).unwrap();

        let held = admission.pending_dials.try_acquire().unwrap();
        assert_eq!(
            policy.dial(&target).await.unwrap_err(),
            PolicyError::Overloaded("pending dials")
        );
        drop(held);

        let _held = admission.dns_lookups.try_acquire().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            policy
                .resolve_and_authorize(&target, deadline)
                .await
                .unwrap_err(),
            PolicyError::Overloaded("DNS lookups")
        );
    }

    #[tokio::test]
    async fn expired_deadline_bounds_the_whole_dial() {
        let policy =
            Policy::new([443].into_iter().collect(), true, Duration::from_secs(10)).unwrap();
        let target = Target::new("192.0.2.1", 443).unwrap();
        let started = std::time::Instant::now();
        let result = policy
            .dial_with_deadline(&target, Instant::now() + Duration::from_millis(50))
            .await;
        assert!(matches!(
            result,
            Err(PolicyError::TimedOut | PolicyError::ConnectFailed)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    // U5
    #[test]
    fn permit_keeps_distinct_public_addresses_up_to_the_cap() {
        let policy =
            Policy::new([443].into_iter().collect(), false, Duration::from_secs(1)).unwrap();
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        let public = |last: u8| SocketAddr::from(([1, 1, 1, last], 443));

        let mut resolved = vec![
            at("10.0.0.1"),
            public(1),
            at("127.0.0.1"),
            public(1),
            at("::ffff:192.168.0.1"),
            at("2606:4700:4700::1111"),
            at("fd00::1"),
        ];
        resolved.extend((1..=40).map(public));
        let mut expected = vec![public(1), at("2606:4700:4700::1111")];
        expected.extend((2..=15).map(public));
        assert_eq!(expected.len(), MAX_CANDIDATES);
        assert_eq!(policy.permit(resolved).unwrap(), expected);

        assert_eq!(
            policy.permit(vec![at("10.0.0.1"), at("::1"), at("169.254.169.254")]),
            Err(PolicyError::AddressDenied)
        );
    }

    // U6
    #[tokio::test]
    async fn a_pending_dial_holds_one_permit_until_it_is_dropped() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let admission = DialAdmission::new(&RelayLimits {
            max_pending_dials: 3,
            ..RelayLimits::default()
        });
        let policy = Policy::new([port].into_iter().collect(), true, Duration::from_secs(5))
            .unwrap()
            .with_admission(admission.clone());
        let target = Target::new("127.0.0.1", port).unwrap();

        {
            let mut dial = std::pin::pin!(policy.dial(&target));
            let mut context = Context::from_waker(Waker::noop());
            assert!(dial.as_mut().poll(&mut context).is_pending());
            assert_eq!(admission.pending_dials.available(), 2);
        }
        assert_eq!(admission.pending_dials.available(), 3);
    }

    // U7
    #[tokio::test]
    async fn disguised_loopback_targets_never_get_dialed() {
        for host in ["127.1", "0x7f.1", "2130706433"] {
            assert_eq!(
                Target::new(host, 443),
                Err(TargetError::InvalidHost),
                "{host}"
            );
            assert!(Target::parse_authority(&format!("{host}:443")).is_err());
        }

        let mapped = Target::parse_authority("[::ffff:127.0.0.1]:443").unwrap();
        assert!(matches!(
            mapped.destination(),
            Destination::Ip(IpAddr::V6(_))
        ));
        let policy =
            Policy::new([443].into_iter().collect(), false, Duration::from_secs(1)).unwrap();
        assert_eq!(
            policy.dial(&mapped).await.unwrap_err(),
            PolicyError::AddressDenied
        );
    }
}
