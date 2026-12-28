//! IP prefixes and a compact, merged range table.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use super::RoutingError;

/// A validated IP prefix. IPv4-mapped IPv6 prefixes are normalized to IPv4.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpCidr {
    network: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Builds a prefix. Fails when `prefix` is too long or host bits are set.
    pub fn new(network: IpAddr, prefix: u8) -> Result<Self, RoutingError> {
        let invalid = || RoutingError::invalid_cidr(&format!("{network}/{prefix}"));
        let (network, prefix) = match network {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
                _ => (network, prefix),
            },
            IpAddr::V4(_) => (network, prefix),
        };
        let clean = match network {
            IpAddr::V4(ip) => prefix <= 32 && ip.to_bits() & !v4_mask(prefix) == 0,
            IpAddr::V6(ip) => prefix <= 128 && ip.to_bits() & !v6_mask(prefix) == 0,
        };
        if clean {
            Ok(Self { network, prefix })
        } else {
            Err(invalid())
        }
    }

    pub fn network(&self) -> IpAddr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                ip.to_bits() & v4_mask(self.prefix) == network.to_bits()
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                ip.to_bits() & v6_mask(self.prefix) == network.to_bits()
            }
            _ => false,
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32_u32.saturating_sub(prefix.into()))
        .unwrap_or(0)
}

fn v6_mask(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128_u32.saturating_sub(prefix.into()))
        .unwrap_or(0)
}

impl FromStr for IpCidr {
    type Err = RoutingError;

    /// Parses `address/prefix`; a bare address is a single host.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || RoutingError::invalid_cidr(value);
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };
        let network: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix = match prefix {
            // `u8::from_str` would also accept a leading `+`.
            Some(prefix) if prefix.bytes().all(|byte| byte.is_ascii_digit()) => {
                prefix.parse().map_err(|_| invalid())?
            }
            Some(_) => return Err(invalid()),
            None if network.is_ipv4() => 32,
            None => 128,
        };
        Self::new(network, prefix).map_err(|_| invalid())
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

/// An immutable set of addresses stored as sorted, disjoint, inclusive ranges.
///
/// Lookups are a single binary search over a flat array: 8 bytes per IPv4 range and
/// 32 bytes per IPv6 range, with no per-entry allocation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CidrTable {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl CidrTable {
    /// Default cap on the size of a rule file.
    pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;

    pub fn from_cidrs(cidrs: impl IntoIterator<Item = IpCidr>) -> Self {
        let mut table = Self::default();
        for cidr in cidrs {
            table.push(cidr);
        }
        table.finish()
    }

    /// Parses one CIDR per line. Blank lines and `#` comments are ignored; any invalid
    /// line, or input larger than `max_bytes`, rejects the whole text.
    pub fn parse_text(input: &str, max_bytes: usize) -> Result<Self, RoutingError> {
        let mut table = Self::default();
        for (number, line) in super::rule_lines(input, max_bytes)? {
            let cidr = line
                .parse()
                .map_err(|error: RoutingError| error.at_line(number))?;
            table.push(cidr);
        }
        Ok(table.finish())
    }

    fn push(&mut self, cidr: IpCidr) {
        match cidr.network {
            IpAddr::V4(ip) => {
                let start = ip.to_bits();
                self.v4.push((start, start | !v4_mask(cidr.prefix)));
            }
            IpAddr::V6(ip) => {
                let start = ip.to_bits();
                self.v6.push((start, start | !v6_mask(cidr.prefix)));
            }
        }
    }

    fn finish(mut self) -> Self {
        merge(&mut self.v4, |end| end.checked_add(1));
        merge(&mut self.v6, |end| end.checked_add(1));
        self
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => search(&self.v4, ip.to_bits()),
            IpAddr::V6(ip) => search(&self.v6, ip.to_bits()),
        }
    }

    /// The number of disjoint ranges left after merging.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Memory held by the table, including the struct itself.
    pub fn approx_bytes(&self) -> usize {
        size_of::<Self>()
            + self.v4.capacity() * size_of::<(u32, u32)>()
            + self.v6.capacity() * size_of::<(u128, u128)>()
    }

    /// Checks a freshly parsed table before it may replace a healthy one.
    ///
    /// `min_entries` is compared with [`Self::len`], so a file that merely repeats a few
    /// prefixes does not pass as a complete one.
    pub fn validate_sentinels(
        &self,
        must_contain: &[IpAddr],
        must_exclude: &[IpAddr],
        min_entries: usize,
    ) -> Result<(), RoutingError> {
        if self.len() < min_entries {
            return Err(RoutingError::TooFewEntries {
                found: self.len(),
                required: min_entries,
            });
        }
        if let Some(ip) = must_contain.iter().find(|ip| !self.contains(**ip)) {
            return Err(RoutingError::MissingSentinel(*ip));
        }
        if let Some(ip) = must_exclude.iter().find(|ip| self.contains(**ip)) {
            return Err(RoutingError::ForbiddenSentinel(*ip));
        }
        Ok(())
    }

    /// The merged ranges, IPv4 first.
    pub fn ranges(&self) -> impl Iterator<Item = (IpAddr, IpAddr)> + '_ {
        let v4 = self.v4.iter().map(|(start, end)| {
            (
                IpAddr::V4(Ipv4Addr::from_bits(*start)),
                IpAddr::V4(Ipv4Addr::from_bits(*end)),
            )
        });
        let v6 = self.v6.iter().map(|(start, end)| {
            (
                IpAddr::V6(Ipv6Addr::from_bits(*start)),
                IpAddr::V6(Ipv6Addr::from_bits(*end)),
            )
        });
        v4.chain(v6)
    }
}

/// Sorts ranges and joins the ones that overlap or touch, in place.
fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> Option<T>) {
    ranges.sort_unstable();
    ranges.dedup_by(|current, previous| {
        // `next` is `None` when `previous` already reaches the last address.
        let joined = next(previous.1).is_none_or(|adjacent| current.0 <= adjacent);
        if joined {
            previous.1 = previous.1.max(current.1);
        }
        joined
    });
    ranges.shrink_to_fit();
}

fn search<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let after = ranges.partition_point(|(start, _)| *start <= value);
    after > 0 && value <= ranges[after - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn table(text: &str) -> CidrTable {
        CidrTable::parse_text(text, CidrTable::DEFAULT_MAX_BYTES).unwrap()
    }

    #[test]
    fn merges_overlapping_and_adjacent_ranges() {
        let table = table(
            "10.0.1.0/24\n10.0.0.0/24\n10.0.0.128/25\n10.0.3.0/24\n\
             2400::/32\n2400:1::/32\n2400::/48\n10.0.0.0/24\n",
        );
        let ranges: Vec<_> = table.ranges().collect();
        assert_eq!(
            ranges,
            [
                (ip("10.0.0.0"), ip("10.0.1.255")),
                (ip("10.0.3.0"), ip("10.0.3.255")),
                (ip("2400::"), ip("2400:1:ffff:ffff:ffff:ffff:ffff:ffff")),
            ]
        );
        assert_eq!(table.len(), 3);
        assert_eq!(table.approx_bytes(), size_of::<CidrTable>() + 2 * 8 + 32);
    }

    #[test]
    fn a_large_range_swallows_later_small_ones() {
        let table = table("10.0.0.0/8\n10.1.0.0/16\n10.200.0.0/16\n11.0.0.0/8\n");
        assert_eq!(table.len(), 1);
        assert!(table.contains(ip("10.255.0.1")));
        assert!(table.contains(ip("11.255.255.255")));
        assert!(!table.contains(ip("12.0.0.0")));
    }

    #[test]
    fn searches_range_boundaries() {
        let table = table("1.2.3.0/24\n5.0.0.0/8\n9.9.9.9/32\n2400::/32\n");
        for inside in [
            "1.2.3.0",
            "1.2.3.255",
            "5.0.0.0",
            "5.255.255.255",
            "9.9.9.9",
            "::ffff:1.2.3.4",
            "2400::",
            "2400:0:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(table.contains(ip(inside)), "{inside}");
        }
        for outside in [
            "0.0.0.0",
            "1.2.2.255",
            "1.2.4.0",
            "9.9.9.8",
            "9.9.9.10",
            "255.255.255.255",
            "::",
            "2400:1::",
            "23ff::1",
        ] {
            assert!(!table.contains(ip(outside)), "{outside}");
        }
        assert!(!CidrTable::default().contains(ip("1.1.1.1")));
    }

    #[test]
    fn mapped_addresses_match_exactly_like_ipv4() {
        let ranges = "1.2.3.0/24\n5.0.0.0/8\n9.9.9.9/32\n255.255.255.254/31\n";
        let native = table(ranges);
        // The same ranges written in their mapped form.
        let written_mapped = table(
            "::ffff:1.2.3.0/120\n::ffff:5.0.0.0/104\n::ffff:9.9.9.9/128\n\
             ::ffff:255.255.255.254/127\n",
        );
        assert_eq!(native, written_mapped);
        for probe in [
            "0.0.0.0",
            "1.2.2.255",
            "1.2.3.0",
            "1.2.3.255",
            "1.2.4.0",
            "4.255.255.255",
            "5.0.0.0",
            "5.255.255.255",
            "6.0.0.0",
            "9.9.9.8",
            "9.9.9.9",
            "9.9.9.10",
            "255.255.255.253",
            "255.255.255.255",
        ] {
            let v4: Ipv4Addr = probe.parse().unwrap();
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            assert_eq!(
                native.contains(mapped),
                native.contains(IpAddr::V4(v4)),
                "{probe}"
            );
            for line in ranges.lines() {
                let cidr: IpCidr = line.parse().unwrap();
                assert_eq!(
                    cidr.contains(mapped),
                    cidr.contains(IpAddr::V4(v4)),
                    "{line} {probe}"
                );
            }
        }
        // An IPv4-compatible address is not a mapped one.
        assert!(native.contains(ip("::ffff:1.2.3.4")));
        assert!(!native.contains(ip("::1.2.3.4")));
    }

    #[test]
    fn handles_the_whole_address_space() {
        for text in ["0.0.0.0/0", "0.0.0.0/1\n128.0.0.0/1\n255.255.255.255/32"] {
            let table = table(text);
            assert_eq!(table.len(), 1);
            assert!(table.contains(ip("0.0.0.0")));
            assert!(table.contains(ip("255.255.255.255")));
            assert!(!table.contains(ip("::1")));
        }
        let v6 = table("::/0\nffff::/16");
        assert_eq!(v6.len(), 1);
        assert!(v6.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
    }

    #[test]
    fn agrees_with_a_linear_scan() {
        let mut state = 0x9e37_79b9_u32;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        // Confined to a /16 so that random prefixes and probes collide often.
        let cidrs: Vec<IpCidr> = (0..400)
            .map(|_| {
                let prefix = 20 + (random() % 13) as u8;
                let bits = (0x0a0a_0000 | (random() & 0xffff)) & v4_mask(prefix);
                IpCidr::new(IpAddr::V4(Ipv4Addr::from_bits(bits)), prefix).unwrap()
            })
            .collect();
        let table = CidrTable::from_cidrs(cidrs.iter().copied());
        for low in 0..=0xffff_u32 {
            let probe = IpAddr::V4(Ipv4Addr::from_bits(0x0a0a_0000 | low));
            assert_eq!(
                table.contains(probe),
                cidrs.iter().any(|cidr| cidr.contains(probe)),
                "{probe}"
            );
        }
    }

    #[test]
    fn parses_comments_and_rejects_bad_lines() {
        let table = table("# header\n\n  1.2.3.0/24  # inline\r\n2400::/32\n");
        assert_eq!(table.len(), 2);

        for bad in [
            "1.2.3.0/33",
            "1.2.3.4/24",
            "2400::/129",
            "2400::1/32",
            "1.2.3/24",
            "1.2.3.0/",
            "1.2.3.0/+24",
            "1.2.3.0/24/8",
            "<html>",
            "1.2.3.0/24 5.0.0.0/8",
        ] {
            let error = CidrTable::parse_text(&format!("8.8.8.0/24\n{bad}\n"), 1024).unwrap_err();
            assert!(error.to_string().starts_with("line 2: "), "{bad}: {error}");
        }
        assert_eq!(
            CidrTable::parse_text("1.2.3.0/24", 9),
            Err(RoutingError::TooLarge { max_bytes: 9 })
        );
    }

    #[test]
    fn parses_and_displays_single_prefixes() {
        let host: IpCidr = "192.168.1.50".parse().unwrap();
        assert_eq!(host.to_string(), "192.168.1.50/32");
        assert_eq!(
            "2400::1".parse::<IpCidr>().unwrap().to_string(),
            "2400::1/128"
        );
        let mapped: IpCidr = "::ffff:192.168.1.0/120".parse().unwrap();
        assert_eq!(mapped.to_string(), "192.168.1.0/24");
        assert!(mapped.contains(ip("192.168.1.9")));
        assert!(mapped.contains(ip("::ffff:192.168.1.9")));
        assert!(!mapped.contains(ip("2400::1")));
    }

    #[test]
    fn sentinels_reject_broken_tables() {
        let healthy = table("1.2.3.0/24\n5.0.0.0/8\n");
        let inside = [ip("1.2.3.4")];
        let outside = [ip("8.8.8.8")];
        assert_eq!(healthy.validate_sentinels(&inside, &outside, 2), Ok(()));
        assert_eq!(
            healthy.validate_sentinels(&inside, &outside, 3),
            Err(RoutingError::TooFewEntries {
                found: 2,
                required: 3
            })
        );
        assert_eq!(
            CidrTable::default().validate_sentinels(&[], &[], 1),
            Err(RoutingError::TooFewEntries {
                found: 0,
                required: 1
            })
        );
        assert_eq!(
            healthy.validate_sentinels(&outside, &[], 1),
            Err(RoutingError::MissingSentinel(outside[0]))
        );
        assert_eq!(
            table("0.0.0.0/0").validate_sentinels(&inside, &outside, 1),
            Err(RoutingError::ForbiddenSentinel(outside[0]))
        );
    }
}
