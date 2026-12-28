//! The split-routing engine.
//!
//! A [`Router`] holds an immutable [`RoutingTable`] snapshot and maps each flow to a
//! [`RouteAction`]. The precedence is fixed and does not depend on rule order across
//! levels; see [`RoutingTable::decide`]. Tables are flat sorted arrays, sized for
//! routers with little memory.

mod cidr;
mod domain;

use std::{
    collections::HashMap,
    fmt, fs,
    io::{self, Read},
    net::IpAddr,
    path::Path,
    str::FromStr,
    sync::{Arc, RwLock},
};

use thiserror::Error;

use crate::{DomainName, policy::is_public_address};

pub use cidr::{CidrTable, IpCidr};
pub use domain::{DomainRuleSet, DomainRuleSetBuilder};

/// Longest piece of offending input quoted in an error.
const MAX_QUOTED_CHARS: usize = 64;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RoutingError {
    #[error("rule data exceeds the {max_bytes}-byte limit")]
    TooLarge { max_bytes: usize },
    #[error("invalid CIDR {0:?}")]
    InvalidCidr(String),
    #[error("invalid domain rule {0:?}")]
    InvalidDomain(String),
    #[error("invalid action {0:?}; expected \"direct\", \"reject\", or \"group:<name>\"")]
    InvalidAction(String),
    #[error("line {line}: {error}")]
    Line {
        line: usize,
        error: Box<RoutingError>,
    },
    #[error("too many domain rules")]
    TooManyRules,
    #[error("rule data has {found} entries, expected at least {required}")]
    TooFewEntries { found: usize, required: usize },
    #[error("rule data does not cover the required address {0}")]
    MissingSentinel(IpAddr),
    #[error("rule data covers the address {0}, which it must not")]
    ForbiddenSentinel(IpAddr),
}

impl RoutingError {
    fn invalid_cidr(text: &str) -> Self {
        Self::InvalidCidr(text.chars().take(MAX_QUOTED_CHARS).collect())
    }

    fn invalid_domain(text: &str) -> Self {
        Self::InvalidDomain(text.chars().take(MAX_QUOTED_CHARS).collect())
    }

    fn at_line(self, line: usize) -> Self {
        Self::Line {
            line,
            error: Box::new(self),
        }
    }
}

/// Numbered, trimmed lines of a rule file, without blank lines and `#` comments.
fn rule_lines(
    input: &str,
    max_bytes: usize,
) -> Result<impl Iterator<Item = (usize, &str)>, RoutingError> {
    if input.len() > max_bytes {
        return Err(RoutingError::TooLarge { max_bytes });
    }
    Ok(input
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let content = line.split_once('#').map_or(line, |(content, _)| content);
            (index + 1, content.trim())
        })
        .filter(|(_, line)| !line.is_empty()))
}

/// Reads a rule file without ever buffering more than `max_bytes`.
pub fn read_rule_file(path: &Path, max_bytes: usize) -> io::Result<String> {
    let mut contents = String::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    fs::File::open(path)?
        .take(limit)
        .read_to_string(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            RoutingError::TooLarge { max_bytes },
        ));
    }
    Ok(contents)
}

/// What to do with a flow.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum RouteAction {
    /// Connect from this machine, without a relay.
    Direct,
    /// Close the connection.
    Reject,
    /// Use the named relay group. In a rule, an empty name stands for the default group
    /// of the inbound that accepted the flow; [`Router::decide`] always returns a
    /// concrete name.
    Group(String),
}

impl RouteAction {
    /// A rule action that selects the default group of the inbound.
    pub fn default_group() -> Self {
        Self::Group(String::new())
    }
}

impl FromStr for RouteAction {
    type Err = RoutingError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "direct" => Ok(Self::Direct),
            "reject" => Ok(Self::Reject),
            _ => match value.strip_prefix("group:") {
                Some(name) if !name.is_empty() => Ok(Self::Group(name.to_owned())),
                _ => Err(RoutingError::InvalidAction(
                    value.chars().take(MAX_QUOTED_CHARS).collect(),
                )),
            },
        }
    }
}

impl fmt::Display for RouteAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => formatter.write_str("direct"),
            Self::Reject => formatter.write_str("reject"),
            Self::Group(name) if name.is_empty() => formatter.write_str("default group"),
            Self::Group(name) => write!(formatter, "group:{name}"),
        }
    }
}

/// Everything known about a flow when it is routed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowContext {
    pub src_ip: IpAddr,
    /// The original destination address, unknown when the client named a domain.
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub inbound_name: String,
    /// The TLS server name or HTTP host found in the first bytes.
    pub sniffed_domain: Option<DomainName>,
    /// The name a local DNS answer associated with `dst_ip`.
    pub dns_domain: Option<DomainName>,
    /// The name the client asked for explicitly (SOCKS5).
    pub explicit_domain: Option<DomainName>,
}

impl FlowContext {
    /// The most trustworthy name available: explicit, then sniffed, then from DNS.
    pub fn best_domain(&self) -> Option<&DomainName> {
        self.explicit_domain
            .as_ref()
            .or(self.sniffed_domain.as_ref())
            .or(self.dns_domain.as_ref())
    }
}

/// Routes every flow from a device or subnet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRule {
    pub cidr: IpCidr,
    pub action: RouteAction,
}

/// An immutable set of routing rules. Clones share the large tables.
#[derive(Clone, Debug, Default)]
pub struct RoutingTable {
    /// Sorted relay endpoint addresses.
    relay_ips: Vec<IpAddr>,
    source_rules: Vec<SourceRule>,
    domains: Arc<DomainRuleSet>,
    direct_cidrs: Arc<CidrTable>,
    default_groups: HashMap<String, String>,
    fallback_group: String,
}

impl RoutingTable {
    /// A table without rules; `fallback_group` serves inbounds that have no default
    /// group of their own.
    pub fn new(fallback_group: impl Into<String>) -> Self {
        Self {
            fallback_group: fallback_group.into(),
            ..Self::default()
        }
    }

    pub fn with_default_group(
        mut self,
        inbound: impl Into<String>,
        group: impl Into<String>,
    ) -> Self {
        self.default_groups.insert(inbound.into(), group.into());
        self
    }

    pub fn with_relay_ips(mut self, ips: impl IntoIterator<Item = IpAddr>) -> Self {
        self.set_relay_ips(ips);
        self
    }

    /// Source rules are tried in order; the first match wins.
    pub fn with_source_rules(mut self, rules: Vec<SourceRule>) -> Self {
        self.source_rules = rules;
        self
    }

    pub fn with_domains(mut self, domains: DomainRuleSet) -> Self {
        self.domains = Arc::new(domains);
        self
    }

    pub fn with_direct_cidrs(mut self, cidrs: CidrTable) -> Self {
        self.direct_cidrs = Arc::new(cidrs);
        self
    }

    fn set_relay_ips(&mut self, ips: impl IntoIterator<Item = IpAddr>) {
        self.relay_ips = ips.into_iter().map(|ip| ip.to_canonical()).collect();
        self.relay_ips.sort_unstable();
        self.relay_ips.dedup();
    }

    pub fn direct_cidrs(&self) -> &CidrTable {
        &self.direct_cidrs
    }

    pub fn domains(&self) -> &DomainRuleSet {
        &self.domains
    }

    pub fn source_rules(&self) -> &[SourceRule] {
        &self.source_rules
    }

    pub fn relay_ips(&self) -> &[IpAddr] {
        &self.relay_ips
    }

    /// Memory held by the rule tables.
    pub fn approx_bytes(&self) -> usize {
        size_of::<Self>()
            + self.direct_cidrs.approx_bytes()
            + self.domains.approx_bytes()
            + self.source_rules.capacity() * size_of::<SourceRule>()
            + self.relay_ips.capacity() * size_of::<IpAddr>()
    }

    /// Whether `ip` is direct regardless of every rule: LAN, loopback, and other
    /// non-public addresses, and the relays themselves.
    pub fn is_always_direct(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !is_public_address(ip) || self.relay_ips.binary_search(&ip).is_ok()
    }

    /// Decides one flow. The first matching level wins:
    ///
    /// 1. non-public destination address: direct;
    /// 2. relay endpoint address: direct;
    /// 3. domain rule with [`RouteAction::Reject`];
    /// 4. source rule;
    /// 5. domain rule with [`RouteAction::Direct`];
    /// 6. domain rule with [`RouteAction::Group`] (5 and 6 compete by specificity);
    /// 7. destination in the direct CIDR table: direct;
    /// 8. the default group of the inbound.
    pub fn decide(&self, flow: &FlowContext) -> RouteAction {
        if flow.dst_ip.is_some_and(|ip| self.is_always_direct(ip)) {
            return RouteAction::Direct;
        }
        let by_domain = flow
            .best_domain()
            .and_then(|domain| self.domains.lookup(domain));
        if by_domain == Some(&RouteAction::Reject) {
            return RouteAction::Reject;
        }
        let by_source = self
            .source_rules
            .iter()
            .find(|rule| rule.cidr.contains(flow.src_ip))
            .map(|rule| &rule.action);
        if let Some(action) = by_source.or(by_domain) {
            return match action {
                RouteAction::Group(name) if name.is_empty() => self.inbound_group(flow),
                action => action.clone(),
            };
        }
        if flow.dst_ip.is_some_and(|ip| self.direct_cidrs.contains(ip)) {
            return RouteAction::Direct;
        }
        self.inbound_group(flow)
    }

    fn inbound_group(&self, flow: &FlowContext) -> RouteAction {
        RouteAction::Group(
            self.default_groups
                .get(&flow.inbound_name)
                .unwrap_or(&self.fallback_group)
                .clone(),
        )
    }
}

/// A shared handle to the current [`RoutingTable`].
///
/// The lock is held only to copy or replace one pointer, so a reload never waits for
/// lookups in progress and every decision sees exactly one table.
#[derive(Clone, Debug)]
pub struct Router {
    table: Arc<RwLock<Arc<RoutingTable>>>,
}

impl Router {
    pub fn new(table: RoutingTable) -> Self {
        Self {
            table: Arc::new(RwLock::new(Arc::new(table))),
        }
    }

    /// The current table. It stays valid and unchanged across reloads.
    pub fn snapshot(&self) -> Arc<RoutingTable> {
        self.table
            .read()
            .expect("routing table lock poisoned")
            .clone()
    }

    pub fn decide(&self, flow: &FlowContext) -> RouteAction {
        self.snapshot().decide(flow)
    }

    /// Atomically replaces the whole table. Validate the new table first, for example
    /// with [`CidrTable::validate_sentinels`].
    pub fn reload(&self, new_table: RoutingTable) {
        *self.table.write().expect("routing table lock poisoned") = Arc::new(new_table);
    }

    /// Replaces only the relay endpoint addresses, keeping every rule.
    pub fn set_relay_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let mut current = self.table.write().expect("routing table lock poisoned");
        let mut table = RoutingTable::clone(&current);
        table.set_relay_ips(ips);
        *current = Arc::new(table);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "93.184.216.34";
    const DOMESTIC: &str = "114.114.114.114";
    const RELAY: &str = "20.40.60.80";

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn group(name: &str) -> RouteAction {
        RouteAction::Group(name.to_owned())
    }

    fn flow(src: &str, dst: &str, sniffed: Option<&str>) -> FlowContext {
        FlowContext {
            src_ip: ip(src),
            dst_ip: Some(ip(dst)),
            dst_port: 443,
            inbound_name: "lan".to_owned(),
            sniffed_domain: sniffed.map(|name| DomainName::parse(name).unwrap()),
            dns_domain: None,
            explicit_domain: None,
        }
    }

    fn table() -> RoutingTable {
        let mut domains = DomainRuleSet::builder();
        for (pattern, action) in [
            ("ads.test", RouteAction::Reject),
            ("cn.test", RouteAction::Direct),
            ("video.test", group("us")),
            ("global.test", RouteAction::default_group()),
        ] {
            domains.add(pattern, &action).unwrap();
        }
        RoutingTable::new("fallback")
            .with_default_group("lan", "jp")
            .with_relay_ips([ip(RELAY)])
            .with_domains(domains.build())
            .with_direct_cidrs(CidrTable::parse_text("114.114.0.0/16\n", 1024).unwrap())
            .with_source_rules(vec![
                SourceRule {
                    cidr: "192.168.1.50".parse().unwrap(),
                    action: group("us"),
                },
                SourceRule {
                    cidr: "192.168.1.60".parse().unwrap(),
                    action: RouteAction::Direct,
                },
                SourceRule {
                    cidr: "192.168.1.0/26".parse().unwrap(),
                    action: group("kids"),
                },
            ])
    }

    /// A device without a source rule.
    const PLAIN: &str = "192.168.1.200";
    /// A device pinned to the `us` group.
    const PINNED: &str = "192.168.1.50";

    #[test]
    fn an_empty_group_name_means_the_inbound_group_for_domain_and_source_rules() {
        let mut domains = DomainRuleSet::builder();
        domains
            .add("global.test", &RouteAction::default_group())
            .unwrap();
        domains.add("video.test", &group("us")).unwrap();
        let table = RoutingTable::new("fallback")
            .with_default_group("lan", "jp")
            .with_domains(domains.build())
            .with_direct_cidrs(CidrTable::parse_text("114.114.0.0/16\n", 1024).unwrap())
            .with_source_rules(vec![SourceRule {
                cidr: "192.168.1.50".parse().unwrap(),
                action: RouteAction::default_group(),
            }]);

        for (src, name) in [
            // A domain rule with no group name, which also beats the direct CIDRs.
            (PLAIN, "global.test"),
            // A source rule with no group name, which also beats the domain rules.
            (PINNED, "video.test"),
            (PINNED, "other.test"),
        ] {
            let mut flow = flow(src, DOMESTIC, Some(name));
            assert_eq!(table.decide(&flow), group("jp"), "{src} {name}");
            flow.inbound_name = "guest".to_owned();
            assert_eq!(table.decide(&flow), group("fallback"), "{src} {name}");
        }
    }

    #[test]
    fn every_level_beats_the_ones_below_it() {
        let table = table();
        let decide = |src, dst, name| table.decide(&flow(src, dst, name));

        // 1. LAN and special destinations ignore every rule, even reject.
        for local in [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.1",
        ] {
            assert_eq!(
                decide(PINNED, local, Some("ads.test")),
                RouteAction::Direct,
                "{local}"
            );
        }
        // 2. Relay endpoints too, so tunnel traffic cannot loop.
        assert_eq!(decide(PINNED, RELAY, Some("ads.test")), RouteAction::Direct);
        assert_eq!(
            decide(PINNED, "::ffff:20.40.60.80", None),
            RouteAction::Direct
        );
        // 3. Reject beats source rules, and direct CIDRs.
        assert_eq!(
            decide(PINNED, DOMESTIC, Some("x.ads.test")),
            RouteAction::Reject
        );
        // 4. Source rules beat domain rules and direct CIDRs.
        assert_eq!(decide(PINNED, DOMESTIC, Some("cn.test")), group("us"));
        assert_eq!(
            decide("192.168.1.60", PUBLIC, Some("video.test")),
            RouteAction::Direct
        );
        // 5 and 6. Domain rules beat the CIDR table and the default group.
        assert_eq!(decide(PLAIN, PUBLIC, Some("cn.test")), RouteAction::Direct);
        assert_eq!(decide(PLAIN, DOMESTIC, Some("video.test")), group("us"));
        assert_eq!(decide(PLAIN, DOMESTIC, Some("global.test")), group("jp"));
        // 7. The CIDR table beats the default group.
        assert_eq!(decide(PLAIN, DOMESTIC, None), RouteAction::Direct);
        assert_eq!(
            decide(PLAIN, DOMESTIC, Some("other.test")),
            RouteAction::Direct
        );
        // 8. Everything else uses the default group of the inbound.
        assert_eq!(decide(PLAIN, PUBLIC, Some("other.test")), group("jp"));
        assert_eq!(decide(PLAIN, PUBLIC, None), group("jp"));
        let mut other = flow(PLAIN, PUBLIC, None);
        other.inbound_name = "guest".to_owned();
        assert_eq!(table.decide(&other), group("fallback"));
    }

    #[test]
    fn a_lan_device_can_be_pinned_to_a_country_group() {
        let table = table();
        assert_eq!(table.decide(&flow(PINNED, PUBLIC, None)), group("us"));
        // Dual-stack listeners report IPv4 clients as mapped addresses.
        assert_eq!(
            table.decide(&flow("::ffff:192.168.1.50", PUBLIC, None)),
            group("us")
        );
        // The first matching source rule wins; the /26 also covers .50.
        assert_eq!(
            table.decide(&flow("192.168.1.10", PUBLIC, None)),
            group("kids")
        );
        assert_eq!(table.decide(&flow(PLAIN, PUBLIC, None)), group("jp"));
    }

    #[test]
    fn prefers_explicit_then_sniffed_then_dns_names() {
        let table = table();
        let name = |value: &str| Some(DomainName::parse(value).unwrap());
        let mut flow = flow(PLAIN, PUBLIC, None);
        flow.dns_domain = name("ads.test");
        assert_eq!(table.decide(&flow), RouteAction::Reject);
        flow.sniffed_domain = name("cn.test");
        assert_eq!(table.decide(&flow), RouteAction::Direct);
        flow.explicit_domain = name("video.test");
        assert_eq!(table.decide(&flow), group("us"));
        flow.dst_ip = None;
        assert_eq!(table.decide(&flow), group("us"));
    }

    #[test]
    fn reload_swaps_snapshots_atomically() {
        let router = Router::new(RoutingTable::new("old"));
        let shared = router.clone();
        let before = router.snapshot();
        let probe = flow(PLAIN, PUBLIC, None);
        assert_eq!(shared.decide(&probe), group("old"));

        std::thread::scope(|scope| {
            let readers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        for _ in 0..2_000 {
                            let action = shared.decide(&probe);
                            assert!(
                                action == group("old") || action == group("new"),
                                "{action:?}"
                            );
                        }
                    })
                })
                .collect();
            router.reload(RoutingTable::new("new"));
            for reader in readers {
                reader.join().unwrap();
            }
        });
        assert_eq!(shared.decide(&probe), group("new"));
        assert_eq!(before.decide(&probe), group("old"));
    }

    #[test]
    fn relay_addresses_update_without_touching_rules() {
        let router = Router::new(table());
        let cidrs = Arc::as_ptr(&router.snapshot().direct_cidrs);
        router.set_relay_ips([ip(PUBLIC)]);
        assert_eq!(
            router.decide(&flow(PINNED, PUBLIC, Some("ads.test"))),
            RouteAction::Direct
        );
        assert_eq!(router.decide(&flow(PINNED, RELAY, None)), group("us"));
        assert_eq!(Arc::as_ptr(&router.snapshot().direct_cidrs), cidrs);
    }

    #[test]
    fn parses_actions() {
        for text in ["direct", "reject", "group:us"] {
            assert_eq!(text.parse::<RouteAction>().unwrap().to_string(), text);
        }
        for bad in ["", "Direct", "group:", "group", "proxy"] {
            assert!(bad.parse::<RouteAction>().is_err(), "{bad}");
        }
    }

    #[test]
    fn rule_files_are_read_with_a_size_limit() {
        let directory = std::env::temp_dir().join(format!("qiankui-rules-{}", std::process::id()));
        fs::write(&directory, "1.2.3.0/24\n").unwrap();
        assert_eq!(read_rule_file(&directory, 11).unwrap(), "1.2.3.0/24\n");
        let error = read_rule_file(&directory, 10).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        fs::remove_file(&directory).unwrap();
    }
}
