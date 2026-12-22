//! Routing at the size of real rule files, on a budget that fits a home router.
//!
//! The rules are generated, so the tests need neither files nor a network, and every run
//! sees the same ones.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use qiankui::{
    DomainName,
    policy::is_public_address,
    routing::{CidrTable, DomainRuleSet, FlowContext, RouteAction, Router, RoutingTable},
};

const DIRECT_DOMAINS: usize = 50_000;
const PROXY_DOMAINS: usize = 1_000;
const REJECT_DOMAINS: usize = 1_000;
const DIRECT_CIDRS: usize = 8_000;

/// The routing table's share of the 25 MiB that the whole process may use.
const MAX_TABLE_BYTES: usize = 10 * 1024 * 1024;
const LOOKUPS: usize = 20_000;
/// Generous enough for unoptimized builds on busy machines.
const MAX_LOOKUP_TIME: Duration = Duration::from_secs(5);

/// First octets without any non-public range.
fn public_octets() -> Vec<u8> {
    (1..=223)
        .filter(|octet| ![10, 100, 127, 169, 172, 192, 198, 203].contains(octet))
        .collect()
}

/// One of two rule sets of the same size that have no direct domain or CIDR in common.
#[derive(Clone, Copy)]
struct Rules {
    generation: usize,
    fallback: &'static str,
}

const OLD: Rules = Rules {
    generation: 0,
    fallback: "auto",
};
const NEW: Rules = Rules {
    generation: 1,
    fallback: "backup",
};

impl Rules {
    fn direct_domain(self, index: usize) -> String {
        let index = self.generation * DIRECT_DOMAINS + index;
        match index % 4 {
            0 => format!("sub-{index:06}.example-{:04}.cn", index % 5_000),
            1 => format!("shop.cdn-{index}.com.cn"),
            2 => format!("site{index}.cn"),
            _ => format!("img.static-{index}.region-{:02}.net.cn", index % 30),
        }
    }

    /// The network address and prefix length of a direct CIDR. The second octet is always
    /// even and differs by at least two, so no two CIDRs overlap or touch.
    fn direct_cidr(self, index: usize) -> (Ipv4Addr, u32) {
        let octets = public_octets();
        let first = octets[index % octets.len()];
        let second = index / octets.len() * 4 + self.generation * 2;
        let second = u8::try_from(second).expect("few enough CIDRs");
        let prefix = 16 + (index % 9) as u32;
        let address = Ipv4Addr::new(first, second, (index * 37 % 256) as u8, 0);
        let network = address.to_bits() & (u32::MAX << (32 - prefix));
        (Ipv4Addr::from_bits(network), prefix)
    }

    /// Builds the table through the parsers that read real rule files.
    fn build(self) -> RoutingTable {
        let mut text = String::from("# domestic domains\n");
        for index in 0..DIRECT_DOMAINS {
            let _ = writeln!(text, "{}", self.direct_domain(index));
        }
        let mut domains = DomainRuleSet::builder();
        domains
            .add_text(
                &text,
                DomainRuleSet::DEFAULT_MAX_BYTES,
                &RouteAction::Direct,
            )
            .unwrap();
        for index in 0..PROXY_DOMAINS {
            domains
                .add(&proxy_domain(index), &proxy_action(index))
                .unwrap();
        }
        for index in 0..REJECT_DOMAINS {
            domains
                .add(&reject_domain(index), &RouteAction::Reject)
                .unwrap();
        }

        let mut text = String::from("# domestic networks\n");
        for index in 0..DIRECT_CIDRS {
            let (network, prefix) = self.direct_cidr(index);
            let _ = writeln!(text, "{network}/{prefix}");
        }
        let cidrs = CidrTable::parse_text(&text, CidrTable::DEFAULT_MAX_BYTES).unwrap();
        RoutingTable::new(self.fallback)
            .with_domains(domains.build())
            .with_direct_cidrs(cidrs)
    }
}

fn proxy_domain(index: usize) -> String {
    format!("video-{index}.overseas-{:02}.com", index % 50)
}

fn proxy_action(index: usize) -> RouteAction {
    if index.is_multiple_of(2) {
        group("us")
    } else {
        RouteAction::default_group()
    }
}

/// Half of the rejected names lie below a direct domain of [`OLD`].
fn reject_domain(index: usize) -> String {
    if index.is_multiple_of(2) {
        format!("ads.{}", OLD.direct_domain(index))
    } else {
        format!("ads-{index}.tracker.net")
    }
}

fn group(name: &str) -> RouteAction {
    RouteAction::Group(name.to_owned())
}

/// A public address outside every generated CIDR, because its second octet is odd.
fn foreign_address(index: usize) -> IpAddr {
    let octets = public_octets();
    let second = (index % 128 * 2 + 1) as u8;
    Ipv4Addr::new(octets[index % octets.len()], second, 7, 9).into()
}

fn flow(domain: Option<&str>, address: IpAddr) -> FlowContext {
    FlowContext {
        src_ip: Ipv4Addr::new(192, 168, 1, 50).into(),
        dst_ip: Some(address),
        dst_port: 443,
        inbound_name: "lan".to_owned(),
        sniffed_domain: domain.map(|name| DomainName::parse(name).unwrap()),
        dns_domain: None,
        explicit_domain: None,
    }
}

fn domain_flow(domain: &str) -> FlowContext {
    flow(Some(domain), foreign_address(domain.len()))
}

#[test]
fn full_scale_rules_are_exact_and_fit_the_memory_budget() {
    let table = OLD.build();
    assert_eq!(
        table.domains().len(),
        DIRECT_DOMAINS + PROXY_DOMAINS + REJECT_DOMAINS
    );
    assert_eq!(table.direct_cidrs().len(), DIRECT_CIDRS);
    let bytes = table.approx_bytes();
    println!("routing table: {bytes} bytes");
    assert!(
        bytes < MAX_TABLE_BYTES,
        "the routing table uses {bytes} bytes"
    );

    let router = Router::new(table);
    let decide = |domain: &str| router.decide(&domain_flow(domain));
    for index in (0..DIRECT_DOMAINS).step_by(7) {
        let domain = OLD.direct_domain(index);
        assert_eq!(decide(&domain), RouteAction::Direct, "{domain}");
        let below = format!("www.{domain}");
        assert_eq!(decide(&below), RouteAction::Direct, "{below}");
        // A rule ends at a label boundary and says nothing about its parent.
        let lookalike = format!("x{domain}");
        assert_eq!(decide(&lookalike), group("auto"), "{lookalike}");
    }
    for parent in ["example-0004.cn", "com.cn", "cn", "region-03.net.cn"] {
        assert_eq!(decide(parent), group("auto"), "{parent}");
    }
    for index in 0..PROXY_DOMAINS {
        let expected = if index % 2 == 0 { "us" } else { "auto" };
        let domain = proxy_domain(index);
        assert_eq!(decide(&domain), group(expected), "{domain}");
        // The rule for the name outranks the direct CIDR of its address.
        let domestic = flow(Some(&domain), OLD.direct_cidr(index).0.into());
        assert_eq!(router.decide(&domestic), group(expected), "{domain}");
    }
    for index in 0..REJECT_DOMAINS {
        let domain = reject_domain(index);
        assert_eq!(decide(&domain), RouteAction::Reject, "{domain}");
        let below = format!("cdn.{domain}");
        assert_eq!(decide(&below), RouteAction::Reject, "{below}");
    }

    for index in 0..DIRECT_CIDRS {
        let (network, prefix) = OLD.direct_cidr(index);
        let (first, last) = (network.to_bits(), network.to_bits() | u32::MAX >> prefix);
        for (address, expected) in [
            (first, RouteAction::Direct),
            (last, RouteAction::Direct),
            (first - 1, group("auto")),
            (last + 1, group("auto")),
        ] {
            let address = IpAddr::from(Ipv4Addr::from_bits(address));
            // Outside the CIDRs, non-public neighbors are direct for another reason.
            if expected != RouteAction::Direct && !is_public_address(address) {
                continue;
            }
            assert_eq!(
                router.decide(&flow(None, address)),
                expected,
                "{address} near {network}/{prefix}"
            );
        }
    }
}

#[test]
fn full_scale_lookups_are_fast() {
    let router = Router::new(OLD.build());
    let flows: Vec<_> = (0..LOOKUPS)
        .map(|index| match index % 5 {
            0 => (
                domain_flow(&OLD.direct_domain(index * 13 % DIRECT_DOMAINS)),
                RouteAction::Direct,
            ),
            1 => (
                domain_flow(&format!("a.b.unlisted-{index}.example.org")),
                group("auto"),
            ),
            2 => (
                domain_flow(&reject_domain(index % REJECT_DOMAINS)),
                RouteAction::Reject,
            ),
            3 => (
                flow(None, OLD.direct_cidr(index % DIRECT_CIDRS).0.into()),
                RouteAction::Direct,
            ),
            _ => (flow(None, foreign_address(index)), group("auto")),
        })
        .collect();

    let started = Instant::now();
    let wrong = flows
        .iter()
        .filter(|(flow, expected)| router.decide(flow) != *expected)
        .count();
    let elapsed = started.elapsed();
    println!("{LOOKUPS} lookups: {elapsed:?}");
    assert_eq!(wrong, 0, "wrong decisions");
    assert!(
        elapsed < MAX_LOOKUP_TIME,
        "{LOOKUPS} lookups took {elapsed:?}"
    );
}

#[test]
fn reloading_swaps_large_tables_atomically_under_load() {
    const READERS: usize = 4;
    const ROUNDS: usize = 200;

    let router = Router::new(OLD.build());
    let replacement = NEW.build();
    // Every flow is decided differently by the two tables.
    let probes: Vec<_> = [
        (domain_flow(&OLD.direct_domain(1_234)), true),
        (domain_flow(&NEW.direct_domain(1_234)), false),
        (flow(None, OLD.direct_cidr(4_321).0.into()), true),
        (flow(None, NEW.direct_cidr(4_321).0.into()), false),
    ]
    .into_iter()
    .map(|(flow, direct_before)| {
        if direct_before {
            (flow, RouteAction::Direct, group(NEW.fallback))
        } else {
            (flow, group(OLD.fallback), RouteAction::Direct)
        }
    })
    .chain([(
        domain_flow("unlisted.example.org"),
        group(OLD.fallback),
        group(NEW.fallback),
    )])
    .collect();

    let before = router.snapshot();
    let reloaded = AtomicBool::new(false);
    let (ready, warmed_up) = mpsc::channel();
    thread::scope(|scope| {
        for _ in 0..READERS {
            let (router, probes, reloaded) = (&router, &probes, &reloaded);
            let ready = ready.clone();
            scope.spawn(move || {
                let mut rounds_after = 0;
                let mut seen_new = false;
                for round in 0_usize.. {
                    // Read first: whatever is decided from here on must be new.
                    let must_be_new = reloaded.load(Ordering::SeqCst);
                    let table = router.snapshot();
                    let new = table.decide(&probes[0].0) == probes[0].2;
                    assert!(new || !must_be_new, "an old table after the reload");
                    assert!(new || !seen_new, "the old table came back");
                    seen_new = new;
                    for (flow, old_action, new_action) in probes {
                        let expected = if new { new_action } else { old_action };
                        assert_eq!(table.decide(flow), *expected, "torn table");
                        let live = router.decide(flow);
                        assert!(
                            live == *new_action || (!must_be_new && live == *old_action),
                            "{live} is in neither table"
                        );
                    }
                    if round == ROUNDS {
                        let _ = ready.send(());
                    }
                    rounds_after += usize::from(must_be_new);
                    if rounds_after == ROUNDS {
                        break;
                    }
                }
            });
        }
        drop(ready);
        // Ends early if a reader fails, so that the scope can report it.
        let running = warmed_up.iter().take(READERS).count();
        router.reload(replacement);
        reloaded.store(true, Ordering::SeqCst);
        assert_eq!(running, READERS, "a reader failed before the reload");
        for (flow, _, new_action) in &probes {
            assert_eq!(router.decide(flow), *new_action);
        }
    });

    // A snapshot taken before the reload is unaffected by it.
    for (flow, old_action, _) in &probes {
        assert_eq!(before.decide(flow), *old_action);
    }
}
