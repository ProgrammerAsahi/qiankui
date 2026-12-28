//! A compact domain rule set.
//!
//! Names are stored with their labels reversed (`www.example.com` as `com.example.www`)
//! in one byte buffer, indexed by a sorted array of 8-byte entries. Every suffix of a
//! queried name is then a label-boundary prefix of its reversed form, so a lookup is a
//! handful of binary searches without any allocation.

use crate::DomainName;

use super::{RouteAction, RoutingError};
use crate::target::MAX_DOMAIN_BYTES;

const EXACT_PREFIX: &str = "full:";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    start: u32,
    action: u16,
    len: u8,
    exact: bool,
}

/// An immutable set of domain rules.
#[derive(Clone, Debug, Default)]
pub struct DomainRuleSet {
    bytes: Vec<u8>,
    entries: Vec<Entry>,
    actions: Vec<RouteAction>,
}

/// Collects rules for a [`DomainRuleSet`].
///
/// When the same pattern is added twice, [`RouteAction::Reject`] wins; otherwise the
/// rule added first does.
#[derive(Clone, Debug, Default)]
pub struct DomainRuleSetBuilder {
    set: DomainRuleSet,
}

impl DomainRuleSetBuilder {
    /// Adds one pattern: `full:example.com` matches only that name, `example.com`
    /// matches the name and all of its subdomains.
    pub fn add(&mut self, pattern: &str, action: &RouteAction) -> Result<(), RoutingError> {
        let action = self.action_index(action)?;
        self.add_indexed(pattern, action)
    }

    /// Adds one pattern per line, all with the same action. Blank lines and `#`
    /// comments are ignored; any invalid line fails the whole text.
    pub fn add_text(
        &mut self,
        input: &str,
        max_bytes: usize,
        action: &RouteAction,
    ) -> Result<(), RoutingError> {
        let action = self.action_index(action)?;
        for (number, line) in super::rule_lines(input, max_bytes)? {
            self.add_indexed(line, action)
                .map_err(|error| error.at_line(number))?;
        }
        Ok(())
    }

    fn action_index(&mut self, action: &RouteAction) -> Result<u16, RoutingError> {
        let actions = &mut self.set.actions;
        let index = actions
            .iter()
            .position(|known| known == action)
            .unwrap_or_else(|| {
                actions.push(action.clone());
                actions.len() - 1
            });
        u16::try_from(index).map_err(|_| RoutingError::TooManyRules)
    }

    fn add_indexed(&mut self, pattern: &str, action: u16) -> Result<(), RoutingError> {
        let (exact, name) = match pattern.strip_prefix(EXACT_PREFIX) {
            Some(name) => (true, name),
            None => (false, pattern),
        };
        let name = DomainName::parse(name).map_err(|_| RoutingError::invalid_domain(pattern))?;
        let mut buffer = [0_u8; MAX_DOMAIN_BYTES];
        let key = reverse_labels(&name, &mut buffer);
        let start = u32::try_from(self.set.bytes.len()).map_err(|_| RoutingError::TooManyRules)?;
        self.set.bytes.extend_from_slice(key);
        self.set.entries.push(Entry {
            start,
            action,
            // `DomainName` guarantees at most 253 bytes.
            len: key.len() as u8,
            exact,
        });
        Ok(())
    }

    pub fn build(self) -> DomainRuleSet {
        let DomainRuleSet {
            mut bytes,
            mut entries,
            mut actions,
        } = self.set;
        // `start` grows with insertion order, so it keeps equal patterns in that order.
        entries.sort_unstable_by(|left, right| {
            (key(&bytes, left), left.exact, left.start).cmp(&(
                key(&bytes, right),
                right.exact,
                right.start,
            ))
        });
        entries.dedup_by(|later, first| {
            let duplicate = later.exact == first.exact && key(&bytes, later) == key(&bytes, first);
            if duplicate && actions[usize::from(later.action)] == RouteAction::Reject {
                first.action = later.action;
            }
            duplicate
        });
        bytes.shrink_to_fit();
        entries.shrink_to_fit();
        actions.shrink_to_fit();
        DomainRuleSet {
            bytes,
            entries,
            actions,
        }
    }
}

impl DomainRuleSet {
    /// Default cap on the size of a rule file.
    pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;

    pub fn builder() -> DomainRuleSetBuilder {
        DomainRuleSetBuilder::default()
    }

    /// Parses a rule file whose patterns all map to `action`.
    pub fn parse_text(
        input: &str,
        max_bytes: usize,
        action: &RouteAction,
    ) -> Result<Self, RoutingError> {
        let mut builder = Self::builder();
        builder.add_text(input, max_bytes, action)?;
        Ok(builder.build())
    }

    /// The action for `domain`, or `None` when no rule matches.
    ///
    /// A matching [`RouteAction::Reject`] rule always wins, however general it is.
    /// Otherwise the most specific rule does, and an exact rule beats a suffix rule for
    /// the same name.
    pub fn lookup(&self, domain: &DomainName) -> Option<&RouteAction> {
        if self.entries.is_empty() {
            return None;
        }
        let mut buffer = [0_u8; MAX_DOMAIN_BYTES];
        let name = reverse_labels(domain, &mut buffer);
        let mut best = self.find(name, true);
        let mut end = name.len();
        loop {
            if best == Some(&RouteAction::Reject) {
                return best;
            }
            match self.find(&name[..end], false) {
                Some(RouteAction::Reject) => return Some(&RouteAction::Reject),
                found => best = best.or(found),
            }
            match name[..end].iter().rposition(|byte| *byte == b'.') {
                Some(dot) => end = dot,
                None => return best,
            }
        }
    }

    fn find(&self, name: &[u8], exact: bool) -> Option<&RouteAction> {
        self.entries
            .binary_search_by(|entry| (key(&self.bytes, entry), entry.exact).cmp(&(name, exact)))
            .ok()
            .map(|index| &self.actions[usize::from(self.entries[index].action)])
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Memory held by the rule set, including the struct itself.
    pub fn approx_bytes(&self) -> usize {
        size_of::<Self>()
            + self.bytes.capacity()
            + self.entries.capacity() * size_of::<Entry>()
            + self.actions.capacity() * size_of::<RouteAction>()
    }
}

fn key<'a>(bytes: &'a [u8], entry: &Entry) -> &'a [u8] {
    let start = entry.start as usize;
    &bytes[start..start + usize::from(entry.len)]
}

/// Writes the labels of `name` in reverse order, still separated by dots.
fn reverse_labels<'a>(name: &DomainName, buffer: &'a mut [u8; MAX_DOMAIN_BYTES]) -> &'a [u8] {
    let name = name.as_str();
    let mut at = 0;
    for label in name.rsplit('.') {
        if at > 0 {
            buffer[at] = b'.';
            at += 1;
        }
        buffer[at..at + label.len()].copy_from_slice(label.as_bytes());
        at += label.len();
    }
    &buffer[..at]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    fn group(name: &str) -> RouteAction {
        RouteAction::Group(name.to_owned())
    }

    fn set(rules: &[(&str, RouteAction)]) -> DomainRuleSet {
        let mut builder = DomainRuleSet::builder();
        for (pattern, action) in rules {
            builder.add(pattern, action).unwrap();
        }
        builder.build()
    }

    #[test]
    fn suffix_rules_respect_label_boundaries() {
        let rules = set(&[("example.com", RouteAction::Direct)]);
        for matching in ["example.com", "sub.example.com", "a.b.example.com"] {
            assert_eq!(
                rules.lookup(&name(matching)),
                Some(&RouteAction::Direct),
                "{matching}"
            );
        }
        for other in [
            "notexample.com",
            "example.com.evil.net",
            "example.co",
            "example.community",
            "com",
            "xample.com",
        ] {
            assert_eq!(rules.lookup(&name(other)), None, "{other}");
        }
    }

    #[test]
    fn exact_rules_match_only_the_name() {
        let rules = set(&[("full:example.com", RouteAction::Direct)]);
        assert_eq!(
            rules.lookup(&name("example.com")),
            Some(&RouteAction::Direct)
        );
        assert_eq!(rules.lookup(&name("www.example.com")), None);
        assert_eq!(rules.lookup(&name("notexample.com")), None);
    }

    #[test]
    fn the_most_specific_rule_wins() {
        let rules = set(&[
            ("com", group("a")),
            ("example.com", group("b")),
            ("full:example.com", group("c")),
            ("www.example.com", RouteAction::Direct),
        ]);
        assert_eq!(rules.lookup(&name("other.com")), Some(&group("a")));
        assert_eq!(rules.lookup(&name("x.example.com")), Some(&group("b")));
        assert_eq!(rules.lookup(&name("example.com")), Some(&group("c")));
        assert_eq!(
            rules.lookup(&name("cdn.www.example.com")),
            Some(&RouteAction::Direct)
        );
    }

    #[test]
    fn reject_beats_more_specific_rules() {
        let rules = set(&[
            ("example.com", RouteAction::Reject),
            ("full:www.example.com", RouteAction::Direct),
            ("mail.example.com", group("us")),
        ]);
        for rejected in ["example.com", "www.example.com", "mail.example.com"] {
            assert_eq!(
                rules.lookup(&name(rejected)),
                Some(&RouteAction::Reject),
                "{rejected}"
            );
        }
    }

    #[test]
    fn duplicates_keep_the_first_action_unless_rejected() {
        let rules = set(&[
            ("a.example", RouteAction::Direct),
            ("A.Example.", group("us")),
            ("b.example", RouteAction::Direct),
            ("b.example", RouteAction::Reject),
            ("b.example", group("us")),
        ]);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules.lookup(&name("a.example")), Some(&RouteAction::Direct));
        assert_eq!(rules.lookup(&name("b.example")), Some(&RouteAction::Reject));
    }

    #[test]
    fn normalizes_case_and_the_root_dot() {
        let rules = set(&[("WWW.Example.COM.", RouteAction::Direct)]);
        assert_eq!(
            rules.lookup(&name("www.EXAMPLE.com")),
            Some(&RouteAction::Direct)
        );
    }

    #[test]
    fn parses_rule_files_strictly() {
        let text = "# list\nexample.com\n\nfull:one.test # inline\r\n";
        let rules = DomainRuleSet::parse_text(text, 1024, &RouteAction::Direct).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules.lookup(&name("a.one.test")), None);

        for bad in [
            "exa mple.com",
            "*.example.com",
            ".example.com",
            "regexp:foo",
            "full:",
            "1.2.3.4",
            "<html>",
        ] {
            let error =
                DomainRuleSet::parse_text(&format!("ok.test\n{bad}"), 1024, &RouteAction::Direct)
                    .unwrap_err();
            assert!(error.to_string().starts_with("line 2: "), "{bad}: {error}");
        }
        assert_eq!(
            DomainRuleSet::parse_text("example.com", 5, &RouteAction::Direct).unwrap_err(),
            RoutingError::TooLarge { max_bytes: 5 }
        );
    }

    #[test]
    fn large_sets_stay_compact() {
        let text: String = (0..20_000)
            .map(|index| format!("host{index}.example{}.com\n", index % 97))
            .collect();
        let rules =
            DomainRuleSet::parse_text(&text, 4 * 1024 * 1024, &RouteAction::Direct).unwrap();
        assert_eq!(rules.len(), 20_000);
        assert_eq!(size_of::<Entry>(), 8);
        // The names themselves plus 8 bytes each.
        assert!(rules.approx_bytes() <= text.len() + 8 * 20_000 + 256);
        for index in [0, 1, 9_999, 19_999] {
            let host = format!("cdn.host{index}.example{}.com", index % 97);
            assert_eq!(rules.lookup(&name(&host)), Some(&RouteAction::Direct));
        }
        assert_eq!(rules.lookup(&name("host20000.example1.com")), None);
    }

    /// What [`DomainRuleSet::lookup`] promises, written as a scan over the rules.
    fn linear_lookup<'a>(
        rules: &'a [(String, bool, RouteAction)],
        query: &str,
    ) -> Option<&'a RouteAction> {
        let matching = rules.iter().filter(|(pattern, exact, _)| {
            query == pattern
                || (!exact
                    && query
                        .strip_suffix(pattern.as_str())
                        .is_some_and(|rest| rest.ends_with('.')))
        });
        let mut best: Option<&(String, bool, RouteAction)> = None;
        for rule in matching {
            if rule.2 == RouteAction::Reject {
                return Some(&rule.2);
            }
            // Longer is more specific, then exact; a later equal rule changes nothing.
            if best.is_none_or(|best| (rule.0.len(), rule.1) > (best.0.len(), best.1)) {
                best = Some(rule);
            }
        }
        best.map(|rule| &rule.2)
    }

    #[test]
    fn agrees_with_a_linear_reference() {
        // Few labels, so that names nest and repeat. Some are punycode.
        const LABELS: [&str; 8] = [
            "a",
            "b",
            "ab",
            "com",
            "xn--fiqs8s",
            "xn--bcher-kva",
            "xn--p1ai",
            "c_d-e",
        ];
        let mut state = 0x2545_f491_u32;
        let mut random = move |bound: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % bound
        };
        let actions = [
            RouteAction::Reject,
            RouteAction::Direct,
            group("us"),
            group("jp"),
        ];
        // The same name as it may be written: any case, with or without the root dot.
        let spelled = |name: &str, random: &mut dyn FnMut(usize) -> usize| {
            let mut spelled: String = name
                .chars()
                .map(|c| match random(4) {
                    0 => c.to_ascii_uppercase(),
                    _ => c,
                })
                .collect();
            if random(4) == 0 {
                spelled.push('.');
            }
            spelled
        };
        // Matches, misses, and rejections.
        let mut seen = [0_usize; 3];
        for round in 0..200 {
            let mut builder = DomainRuleSet::builder();
            let mut rules: Vec<(String, bool, RouteAction)> = Vec::new();
            for _ in 0..1 + random(40) {
                let labels: Vec<_> = (0..1 + random(3)).map(|_| LABELS[random(8)]).collect();
                let name = labels.join(".");
                let exact = random(3) == 0;
                // Rejections are rarer, so that they do not hide every other rule.
                let action = match random(10) {
                    0 => &actions[0],
                    other => &actions[1 + other % 3],
                };
                let prefix = if exact { EXACT_PREFIX } else { "" };
                let pattern = format!("{prefix}{}", spelled(&name, &mut random));
                builder.add(&pattern, action).unwrap();
                rules.push((name, exact, action.clone()));
            }
            let set = builder.build();
            for _ in 0..200 {
                let labels: Vec<_> = (0..1 + random(5)).map(|_| LABELS[random(8)]).collect();
                let query = labels.join(".");
                let expected = linear_lookup(&rules, &query);
                let written = spelled(&query, &mut random);
                assert_eq!(
                    set.lookup(&name(&written)),
                    expected,
                    "round {round}, {written}, rules {rules:?}"
                );
                seen[match expected {
                    Some(RouteAction::Reject) => 2,
                    Some(_) => 0,
                    None => 1,
                }] += 1;
            }
        }
        assert!(seen.iter().all(|count| *count > 1000), "{seen:?}");
    }

    #[test]
    fn handles_the_longest_names() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), MAX_DOMAIN_BYTES);
        let rules = set(&[(&longest, RouteAction::Direct)]);
        assert_eq!(rules.lookup(&name(&longest)), Some(&RouteAction::Direct));
    }
}
