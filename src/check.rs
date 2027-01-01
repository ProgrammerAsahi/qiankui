//! Pre-flight checks for `qiankui check`.
//!
//! A check does everything a start does before it binds a socket, and reports all it finds
//! instead of stopping at the first problem. Whatever would keep the client from starting is an
//! error. So is a field that a start would silently ignore, because it is most likely
//! misspelled. Nothing is written, no listener is opened, and no command is run.

use std::{
    fmt::{self, Write as _},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context;

use crate::{
    TransportError,
    config::{Overrides, ResolvedConfig, TokenSource, unknown_fields},
    routing::RoutingTable,
    socket,
    transport::{Carrier, OpenContext},
};

/// Shorter strings are no valid tokens, and replacing them would garble messages.
const MIN_REDACTED_BYTES: usize = 4;

#[derive(Clone, Debug, Default)]
pub struct CheckOptions {
    /// The same overrides that a start would use.
    pub overrides: Overrides,
    /// Probe every relay, for at most this long each. `None` stays offline.
    pub probe_timeout: Option<Duration>,
}

/// The result of probing one relay.
#[derive(Clone, Debug)]
pub struct ProbeReport {
    /// `h2-ping`: the relay echoed an authenticated `PING`. `h1-auth`: the relay did not
    /// reject the credential.
    pub method: &'static str,
    /// The time of one round trip on an established connection.
    pub result: Result<Duration, String>,
}

/// The size of the routing table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingStats {
    pub direct_cidr_ranges: usize,
    pub domain_rules: usize,
    pub source_rules: usize,
    pub approx_bytes: usize,
}

impl RoutingStats {
    fn new(table: &RoutingTable) -> Self {
        Self {
            direct_cidr_ranges: table.direct_cidrs().len(),
            domain_rules: table.domains().len(),
            source_rules: table.source_rules().len(),
            approx_bytes: table.approx_bytes(),
        }
    }
}

/// What a check found. No output contains a token.
#[derive(Clone, Debug)]
pub struct CheckReport {
    path: PathBuf,
    /// `None` when the configuration could not be loaded.
    config: Option<ResolvedConfig>,
    /// `host:port` of each relay in `config`. `None` for an unusable endpoint, which is not
    /// shown because it may contain a password.
    endpoints: Vec<Option<String>>,
    /// One entry for each relay in `config`; `None` for relays that were not probed.
    probes: Vec<Option<ProbeReport>>,
    /// `None` when the configuration does not route, or when its rules are broken.
    routing: Option<RoutingStats>,
    /// SHA-256 hex digest of the validated rule files, or `None` when none are configured.
    rules_digest: Option<String>,
    errors: Vec<String>,
    warnings: Vec<String>,
}

/// Checks the configuration at `path`.
pub async fn check(path: &Path, options: &CheckOptions) -> CheckReport {
    let mut report = CheckReport {
        path: path.to_owned(),
        config: None,
        endpoints: Vec::new(),
        probes: Vec::new(),
        routing: None,
        rules_digest: None,
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let mut secrets = Vec::from_iter(options.overrides.token.clone());
    match fs::read_to_string(path) {
        Ok(contents) => {
            secrets.extend(inline_tokens(&contents));
            // A syntax error is reported by loading the text.
            report
                .errors
                .extend(unknown_fields(&contents).unwrap_or_default());
            match ResolvedConfig::from_toml_str(&contents, path.parent(), &options.overrides) {
                Ok(config) => report.examine(config, options.probe_timeout).await,
                Err(error) => report.errors.push(format!("{error:#}")),
            }
        }
        Err(error) => report
            .errors
            .push(format!("could not read config: {error}")),
    }
    let tokens = report.config.iter().flat_map(|config| &config.relays);
    secrets.extend(tokens.map(|relay| relay.token.expose().to_owned()));
    report.redact(&secrets);
    report
}

/// Every `token` in a configuration, valid or not.
fn inline_tokens(contents: &str) -> Vec<String> {
    let root: toml::Table = toml::from_str(contents).unwrap_or_default();
    let relays = root.get("relays").and_then(toml::Value::as_array);
    relays
        .into_iter()
        .flatten()
        .filter_map(|relay| relay.get("token"))
        .chain(root.get("token"))
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// Verifies the TLS identity and the credential of a relay, and measures one round trip.
///
/// - `h2-ping`: an `h2-stream` relay echoed an authenticated `PING`. The first one also
///   sets up the session, so the second one is measured.
/// - `h1-auth`: an `h1-connect` relay did not reject the credential; see
///   [`HttpConnectTransport::verify_credential`](crate::transport::HttpConnectTransport::verify_credential).
async fn probe(carrier: Carrier, timeout: Duration) -> ProbeReport {
    let ctx = OpenContext::with_timeout(timeout);
    match carrier {
        Carrier::H1Connect(transport) => ProbeReport {
            method: "h1-auth",
            result: transport
                .verify_credential(&ctx)
                .await
                .map_err(|error| error.to_string()),
        },
        Carrier::H2Stream(transport) => {
            let result = match transport.ping(&ctx).await {
                Ok(_) => transport.ping(&ctx).await,
                Err(error) => Err(error),
            };
            ProbeReport {
                method: "h2-ping",
                result: result.map_err(|error| match error {
                    // Relays do not tell strangers that they are relays.
                    TransportError::UnexpectedResponse { status: 404 } => {
                        format!("{error}; the token, path, or auth_header is probably wrong")
                    }
                    error => error.to_string(),
                }),
            }
        }
    }
}

/// Whether a listener can be opened for `listen`, as far as its form is concerned.
fn is_host_and_port(listen: &str) -> bool {
    listen
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
}

impl CheckReport {
    /// Whether the client can start with this configuration, and every probe succeeded.
    pub fn is_ok(&self) -> bool {
        self.failures() == 0
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn failures(&self) -> usize {
        let probes = self.probes.iter().flatten();
        self.errors.len() + probes.filter(|probe| probe.result.is_err()).count()
    }

    async fn examine(&mut self, config: ResolvedConfig, probe_timeout: Option<Duration>) {
        for inbound in &config.inbounds {
            if !is_host_and_port(&inbound.listen) {
                self.errors.push(format!(
                    "inbound {}: listen address {} is not of the form host:port",
                    inbound.name, inbound.listen
                ));
            }
        }
        if let Some(dns) = &config.dns
            && !is_host_and_port(&dns.listen)
        {
            self.errors.push(format!(
                "[dns]: listen address {} is not of the form host:port",
                dns.listen
            ));
        }
        if config.uses_routing() {
            match config.build_router_with_digest() {
                Ok((router, digest)) => {
                    let table = router.snapshot();
                    self.routing = Some(RoutingStats::new(&table));
                    self.rules_digest = digest;
                    if let Err(error) = config.check_direct_cidrs(&table) {
                        self.warnings.push(format!(
                            "{error:#}; this is expected only if the list is for another region"
                        ));
                    }
                }
                Err(error) => self.errors.push(format!("{error:#}")),
            }
        }

        for group in config.domain_groups_without_dns() {
            self.warnings.push(format!(
                "group {group} has no relay with transport = \"h2-stream\". Names \
                 that domain rules send to it receive SERVFAIL"
            ));
        }

        // These depend on the machine and the user, which may not be the ones that will run
        // the client.
        if config.has_transparent_inbound() && !cfg!(target_os = "linux") {
            self.warnings
                .push("redirect and tproxy inbounds only work on Linux".to_owned());
        }
        if let Err(error) = socket::check_mark(config.outbound_mark()) {
            self.warnings.push(format!(
                "outbound_mark cannot be set here (CAP_NET_ADMIN is required on Linux): {error}"
            ));
        }

        let mut probes = Vec::new();
        for relay in &config.relays {
            if relay.insecure {
                self.warnings.push(format!(
                    "relay {}: TLS certificate verification is disabled",
                    relay.name
                ));
            }
            let carrier = relay
                .build_carrier()
                .with_context(|| format!("relay {}", relay.name));
            match carrier {
                Ok(carrier) => {
                    self.endpoints.push(Some(carrier.endpoint()));
                    probes.push(probe_timeout.map(|limit| tokio::spawn(probe(carrier, limit))));
                }
                Err(error) => {
                    self.errors.push(format!("{error:#}"));
                    self.endpoints.push(None);
                    probes.push(None);
                }
            }
        }
        for task in probes {
            self.probes.push(match task {
                Some(task) => Some(task.await.expect("probes do not panic")),
                None => None,
            });
        }
        self.config = Some(config);
    }

    /// Removes tokens and control characters from every message, wherever it came from.
    fn redact(&mut self, secrets: &[String]) {
        // Longest first: replacing a token that is part of another one first would leave
        // the rest of the longer one behind.
        let mut secrets: Vec<&str> = secrets
            .iter()
            .map(String::as_str)
            .filter(|secret| secret.len() >= MIN_REDACTED_BYTES)
            .collect();
        secrets.sort_unstable_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        secrets.dedup();
        let probes = self.probes.iter_mut().flatten();
        let messages = probes.filter_map(|probe| probe.result.as_mut().err());
        for message in messages.chain(&mut self.errors).chain(&mut self.warnings) {
            for secret in &secrets {
                *message = message.replace(secret, "[redacted]");
            }
            *message = message.replace(char::is_control, " ");
        }
    }

    /// A report for people.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Config: {}", self.path.display());
        if let Some(config) = &self.config {
            self.render_config(config, &mut out);
        }
        for (title, messages) in [("Warnings", &self.warnings), ("Errors", &self.errors)] {
            if !messages.is_empty() {
                let _ = writeln!(out, "{title}:");
                for message in messages {
                    let _ = writeln!(out, "  - {message}");
                }
            }
        }
        let _ = match self.failures() {
            0 => writeln!(out, "Result: OK"),
            1 => writeln!(out, "Result: FAILED (1 problem)"),
            count => writeln!(out, "Result: FAILED ({count} problems)"),
        };
        out
    }

    fn render_config(&self, config: &ResolvedConfig, out: &mut String) {
        let _ = writeln!(out, "Relays ({}):", config.relays.len());
        for ((relay, endpoint), probe) in
            config.relays.iter().zip(&self.endpoints).zip(&self.probes)
        {
            let token = match &relay.token_source {
                TokenSource::Inline => "token in config".to_owned(),
                TokenSource::File(path) => format!("token from {}", path.display()),
                TokenSource::Override => "token from command line or environment".to_owned(),
            };
            let _ = writeln!(
                out,
                "  {}: {} {}, {token}",
                relay.name,
                relay.transport,
                endpoint.as_deref().unwrap_or("(invalid endpoint)")
            );
            if let Some(ProbeReport { method, result }) = probe {
                let _ = match result {
                    Ok(latency) => {
                        writeln!(out, "    Probe: OK {}ms ({method})", whole_millis(*latency))
                    }
                    Err(error) => writeln!(out, "    Probe: FAIL {error} ({method})"),
                };
            }
        }
        let _ = writeln!(out, "Groups ({}):", config.groups.len());
        for group in &config.groups {
            let _ = writeln!(
                out,
                "  {}: {} (on_failure = {})",
                group.name,
                group.members.join(", "),
                group.on_failure.as_str()
            );
        }
        let _ = writeln!(out, "Inbounds ({}):", config.inbounds.len());
        for inbound in &config.inbounds {
            let _ = writeln!(
                out,
                "  {}: {} {} -> group {}",
                inbound.name, inbound.kind, inbound.listen, inbound.group
            );
        }
        let _ = match &config.dns {
            Some(dns) => writeln!(out, "DNS: {} -> group {}", dns.listen, dns.relay_group),
            None => writeln!(out, "DNS: not configured"),
        };
        let _ = match &self.routing {
            Some(stats) => writeln!(
                out,
                "Routing table: {} direct CIDR ranges, {} domain rules, {} source rules, {}",
                stats.direct_cidr_ranges,
                stats.domain_rules,
                stats.source_rules,
                format_bytes(stats.approx_bytes)
            ),
            None if config.uses_routing() => writeln!(out, "Routing table: invalid"),
            None => writeln!(out, "Routing table: not used"),
        };
        if let Some(digest) = &self.rules_digest {
            let _ = writeln!(out, "Rules digest: {digest}");
        }
    }

    /// The same report as one JSON object, followed by a line break.
    pub fn to_json(&self) -> String {
        let config = self.config.as_ref();
        let relays = config
            .iter()
            .flat_map(|config| &config.relays)
            .zip(&self.endpoints)
            .zip(&self.probes)
            .map(|((relay, endpoint), probe)| {
                Json::Object(vec![
                    ("name", Json::string(&relay.name)),
                    ("region", Json::optional(relay.region.as_ref())),
                    ("transport", Json::string(relay.transport)),
                    ("endpoint", Json::optional(endpoint.as_ref())),
                    ("probe", probe.as_ref().map_or(Json::Null, probe_json)),
                ])
            });
        let groups = config
            .iter()
            .flat_map(|config| &config.groups)
            .map(|group| {
                Json::Object(vec![
                    ("name", Json::string(&group.name)),
                    ("members", Json::strings(&group.members)),
                    ("on_failure", Json::string(group.on_failure.as_str())),
                ])
            });
        let inbounds = config
            .iter()
            .flat_map(|config| &config.inbounds)
            .map(|inbound| {
                Json::Object(vec![
                    ("name", Json::string(&inbound.name)),
                    ("kind", Json::string(inbound.kind)),
                    ("listen", Json::string(&inbound.listen)),
                    ("group", Json::string(&inbound.group)),
                ])
            });
        let dns = config.and_then(|config| config.dns.as_ref());
        let report = Json::Object(vec![
            ("ok", Json::Bool(self.is_ok())),
            ("config", Json::string(self.path.display())),
            ("errors", Json::strings(&self.errors)),
            ("warnings", Json::strings(&self.warnings)),
            ("relays", Json::Array(relays.collect())),
            ("groups", Json::Array(groups.collect())),
            ("inbounds", Json::Array(inbounds.collect())),
            (
                "dns",
                dns.map_or(Json::Null, |dns| {
                    Json::Object(vec![
                        ("listen", Json::string(&dns.listen)),
                        ("relay_group", Json::string(&dns.relay_group)),
                    ])
                }),
            ),
            (
                "routing",
                self.routing.map_or(Json::Null, |stats| {
                    Json::Object(vec![
                        ("direct_cidr_ranges", Json::count(stats.direct_cidr_ranges)),
                        ("domain_rules", Json::count(stats.domain_rules)),
                        ("source_rules", Json::count(stats.source_rules)),
                        ("approx_bytes", Json::count(stats.approx_bytes)),
                        ("rules_digest", Json::optional(self.rules_digest.as_ref())),
                    ])
                }),
            ),
        ]);
        format!("{report}\n")
    }
}

fn probe_json(probe: &ProbeReport) -> Json {
    let (latency, error) = match &probe.result {
        Ok(latency) => (Json::Number(whole_millis(*latency)), Json::Null),
        Err(error) => (Json::Null, Json::string(error)),
    };
    Json::Object(vec![
        ("ok", Json::Bool(probe.result.is_ok())),
        ("method", Json::string(probe.method)),
        ("latency_ms", latency),
        ("error", error),
    ])
}

/// Milliseconds, rounded up so that a fast relay does not seem to take no time.
fn whole_millis(duration: Duration) -> u128 {
    duration.as_micros().div_ceil(1000)
}

fn format_bytes(bytes: usize) -> String {
    let kib = bytes as f64 / 1024.0;
    if kib < 1024.0 {
        format!("{kib:.2} KiB")
    } else {
        format!("{:.2} MiB", kib / 1024.0)
    }
}

/// Just enough JSON for the report: router builds have no JSON library.
enum Json {
    Null,
    Bool(bool),
    Number(u128),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    fn string(value: impl fmt::Display) -> Self {
        Self::String(value.to_string())
    }

    fn optional(value: Option<&String>) -> Self {
        value.map_or(Self::Null, Self::string)
    }

    fn strings(values: &[String]) -> Self {
        Self::Array(values.iter().map(Self::string).collect())
    }

    fn count(value: usize) -> Self {
        Self::Number(value as u128)
    }
}

fn write_json_string(formatter: &mut fmt::Formatter<'_>, value: &str) -> fmt::Result {
    formatter.write_char('"')?;
    for character in value.chars() {
        match character {
            '"' | '\\' => write!(formatter, "\\{character}")?,
            character if character.is_control() => {
                write!(formatter, "\\u{:04x}", u32::from(character))?;
            }
            character => formatter.write_char(character)?,
        }
    }
    formatter.write_char('"')
}

impl fmt::Display for Json {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => formatter.write_str("null"),
            Self::Bool(value) => write!(formatter, "{value}"),
            Self::Number(value) => write!(formatter, "{value}"),
            Self::String(value) => write_json_string(formatter, value),
            Self::Array(values) => {
                formatter.write_char('[')?;
                for (index, value) in values.iter().enumerate() {
                    let separator = if index == 0 { "" } else { "," };
                    write!(formatter, "{separator}{value}")?;
                }
                formatter.write_char(']')
            }
            Self::Object(fields) => {
                formatter.write_char('{')?;
                for (index, (name, value)) in fields.iter().enumerate() {
                    formatter.write_str(if index == 0 { "" } else { "," })?;
                    write_json_string(formatter, name)?;
                    write!(formatter, ":{value}")?;
                }
                formatter.write_char('}')
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "a-check-test-token-0123456789";

    async fn check_text(contents: &str) -> CheckReport {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        fs::write(&path, contents).unwrap();
        check(&path, &CheckOptions::default()).await
    }

    #[test]
    fn json_is_escaped() {
        let value = Json::Object(vec![
            ("text", Json::string("a\"b\\c\n\u{7f}é")),
            ("none", Json::Null),
            ("list", Json::Array(vec![Json::Bool(true), Json::count(7)])),
        ]);
        assert_eq!(
            value.to_string(),
            r#"{"text":"a\"b\\c\u000a\u007fé","none":null,"list":[true,7]}"#
        );
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(format_bytes(512), "0.50 KiB");
        assert_eq!(format_bytes(1_667_236), "1.59 MiB");
        assert_eq!(whole_millis(Duration::from_micros(1)), 1);
        assert_eq!(whole_millis(Duration::from_millis(43)), 43);
    }

    #[test]
    fn listen_addresses_need_a_host_and_a_port() {
        for listen in ["127.0.0.1:0", "[::]:5354", "localhost:1080"] {
            assert!(is_host_and_port(listen), "{listen}");
        }
        for listen in ["127.0.0.1", ":1080", "7892", "127.0.0.1:70000"] {
            assert!(!is_host_and_port(listen), "{listen}");
        }
    }

    /// Every message that quotes the configuration must still hide a token in a wrong place.
    #[tokio::test]
    async fn misplaced_secrets_are_never_shown() {
        for (field, expected) in [
            (
                format!("transport = \"h2-stream\"\nauth_header = \"Bearer {TOKEN}\""),
                "is not usable",
            ),
            (
                format!("static_addrs = []\n[[groups]]\nname = \"g\"\nmembers = [\"{TOKEN}\"]"),
                "references unknown relay",
            ),
        ] {
            let report = check_text(&format!(
                "[[relays]]\nname = \"r\"\nendpoint = \"https://192.0.2.1\"\n\
                 token = \"{TOKEN}\"\n{field}\n"
            ))
            .await;
            for text in [report.render(), report.to_json()] {
                assert!(text.contains(expected), "{text}");
                assert!(text.contains("[redacted]"), "{text}");
                assert!(!text.contains(TOKEN), "{text}");
            }
        }
    }

    // U20
    #[tokio::test]
    async fn overlapping_tokens_leave_no_suffix_behind() {
        let longer = format!("{TOKEN}-us-region");
        for (first, second) in [(TOKEN, longer.as_str()), (longer.as_str(), TOKEN)] {
            let report = check_text(&format!(
                "[[relays]]\nname = \"a\"\nendpoint = \"https://192.0.2.1\"\ntoken = \"{first}\"\n\
                 [[relays]]\nname = \"b\"\nendpoint = \"https://192.0.2.2\"\ntoken = \"{second}\"\n\
                 [[groups]]\nname = \"g\"\nmembers = [\"{longer}\"]\n"
            ))
            .await;
            for text in [report.render(), report.to_json()] {
                assert!(text.contains("references unknown relay"), "{text}");
                assert!(text.contains("[redacted]"), "{text}");
                assert!(!text.contains("us-region"), "{text}");
                assert!(!text.contains(TOKEN), "{text}");
            }
        }
    }

    #[tokio::test]
    async fn unusable_endpoints_are_reported_but_not_shown() {
        let report = check_text(&format!(
            "relay = \"https://user:hunter2@relay.example\"\ntoken = \"{TOKEN}\"\n"
        ))
        .await;
        assert_eq!(report.errors().len(), 1);
        assert!(report.errors()[0].contains("must not contain credentials"));
        for text in [report.render(), report.to_json()] {
            assert!(!text.contains("hunter2"), "{text}");
        }
    }

    #[tokio::test]
    async fn every_problem_is_listed() {
        let report = check_text(&format!(
            "relay = \"http://relay.example\"\ntoken = \"{TOKEN}\"\nlisten = \"1080\"\n\
             conect_timeout_ms = 5\n"
        ))
        .await;
        let [unknown, listen, relay] = report.errors() else {
            panic!("{:?}", report.errors());
        };
        assert!(unknown.contains("line 4: unknown field `conect_timeout_ms`"));
        assert!(listen.contains("host:port"));
        assert!(relay.contains("must use https"));
        assert!(report.render().ends_with("Result: FAILED (3 problems)\n"));
    }

    #[tokio::test]
    async fn check_reports_rules_digest_when_rule_files_exist() {
        let directory = tempfile::tempdir().unwrap();
        let cidrs = directory.path().join("direct-cidrs.txt");
        fs::write(&cidrs, "114.114.114.114/32\n223.5.5.5/32\n").unwrap();
        let path = directory.path().join("config.toml");
        fs::write(
            &path,
            format!(
                "[[relays]]\nname = \"r\"\nendpoint = \"https://192.0.2.1\"\ntoken = \"{TOKEN}\"\n\
                 [[groups]]\nname = \"g\"\nmembers = [\"r\"]\n\
                 [[inbounds]]\nname = \"lan\"\nkind = \"socks5\"\nlisten = \"127.0.0.1:1080\"\ngroup = \"g\"\n\
                 [routing]\ndirect_cidr_file = \"{}\"\n",
                cidrs.display()
            ),
        )
        .unwrap();
        let report = check(&path, &CheckOptions::default()).await;
        assert!(report.is_ok(), "{:?}", report.errors());
        let digest = report.rules_digest.as_deref().expect("rules digest");
        assert_eq!(digest.len(), 64);
        assert!(report.render().contains(&format!("Rules digest: {digest}")));
        assert!(
            report
                .to_json()
                .contains(&format!("\"rules_digest\":\"{digest}\""))
        );
    }
}
