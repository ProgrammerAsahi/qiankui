use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use serde::{Deserialize, Deserializer, Serialize, de, forward_to_deserialize_any};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use toml::de::{DeTable, DeValue};
use url::{Host, Url};

use crate::{
    DomainName,
    auth::Token,
    bootstrap::{BootstrapOptions, BootstrapResolver},
    dns::{self, DnsOptions},
    error::TransportError,
    health,
    limits::{ClientLimits, MAX_INBOUND_CONNECTIONS},
    routing::{
        CidrTable, DomainRuleSet, DomainRuleSetBuilder, IpCidr, RouteAction, Router, RoutingTable,
        SourceRule, read_rule_file,
    },
    selector::{GroupFailurePolicy, RelayGroup, SelectorPolicy},
    sniff::DEFAULT_SNIFF_TIMEOUT,
    transport::{
        self, CaMode, Carrier, DEFAULT_AUTH_HEADER, DEFAULT_CONNECTION_WINDOW, DEFAULT_PATH,
        DEFAULT_STREAM_WINDOW, H2StreamOptions, H2StreamTransport, HttpConnectOptions,
        HttpConnectTransport, required_connection_window,
    },
};

pub use crate::inbound::InboundKind;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
const MAX_CONNECT_TIMEOUT_MS: u64 = 300_000;
const MAX_SNIFF_TIMEOUT_MS: u64 = 10_000;
/// How often relay host names are resolved again to keep relay traffic direct.
const RELAY_ADDRESS_REFRESH: Duration = Duration::from_secs(300);
const RELAY_ADDRESS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DNS_CACHE_ENTRIES: usize = 1_000_000;
const MAX_DNS_CACHE_BYTES: usize = 256 * 1024 * 1024;
const MIN_HEALTH_MS: u64 = 100;
const MAX_HEALTH_INTERVAL_MS: u64 = 60_000;
const MAX_HEALTH_TIMEOUT_MS: u64 = 30_000;
const MAX_HEALTH_THRESHOLD: u32 = 1_000;
/// Well-known public resolvers: two in mainland China, then two elsewhere. A reloaded
/// address list must agree with the running one about them, or it is most likely the wrong
/// file.
const RELOAD_SENTINELS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
    IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];
/// A running list with at least this many entries may not lose more than half of them in
/// one reload.
const RELOAD_SHRINK_FLOOR: usize = 100;
/// Why the DNS server must not listen on loopback next to a transparent inbound.
pub const LOOPBACK_DNS_HINT: &str = "which redirected LAN queries never reach (REDIRECT sends them \
to the address of the LAN interface); with redirect or tproxy inbounds, listen on 0.0.0.0:<port> \
or on the LAN interface address";
/// The newest config schema this build understands, and the one it writes. Unknown fields
/// are ignored on load, so new optional fields do not need a new version; a config with a
/// newer version relies on something this build would get wrong, and is rejected.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

fn check_schema_version(version: u32) -> anyhow::Result<()> {
    if version == 0 {
        bail!("schema_version must be at least 1");
    }
    if version > CURRENT_SCHEMA_VERSION {
        bail!(
            "schema_version {version} is newer than this build of qiankui supports (up to {CURRENT_SCHEMA_VERSION}); upgrade qiankui, or set schema_version = {CURRENT_SCHEMA_VERSION} if the config was written for this version"
        );
    }
    Ok(())
}

/// Local client configuration. Tokens stay on the local machine and must not be committed.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub relay: String,
    pub token: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
}

impl ClientConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("could not read config {}", path.display()))?;
        // The TOML error is not chained: its rendering quotes source lines, which would
        // print the bearer token in `{error:#}` output.
        let mut config: Self = toml::from_str(&contents).map_err(|error| {
            anyhow::anyhow!(
                "could not parse config {}: {}",
                path.display(),
                crate::auth::toml_error_location(&contents, &error)
            )
        })?;
        config.resolve_relative_paths(path);
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, path: &Path, force: bool) -> anyhow::Result<()> {
        self.validate()?;
        if path.exists() && !force {
            bail!(
                "config {} already exists; pass --force to replace it",
                path.display()
            );
        }

        let parent = path
            .parent()
            .context("config path must have a parent directory")?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // Only tighten permissions on a directory this call creates; never chmod an
        // existing (possibly shared) directory.
        let parent_existed = parent.exists();
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create config directory {}", parent.display()))?;
        if !parent_existed {
            secure_directory(parent)?;
        }

        let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
        let serialized = toml::to_string_pretty(self).context("could not serialize config")?;
        let result = (|| -> anyhow::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary).with_context(|| {
                format!("could not create temporary config {}", temporary.display())
            })?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;

            #[cfg(windows)]
            if force && path.exists() {
                fs::remove_file(path)?;
            }
            fs::rename(&temporary, path)
                .with_context(|| format!("could not install config {}", path.display()))?;
            secure_file(path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_schema_version(self.schema_version)?;
        if cfg!(feature = "router") && self.insecure {
            bail!("insecure = true is not supported in router builds");
        }
        if self.relay.trim().is_empty() {
            bail!("relay is required");
        }
        if self.listen.trim().is_empty()
            || self.listen.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            bail!("listen address is invalid");
        }
        Token::parse(self.token.clone())?;
        timeout_from_ms(self.connect_timeout_ms)?;
        if let Some(path) = &self.ca
            && !path.is_file()
        {
            bail!("CA file {} does not exist or is not a file", path.display());
        }
        Ok(())
    }

    fn resolve_relative_paths(&mut self, config_path: &Path) {
        if let Some(path) = &self.ca
            && path.is_relative()
            && let Some(parent) = config_path.parent()
        {
            self.ca = Some(parent.join(path));
        }
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("schema_version", &self.schema_version)
            .field("relay", &self.relay)
            .field("token", &"[REDACTED]")
            .field("listen", &self.listen)
            .field("ca", &self.ca)
            .field("insecure", &self.insecure)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .finish()
    }
}

pub fn default_path() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("QIANKUI_CONFIG")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    let home = std::env::var_os("HOME").context("HOME is not set; pass --config")?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("qiankui")
        .join("config.toml"))
}

/// Name of the relay, group, and inbound synthesized from a legacy flat config.
pub const DEFAULT_NAME: &str = "default";
const MAX_NAME_BYTES: usize = 64;

/// Command-line and environment values layered over a stored config.
#[derive(Clone, Default)]
pub struct Overrides {
    pub relay: Option<String>,
    /// A token supplied explicitly (command line or environment).
    pub token: Option<String>,
    pub listen: Option<String>,
    pub ca: Option<PathBuf>,
    pub insecure: bool,
    pub connect_timeout_ms: Option<u64>,
    /// Serve a single listener for this group instead of the configured inbounds.
    pub group: Option<String>,
}

impl fmt::Debug for Overrides {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Overrides")
            .field("relay", &self.relay)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("listen", &self.listen)
            .field("ca", &self.ca)
            .field("insecure", &self.insecure)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("group", &self.group)
            .finish()
    }
}

impl Overrides {
    fn single_relay_flags(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if self.relay.is_some() {
            flags.push("--relay");
        }
        if self.token.is_some() {
            flags.push("--token/QIANKUI_TOKEN");
        }
        if self.ca.is_some() {
            flags.push("--ca");
        }
        if self.insecure {
            flags.push("--insecure");
        }
        flags
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransportKind {
    #[default]
    #[serde(rename = "h1-connect")]
    H1Connect,
    #[serde(rename = "h2-stream")]
    H2Stream,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::H1Connect => "h1-connect",
            Self::H2Stream => "h2-stream",
        })
    }
}

/// Default HTTP/2 sessions per `h2-stream` relay.
pub const DEFAULT_MAX_CONNECTIONS: usize = 2;
/// Default concurrent streams per `h2-stream` session.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 32;

/// Where a relay's token came from; used for display only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenSource {
    Inline,
    File(PathBuf),
    Override,
}

#[derive(Clone, Debug)]
pub struct RelaySpec {
    pub name: String,
    pub region: Option<String>,
    pub transport: TransportKind,
    pub endpoint: String,
    pub sni: Option<String>,
    pub ca: Option<PathBuf>,
    pub ca_mode: Option<CaMode>,
    pub token: Token,
    pub token_source: TokenSource,
    pub bootstrap_dns: Vec<SocketAddr>,
    pub static_addrs: Vec<SocketAddr>,
    pub connect_timeout: Duration,
    pub insecure: bool,
    /// `h2-stream` request path; defaults to [`DEFAULT_PATH`].
    pub path: Option<String>,
    /// `h2-stream` credential header; defaults to [`DEFAULT_AUTH_HEADER`].
    pub auth_header: Option<String>,
    /// `h2-stream` session pool size; defaults to [`DEFAULT_MAX_CONNECTIONS`].
    pub max_connections: Option<usize>,
    /// `h2-stream` streams per session; defaults to [`DEFAULT_MAX_CONCURRENT_STREAMS`].
    pub max_concurrent_streams: Option<usize>,
    /// `h2-stream` receive window per stream; defaults to [`DEFAULT_STREAM_WINDOW`].
    pub initial_stream_window: Option<u32>,
    /// `h2-stream` receive window per session; defaults to [`DEFAULT_CONNECTION_WINDOW`],
    /// or more if the streams need it.
    pub initial_connection_window: Option<u32>,
    /// Linux `SO_MARK` for connections to this relay and its bootstrap DNS servers.
    pub outbound_mark: Option<u32>,
}

impl RelaySpec {
    /// The names of `h2-stream`-only fields that are set.
    fn h2_fields(&self) -> Vec<&'static str> {
        [
            ("path", self.path.is_some()),
            ("auth_header", self.auth_header.is_some()),
            ("max_connections", self.max_connections.is_some()),
            (
                "max_concurrent_streams",
                self.max_concurrent_streams.is_some(),
            ),
            (
                "initial_stream_window",
                self.initial_stream_window.is_some(),
            ),
            (
                "initial_connection_window",
                self.initial_connection_window.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect()
    }

    /// The `h2-stream` receive windows in effect, per stream and per session.
    fn h2_windows(&self) -> (u32, u32) {
        let stream = self.initial_stream_window.unwrap_or(DEFAULT_STREAM_WINDOW);
        let streams = self
            .max_concurrent_streams
            .unwrap_or(DEFAULT_MAX_CONCURRENT_STREAMS);
        let connection = self
            .initial_connection_window
            .unwrap_or(DEFAULT_CONNECTION_WINDOW)
            .max(required_connection_window(streams, stream));
        (stream, connection)
    }

    fn validate_h2_windows(&self) -> anyhow::Result<()> {
        for (name, value, max) in [
            (
                "initial_stream_window",
                self.initial_stream_window,
                transport::MAX_STREAM_WINDOW,
            ),
            (
                "initial_connection_window",
                self.initial_connection_window,
                transport::MAX_WINDOW,
            ),
        ] {
            if let Some(value) = value
                && !(transport::MIN_WINDOW..=max).contains(&value)
            {
                bail!(
                    "{name} must be between {} and {max} bytes",
                    transport::MIN_WINDOW
                );
            }
        }
        // A smaller window would let a few stalled streams freeze all others.
        let (_, connection) = self.h2_windows();
        if self
            .initial_connection_window
            .is_some_and(|configured| configured < connection)
        {
            bail!(
                "initial_connection_window must be at least {connection} bytes, which is max_concurrent_streams times initial_stream_window"
            );
        }
        Ok(())
    }

    fn build_resolver(&self) -> Result<BootstrapResolver, TransportError> {
        BootstrapResolver::new(BootstrapOptions {
            static_addrs: self.static_addrs.clone(),
            bootstrap_dns: self.bootstrap_dns.clone(),
            outbound_mark: self.outbound_mark,
            ..BootstrapOptions::default()
        })
    }

    /// The relay addresses known without DNS: the static ones, or an IP literal in the
    /// endpoint. Empty when the relay has to be resolved.
    fn fixed_ips(&self) -> Vec<IpAddr> {
        if !self.static_addrs.is_empty() {
            return self.static_addrs.iter().map(SocketAddr::ip).collect();
        }
        let url = Url::parse(&self.endpoint).ok();
        match url.as_ref().and_then(Url::host) {
            Some(Host::Ipv4(ip)) => vec![ip.into()],
            Some(Host::Ipv6(ip)) => vec![ip.into()],
            Some(Host::Domain(_)) | None => Vec::new(),
        }
    }

    pub fn build_carrier(&self) -> Result<Carrier, TransportError> {
        let resolver = self.build_resolver()?;
        let (initial_stream_window, initial_connection_window) = self.h2_windows();
        match self.transport {
            TransportKind::H1Connect => HttpConnectTransport::from_options(HttpConnectOptions {
                endpoint: self.endpoint.clone(),
                token: self.token.clone(),
                ca_path: self.ca.clone(),
                ca_mode: self.ca_mode,
                sni_override: self.sni.clone(),
                insecure: self.insecure,
                connect_timeout: self.connect_timeout,
                resolver: Arc::new(resolver),
                outbound_mark: self.outbound_mark,
            })
            .map(Carrier::H1Connect),
            TransportKind::H2Stream => H2StreamTransport::from_options(H2StreamOptions {
                path: self.path.clone().unwrap_or_else(|| DEFAULT_PATH.to_owned()),
                auth_header: self
                    .auth_header
                    .clone()
                    .unwrap_or_else(|| DEFAULT_AUTH_HEADER.to_owned()),
                ca_path: self.ca.clone(),
                ca_mode: self.ca_mode,
                sni_override: self.sni.clone(),
                insecure: self.insecure,
                connect_timeout: self.connect_timeout,
                resolver: Arc::new(resolver),
                outbound_mark: self.outbound_mark,
                max_connections: self.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
                max_concurrent_streams: self
                    .max_concurrent_streams
                    .unwrap_or(DEFAULT_MAX_CONCURRENT_STREAMS),
                initial_stream_window,
                initial_connection_window,
                ..H2StreamOptions::new(self.endpoint.clone(), self.token.clone())
            })
            .map(Carrier::H2Stream),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupSpec {
    pub name: String,
    pub members: Vec<String>,
    pub on_failure: GroupFailurePolicy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundSpec {
    pub name: String,
    pub kind: InboundKind,
    pub listen: String,
    pub group: String,
    /// How long to wait for a TLS or HTTP host name; `None` disables sniffing. Only for
    /// transparent inbounds.
    pub sniff_timeout: Option<Duration>,
}

impl InboundSpec {
    fn socks5(name: impl Into<String>, listen: String, group: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: InboundKind::Socks5,
            listen,
            group: group.into(),
            sniff_timeout: None,
        }
    }
}

/// What a configured routing rule matches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleMatch {
    Source(IpCidr),
    /// A pattern for [`DomainRuleSetBuilder::add`].
    Domain(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleSpec {
    pub matches: RuleMatch,
    pub action: RouteAction,
}

/// The `[routing]` section.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoutingSpec {
    pub direct_cidr_file: Option<PathBuf>,
    pub direct_domains: Vec<String>,
    pub direct_domain_file: Option<PathBuf>,
    /// Domains sent to the default group of the inbound, even when their address is in
    /// `direct_cidr_file`.
    pub proxy_domains: Vec<String>,
    pub reject_domains: Vec<String>,
    pub rules: Vec<RuleSpec>,
    /// Linux `SO_MARK` for relay, bootstrap DNS, and direct connections.
    pub outbound_mark: Option<u32>,
}

impl RoutingSpec {
    fn resolve(raw: RawRouting, base_dir: Option<&Path>) -> anyhow::Result<Self> {
        let rules = raw
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                resolve_rule(rule).with_context(|| format!("routing rule {}", index + 1))
            })
            .collect::<anyhow::Result<_>>()?;
        let resolve_path = |path: Option<PathBuf>| path.map(|path| relative_to(base_dir, &path));
        Ok(Self {
            direct_cidr_file: resolve_path(raw.direct_cidr_file),
            direct_domains: raw.direct_domains,
            direct_domain_file: resolve_path(raw.direct_domain_file),
            proxy_domains: raw.proxy_domains,
            reject_domains: raw.reject_domains,
            rules,
            outbound_mark: raw.outbound_mark,
        })
    }

    /// The domain rules written in the config itself. Explicit rules come first, so
    /// they win over a list that repeats the same pattern.
    fn inline_domains(&self) -> anyhow::Result<DomainRuleSetBuilder> {
        let mut builder = DomainRuleSet::builder();
        for rule in &self.rules {
            if let RuleMatch::Domain(pattern) = &rule.matches {
                builder.add(pattern, &rule.action)?;
            }
        }
        for (field, patterns, action) in [
            ("reject_domains", &self.reject_domains, RouteAction::Reject),
            (
                "proxy_domains",
                &self.proxy_domains,
                RouteAction::default_group(),
            ),
            ("direct_domains", &self.direct_domains, RouteAction::Direct),
        ] {
            for pattern in patterns {
                builder.add(pattern, &action).context(field)?;
            }
        }
        Ok(builder)
    }

    /// Whether anything can be reloaded without a restart.
    pub fn has_rule_files(&self) -> bool {
        self.direct_cidr_file.is_some() || self.direct_domain_file.is_some()
    }

    fn validate(&self, group_names: &HashSet<&str>) -> anyhow::Result<()> {
        for rule in &self.rules {
            if let RouteAction::Group(group) = &rule.action
                && !group_names.contains(group.as_str())
            {
                bail!("rule action references unknown group {group}");
            }
        }
        if self.outbound_mark == Some(0) {
            bail!("outbound_mark must not be 0");
        }
        self.inline_domains()?;
        for path in [&self.direct_cidr_file, &self.direct_domain_file]
            .into_iter()
            .flatten()
        {
            if !path.is_file() {
                bail!(
                    "rule file {} does not exist or is not a file",
                    path.display()
                );
            }
        }
        Ok(())
    }

    fn load_domains_with_bytes(&self) -> anyhow::Result<(DomainRuleSet, Option<String>)> {
        let mut builder = self.inline_domains()?;
        let mut raw = None;
        if let Some(path) = &self.direct_domain_file {
            let max_bytes = DomainRuleSet::DEFAULT_MAX_BYTES;
            let text = read_rule_file(path, max_bytes)
                .map_err(anyhow::Error::from)
                .and_then(|text| {
                    builder.add_text(&text, max_bytes, &RouteAction::Direct)?;
                    Ok(text)
                })
                .with_context(|| format!("direct_domain_file {}", path.display()))?;
            raw = Some(text);
        }
        Ok((builder.build(), raw))
    }

    fn load_direct_cidrs_with_bytes(&self) -> anyhow::Result<(CidrTable, Option<String>)> {
        let Some(path) = &self.direct_cidr_file else {
            return Ok((CidrTable::default(), None));
        };
        let max_bytes = CidrTable::DEFAULT_MAX_BYTES;
        read_rule_file(path, max_bytes)
            .map_err(anyhow::Error::from)
            .and_then(|text| {
                let table = CidrTable::parse_text(&text, max_bytes)?;
                // A truncated download must not pass as "nothing is domestic".
                table.validate_sentinels(&[], &[], 1)?;
                Ok((table, Some(text)))
            })
            .with_context(|| format!("direct_cidr_file {}", path.display()))
    }
}

/// Computes a deterministic SHA-256 hex digest over the raw rule file contents loaded into
/// a [`RoutingTable`], or `None` when no rule files are configured.
fn compute_rules_digest(domains: Option<&str>, cidrs: Option<&str>) -> Option<String> {
    if domains.is_none() && cidrs.is_none() {
        return None;
    }
    let mut hasher = Sha256::new();
    for (tag, contents) in [(&b"domains\0"[..], domains), (&b"cidrs\0"[..], cidrs)] {
        hasher.update(tag);
        if let Some(text) = contents {
            hasher.update([1u8]);
            hasher.update((text.len() as u64).to_le_bytes());
            hasher.update(text.as_bytes());
        } else {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

/// The `[dns]` section.
#[derive(Clone, Debug)]
pub struct DnsSpec {
    pub listen: String,
    /// The group whose `h2-stream` relays resolve proxied names without an explicit group.
    pub relay_group: String,
    pub options: DnsOptions,
}

impl DnsSpec {
    fn resolve(raw: RawDns, default_group: &str, mark: Option<u32>) -> anyhow::Result<Self> {
        let defaults = DnsOptions::new(raw.domestic_upstreams);
        let local_domains = raw
            .local_domains
            .iter()
            .map(|name| {
                DomainName::parse(name.strip_prefix('.').unwrap_or(name))
                    .with_context(|| format!("local_domains entry {name:?}"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            listen: raw.listen.unwrap_or_else(|| dns::DEFAULT_LISTEN.to_owned()),
            relay_group: raw.relay_group.unwrap_or_else(|| default_group.to_owned()),
            options: DnsOptions {
                local_upstream: raw.local_upstream.unwrap_or(defaults.local_upstream),
                local_domains,
                filter_aaaa_for_proxy: raw
                    .filter_aaaa_for_proxy
                    .unwrap_or(defaults.filter_aaaa_for_proxy),
                filter_https_rr_for_proxy: raw
                    .filter_https_rr_for_proxy
                    .unwrap_or(defaults.filter_https_rr_for_proxy),
                cache_max_entries: raw.cache_max_entries.unwrap_or(defaults.cache_max_entries),
                cache_max_bytes: raw.cache_max_bytes.unwrap_or(defaults.cache_max_bytes),
                outbound_mark: mark,
                ..defaults
            },
        })
    }

    fn validate(&self, config: &ResolvedConfig) -> anyhow::Result<()> {
        validate_listen(&self.listen)?;
        if config.has_transparent_inbound() && is_loopback(&self.listen) {
            bail!(
                "listen address {} is a loopback address, {LOOPBACK_DNS_HINT}",
                self.listen
            );
        }
        let options = &self.options;
        if options.domestic_upstreams.is_empty() {
            bail!("domestic_upstreams must list at least one DNS server");
        }
        let upstreams = || {
            options
                .domestic_upstreams
                .iter()
                .chain([&options.local_upstream])
        };
        if upstreams().any(|upstream| upstream.port() == 0) {
            bail!("DNS servers need a port, such as 192.0.2.1:53");
        }
        if let Ok(listen) = self.listen.parse::<SocketAddr>()
            && let Some(upstream) = upstreams().find(|upstream| {
                upstream.port() == listen.port()
                    && (upstream.ip() == listen.ip()
                        || (listen.ip().is_unspecified() && upstream.ip().is_loopback()))
            })
        {
            bail!("upstream {upstream} is this DNS server itself");
        }
        if let Some(inbound) = config.inbounds.iter().find(|inbound| {
            !is_ephemeral(&self.listen) && inbound.listen.eq_ignore_ascii_case(&self.listen)
        }) {
            bail!(
                "listen address {} is already used by inbound {}",
                self.listen,
                inbound.name
            );
        }
        for (field, value, max) in [
            (
                "cache_max_entries",
                options.cache_max_entries,
                MAX_DNS_CACHE_ENTRIES,
            ),
            (
                "cache_max_bytes",
                options.cache_max_bytes,
                MAX_DNS_CACHE_BYTES,
            ),
        ] {
            if !(1..=max).contains(&value) {
                bail!("{field} must be between 1 and {max}");
            }
        }
        let group = config
            .group(&self.relay_group)
            .with_context(|| format!("relay_group {} is not defined", self.relay_group))?;
        if !config.supports_dns(group) {
            bail!(
                "relay_group {} needs at least one relay with transport = \"h2-stream\"",
                self.relay_group
            );
        }
        Ok(())
    }
}

/// The `[health]` section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthSpec {
    pub interval: Duration,
    pub probe_timeout: Duration,
    pub wan_check_addr: Option<SocketAddr>,
    /// The group whose relays are probed.
    pub relay_group: String,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
    /// Program and arguments run after every round of checks that finds the client
    /// healthy.
    pub heartbeat_command: Option<Vec<String>>,
}

impl HealthSpec {
    fn resolve(raw: RawHealth, default_group: &str) -> Self {
        let millis = |value: Option<u64>, default| value.map_or(default, Duration::from_millis);
        Self {
            interval: millis(raw.interval_ms, health::DEFAULT_INTERVAL),
            probe_timeout: millis(raw.probe_timeout_ms, health::DEFAULT_PROBE_TIMEOUT),
            wan_check_addr: raw.wan_check_addr,
            relay_group: raw.relay_group.unwrap_or_else(|| default_group.to_owned()),
            fail_threshold: raw.fail_threshold.unwrap_or(health::DEFAULT_FAIL_THRESHOLD),
            recover_threshold: raw
                .recover_threshold
                .unwrap_or(health::DEFAULT_RECOVER_THRESHOLD),
            heartbeat_command: raw.heartbeat_command,
        }
    }

    fn validate(&self, group_names: &HashSet<&str>) -> anyhow::Result<()> {
        for (field, value, max) in [
            ("interval_ms", self.interval, MAX_HEALTH_INTERVAL_MS),
            (
                "probe_timeout_ms",
                self.probe_timeout,
                MAX_HEALTH_TIMEOUT_MS,
            ),
        ] {
            if !(u128::from(MIN_HEALTH_MS)..=u128::from(max)).contains(&value.as_millis()) {
                bail!("{field} must be between {MIN_HEALTH_MS} and {max}");
            }
        }
        for (field, value) in [
            ("fail_threshold", self.fail_threshold),
            ("recover_threshold", self.recover_threshold),
        ] {
            if !(1..=MAX_HEALTH_THRESHOLD).contains(&value) {
                bail!("{field} must be between 1 and {MAX_HEALTH_THRESHOLD}");
            }
        }
        if self.wan_check_addr.is_some_and(|addr| addr.port() == 0) {
            bail!("wan_check_addr needs a port, such as 192.0.2.1:443");
        }
        if !group_names.contains(self.relay_group.as_str()) {
            bail!("relay_group {} is not defined", self.relay_group);
        }
        if let Some(command) = &self.heartbeat_command
            && command.first().is_none_or(|program| program.is_empty())
        {
            bail!("heartbeat_command must name a program");
        }
        Ok(())
    }
}

fn resolve_rule(raw: RawRule) -> anyhow::Result<RuleSpec> {
    let matches = match (raw.source_cidr, raw.domain) {
        (Some(cidr), None) => RuleMatch::Source(cidr.parse()?),
        (None, Some(domain)) => RuleMatch::Domain(domain),
        _ => bail!("set exactly one of `source_cidr` or `domain`"),
    };
    Ok(RuleSpec {
        matches,
        action: raw.action.parse()?,
    })
}

/// A validated client configuration, normalized from either the legacy flat format or
/// the structured `[[relays]]` / `[[groups]]` / `[[inbounds]]` format.
#[derive(Clone, Debug)]
pub struct ResolvedConfig {
    pub schema_version: u32,
    /// Whether the source used the legacy single-relay format.
    pub legacy: bool,
    pub relays: Vec<RelaySpec>,
    pub groups: Vec<GroupSpec>,
    pub inbounds: Vec<InboundSpec>,
    /// Applied to each inbound separately.
    pub limits: ClientLimits,
    /// `None` when there is no `[routing]` section; SOCKS5 inbounds then relay
    /// everything.
    pub routing: Option<RoutingSpec>,
    /// `None` when there is no `[dns]` section; no DNS server runs then.
    pub dns: Option<DnsSpec>,
    /// `None` when there is no `[health]` section; no monitor runs then.
    pub health: Option<HealthSpec>,
}

#[derive(Default, Deserialize)]
struct RawConfig {
    schema_version: Option<u32>,
    relay: Option<String>,
    token: Option<String>,
    listen: Option<String>,
    ca: Option<PathBuf>,
    insecure: Option<bool>,
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    relays: Vec<RawRelay>,
    #[serde(default)]
    groups: Vec<RawGroup>,
    #[serde(default)]
    inbounds: Vec<RawInbound>,
    routing: Option<RawRouting>,
    dns: Option<RawDns>,
    health: Option<RawHealth>,
    limits: Option<RawLimits>,
}

#[derive(Deserialize)]
struct RawLimits {
    max_inbound_connections: Option<usize>,
}

#[derive(Deserialize)]
struct RawDns {
    listen: Option<String>,
    local_upstream: Option<SocketAddr>,
    #[serde(default)]
    local_domains: Vec<String>,
    #[serde(default)]
    domestic_upstreams: Vec<SocketAddr>,
    relay_group: Option<String>,
    filter_aaaa_for_proxy: Option<bool>,
    filter_https_rr_for_proxy: Option<bool>,
    cache_max_entries: Option<usize>,
    cache_max_bytes: Option<usize>,
}

#[derive(Deserialize)]
struct RawHealth {
    interval_ms: Option<u64>,
    probe_timeout_ms: Option<u64>,
    wan_check_addr: Option<SocketAddr>,
    relay_group: Option<String>,
    fail_threshold: Option<u32>,
    recover_threshold: Option<u32>,
    heartbeat_command: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawRouting {
    direct_cidr_file: Option<PathBuf>,
    #[serde(default)]
    direct_domains: Vec<String>,
    direct_domain_file: Option<PathBuf>,
    #[serde(default)]
    proxy_domains: Vec<String>,
    #[serde(default)]
    reject_domains: Vec<String>,
    #[serde(default)]
    rules: Vec<RawRule>,
    outbound_mark: Option<u32>,
}

#[derive(Deserialize)]
struct RawRule {
    source_cidr: Option<String>,
    domain: Option<String>,
    action: String,
}

#[derive(Deserialize)]
struct RawRelay {
    name: String,
    region: Option<String>,
    #[serde(default)]
    transport: TransportKind,
    endpoint: String,
    sni: Option<String>,
    ca: Option<PathBuf>,
    ca_mode: Option<CaMode>,
    token: Option<String>,
    token_file: Option<PathBuf>,
    #[serde(default)]
    bootstrap_dns: Vec<SocketAddr>,
    #[serde(default)]
    static_addrs: Vec<SocketAddr>,
    #[serde(default = "default_connect_timeout_ms")]
    connect_timeout_ms: u64,
    #[serde(default)]
    insecure: bool,
    path: Option<String>,
    auth_header: Option<String>,
    max_connections: Option<usize>,
    max_concurrent_streams: Option<usize>,
    initial_stream_window: Option<u32>,
    initial_connection_window: Option<u32>,
}

#[derive(Deserialize)]
struct RawGroup {
    name: String,
    members: Vec<String>,
    #[serde(default)]
    on_failure: GroupFailurePolicy,
}

#[derive(Deserialize)]
struct RawInbound {
    name: String,
    #[serde(default)]
    kind: InboundKind,
    listen: String,
    group: String,
    sniff: Option<bool>,
    sniff_timeout_ms: Option<u64>,
}

impl ResolvedConfig {
    /// Loads `path` (if it exists) and applies `overrides`.
    pub fn load(path: &Path, overrides: &Overrides) -> anyhow::Result<Self> {
        if !path.exists() {
            return Self::resolve(None, None, overrides)
                .with_context(|| format!("no config found at {}", path.display()));
        }
        let contents = fs::read_to_string(path)
            .with_context(|| format!("could not read config {}", path.display()))?;
        let raw = parse_raw(&contents).map_err(|error| {
            anyhow::anyhow!("could not parse config {}: {error}", path.display())
        })?;
        Self::resolve(Some(raw), path.parent(), overrides)
    }

    /// Parses config text. Relative paths are resolved against `base_dir`.
    pub fn from_toml_str(
        contents: &str,
        base_dir: Option<&Path>,
        overrides: &Overrides,
    ) -> anyhow::Result<Self> {
        let raw = parse_raw(contents)
            .map_err(|error| anyhow::anyhow!("could not parse config: {error}"))?;
        Self::resolve(Some(raw), base_dir, overrides)
    }

    fn resolve(
        raw: Option<RawConfig>,
        base_dir: Option<&Path>,
        overrides: &Overrides,
    ) -> anyhow::Result<Self> {
        let mut raw = raw.unwrap_or_default();
        // First, since nothing else in a newer config can be judged by this build.
        check_schema_version(raw.schema_version.unwrap_or(CURRENT_SCHEMA_VERSION))?;
        let mut limits = ClientLimits::default();
        if let Some(count) = raw
            .limits
            .take()
            .and_then(|limits| limits.max_inbound_connections)
        {
            limits.max_inbound_connections = count;
        }
        let routing = raw
            .routing
            .take()
            .map(|routing| RoutingSpec::resolve(routing, base_dir))
            .transpose()
            .context("[routing]")?;
        let (dns, health) = (raw.dns.take(), raw.health.take());
        let structured =
            !raw.relays.is_empty() || !raw.groups.is_empty() || !raw.inbounds.is_empty();
        let mut config = if structured {
            Self::resolve_structured(raw, base_dir, overrides)?
        } else {
            Self::resolve_legacy(raw, base_dir, overrides)?
        };
        if let Some(routing) = &routing {
            for relay in &mut config.relays {
                relay.outbound_mark = routing.outbound_mark;
            }
        }
        config.routing = routing;
        config.limits = limits;
        // `--group` turns the client into a plain SOCKS5 proxy for one group.
        if overrides.group.is_none() {
            let default_group = config.default_group().to_owned();
            config.dns = dns
                .map(|dns| DnsSpec::resolve(dns, &default_group, config.outbound_mark()))
                .transpose()
                .context("[dns]")?;
            config.health = health.map(|health| HealthSpec::resolve(health, &default_group));
        }
        config.apply_inbound_overrides(overrides)?;
        config.validate()?;
        Ok(config)
    }

    fn resolve_legacy(
        raw: RawConfig,
        base_dir: Option<&Path>,
        overrides: &Overrides,
    ) -> anyhow::Result<Self> {
        let endpoint = overrides
            .relay
            .clone()
            .or_else(|| raw.relay.clone())
            .context(
                "relay is required; run `qiankui config init --relay <url>` or pass --relay",
            )?;
        let (token, token_source) = match (&overrides.token, &overrides.relay) {
            (Some(token), _) => (token.clone(), TokenSource::Override),
            // Never send a stored token to an endpoint other than the one it was stored with.
            (None, Some(relay)) if raw.relay.as_deref() != Some(relay.as_str()) => bail!(
                "--relay changes the relay endpoint; also pass --token or set QIANKUI_TOKEN so the stored token is not sent to a different relay"
            ),
            (None, _) => (
                raw.token.clone().context(
                    "token is required; initialize config, pass --token, or set QIANKUI_TOKEN",
                )?,
                TokenSource::Inline,
            ),
        };
        let token = Token::parse(token)?;
        let ca = overrides
            .ca
            .clone()
            .or_else(|| raw.ca.as_deref().map(|path| relative_to(base_dir, path)));
        let relay = RelaySpec {
            name: DEFAULT_NAME.to_owned(),
            region: None,
            transport: TransportKind::H1Connect,
            endpoint,
            sni: None,
            ca,
            ca_mode: None,
            token,
            token_source,
            bootstrap_dns: Vec::new(),
            static_addrs: Vec::new(),
            connect_timeout: timeout_from_ms(
                overrides
                    .connect_timeout_ms
                    .or(raw.connect_timeout_ms)
                    .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            )?,
            insecure: overrides.insecure || raw.insecure.unwrap_or(false),
            path: None,
            auth_header: None,
            max_connections: None,
            max_concurrent_streams: None,
            initial_stream_window: None,
            initial_connection_window: None,
            outbound_mark: None,
        };
        Ok(Self {
            schema_version: raw.schema_version.unwrap_or(CURRENT_SCHEMA_VERSION),
            legacy: true,
            relays: vec![relay],
            groups: vec![GroupSpec {
                name: DEFAULT_NAME.to_owned(),
                members: vec![DEFAULT_NAME.to_owned()],
                on_failure: GroupFailurePolicy::Reject,
            }],
            inbounds: vec![InboundSpec::socks5(
                DEFAULT_NAME,
                raw.listen.unwrap_or_else(default_listen),
                DEFAULT_NAME,
            )],
            limits: ClientLimits::default(),
            routing: None,
            dns: None,
            health: None,
        })
    }

    fn resolve_structured(
        raw: RawConfig,
        base_dir: Option<&Path>,
        overrides: &Overrides,
    ) -> anyhow::Result<Self> {
        if raw.relays.is_empty() {
            bail!("[[groups]] and [[inbounds]] require at least one [[relays]] entry");
        }
        for (field, present) in [
            ("relay", raw.relay.is_some()),
            ("token", raw.token.is_some()),
            ("ca", raw.ca.is_some()),
            ("insecure", raw.insecure.is_some()),
            ("connect_timeout_ms", raw.connect_timeout_ms.is_some()),
        ] {
            if present {
                bail!(
                    "top-level `{field}` cannot be combined with [[relays]]; set it inside a [[relays]] entry"
                );
            }
        }
        if raw.listen.is_some() && !raw.inbounds.is_empty() {
            bail!("top-level `listen` cannot be combined with [[inbounds]]");
        }
        let flags = overrides.single_relay_flags();
        if !flags.is_empty() {
            bail!(
                "{} cannot be used with a [[relays]] config; edit the [[relays]] entries instead",
                flags.join(", ")
            );
        }

        let relays = raw
            .relays
            .into_iter()
            .map(|relay| resolve_relay(relay, base_dir, overrides.connect_timeout_ms))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let groups = if raw.groups.is_empty() {
            vec![GroupSpec {
                name: DEFAULT_NAME.to_owned(),
                members: relays.iter().map(|relay| relay.name.clone()).collect(),
                on_failure: GroupFailurePolicy::Reject,
            }]
        } else {
            raw.groups
                .into_iter()
                .map(|group| GroupSpec {
                    name: group.name,
                    members: group.members,
                    on_failure: group.on_failure,
                })
                .collect()
        };
        let inbounds = if !raw.inbounds.is_empty() {
            raw.inbounds
                .into_iter()
                .map(resolve_inbound)
                .collect::<anyhow::Result<_>>()?
        } else if let [group] = groups.as_slice() {
            vec![InboundSpec::socks5(
                DEFAULT_NAME,
                raw.listen.unwrap_or_else(default_listen),
                group.name.clone(),
            )]
        } else if overrides.group.is_some() {
            Vec::new()
        } else {
            bail!("[[inbounds]] are required when more than one group is defined");
        };
        Ok(Self {
            schema_version: raw.schema_version.unwrap_or(CURRENT_SCHEMA_VERSION),
            legacy: false,
            relays,
            groups,
            inbounds,
            limits: ClientLimits::default(),
            routing: None,
            dns: None,
            health: None,
        })
    }

    fn apply_inbound_overrides(&mut self, overrides: &Overrides) -> anyhow::Result<()> {
        if let Some(group) = &overrides.group {
            if !self.groups.iter().any(|candidate| &candidate.name == group) {
                bail!("--group {group} does not name a configured group");
            }
            let listen = overrides
                .listen
                .clone()
                .or_else(|| {
                    self.inbounds
                        .iter()
                        .find(|inbound| {
                            &inbound.group == group && inbound.kind == InboundKind::Socks5
                        })
                        .map(|inbound| inbound.listen.clone())
                })
                .unwrap_or_else(default_listen);
            self.inbounds = vec![InboundSpec::socks5(group.clone(), listen, group.clone())];
        } else if let Some(listen) = &overrides.listen {
            match self.inbounds.as_mut_slice() {
                [inbound] => inbound.listen = listen.clone(),
                _ => bail!("--listen requires --group when several [[inbounds]] are configured"),
            }
        }
        Ok(())
    }

    /// The group used where the config names none: `default`, or else the first one.
    fn default_group(&self) -> &str {
        self.group(DEFAULT_NAME)
            .or(self.groups.first())
            .map_or(DEFAULT_NAME, |group| &group.name)
    }

    pub fn relay(&self, name: &str) -> Option<&RelaySpec> {
        self.relays.iter().find(|relay| relay.name == name)
    }

    pub fn group(&self, name: &str) -> Option<&GroupSpec> {
        self.groups.iter().find(|group| group.name == name)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_schema_version(self.schema_version)?;
        let mut relay_names = HashSet::new();
        for relay in &self.relays {
            validate_name("relay", &relay.name)?;
            if !relay_names.insert(relay.name.as_str()) {
                bail!("relay name {} is defined more than once", relay.name);
            }
            let context = || format!("relay {}", relay.name);
            if relay.endpoint.trim().is_empty() {
                bail!("{}: endpoint is required", context());
            }
            if cfg!(feature = "router") && relay.insecure {
                bail!(
                    "{}: insecure = true is not supported in router builds",
                    context()
                );
            }
            let millis = relay.connect_timeout.as_millis();
            if !(1..=u128::from(MAX_CONNECT_TIMEOUT_MS)).contains(&millis) {
                bail!(
                    "{}: connect timeout must be between 1 and {MAX_CONNECT_TIMEOUT_MS} milliseconds",
                    context()
                );
            }
            match (relay.ca_mode, &relay.ca) {
                (Some(CaMode::CustomOnly | CaMode::SystemAndCustom), None) => {
                    bail!("{}: the configured ca_mode requires `ca`", context())
                }
                (Some(CaMode::System), Some(_)) => {
                    bail!(
                        "{}: ca_mode = \"system\" cannot be combined with `ca`",
                        context()
                    )
                }
                _ => {}
            }
            if relay.insecure && relay.ca_mode == Some(CaMode::CustomOnly) {
                bail!(
                    "{}: insecure = true cannot be combined with ca_mode = \"custom_only\"",
                    context()
                );
            }
            match relay.transport {
                TransportKind::H1Connect => {
                    let fields = relay.h2_fields();
                    if !fields.is_empty() {
                        bail!(
                            "{}: {} only apply to transport = \"h2-stream\"",
                            context(),
                            fields.join(", ")
                        );
                    }
                }
                TransportKind::H2Stream => {
                    if let Some(path) = &relay.path {
                        transport::validate_path(path).with_context(context)?;
                    }
                    if let Some(name) = &relay.auth_header {
                        transport::parse_auth_header(name).with_context(context)?;
                    }
                    if let Some(count) = relay.max_connections
                        && !(1..=transport::MAX_CONNECTIONS).contains(&count)
                    {
                        bail!(
                            "{}: max_connections must be between 1 and {}",
                            context(),
                            transport::MAX_CONNECTIONS
                        );
                    }
                    if let Some(count) = relay.max_concurrent_streams
                        && !(1..=transport::MAX_CONCURRENT_STREAMS).contains(&count)
                    {
                        bail!(
                            "{}: max_concurrent_streams must be between 1 and {}",
                            context(),
                            transport::MAX_CONCURRENT_STREAMS
                        );
                    }
                    relay.validate_h2_windows().with_context(context)?;
                }
            }
            if let Some(path) = &relay.ca
                && !path.is_file()
            {
                bail!(
                    "{}: CA file {} does not exist or is not a file",
                    context(),
                    path.display()
                );
            }
        }

        let mut group_names = HashSet::new();
        for group in &self.groups {
            validate_name("group", &group.name)?;
            if cfg!(feature = "router") && group.on_failure == GroupFailurePolicy::Direct {
                bail!(
                    "group {}: on_failure = \"direct\" is not permitted in router builds",
                    group.name
                );
            }
            if !group_names.insert(group.name.as_str()) {
                bail!("group name {} is defined more than once", group.name);
            }
            if group.members.is_empty() {
                bail!("group {} has no members", group.name);
            }
            let mut members = HashSet::new();
            for member in &group.members {
                if !relay_names.contains(member.as_str()) {
                    bail!("group {} references unknown relay {member}", group.name);
                }
                if !members.insert(member.as_str()) {
                    bail!("group {} lists relay {member} more than once", group.name);
                }
            }
        }

        if self.inbounds.is_empty() {
            bail!("at least one inbound is required");
        }
        if !(1..=MAX_INBOUND_CONNECTIONS).contains(&self.limits.max_inbound_connections) {
            bail!(
                "[limits]: max_inbound_connections must be between 1 and {MAX_INBOUND_CONNECTIONS}"
            );
        }
        let mut inbound_names = HashSet::new();
        let mut listens = HashSet::new();
        for inbound in &self.inbounds {
            validate_name("inbound", &inbound.name)?;
            if !inbound_names.insert(inbound.name.as_str()) {
                bail!("inbound name {} is defined more than once", inbound.name);
            }
            if !group_names.contains(inbound.group.as_str()) {
                bail!(
                    "inbound {} references unknown group {}",
                    inbound.name,
                    inbound.group
                );
            }
            validate_listen(&inbound.listen)?;
            if inbound.sniff_timeout.is_some() && !inbound.kind.is_transparent() {
                bail!(
                    "inbound {}: sniffing only applies to redirect and tproxy inbounds",
                    inbound.name
                );
            }
            if !is_ephemeral(&inbound.listen)
                && !listens.insert(inbound.listen.to_ascii_lowercase())
            {
                bail!(
                    "listen address {} is used by more than one inbound",
                    inbound.listen
                );
            }
        }
        if let Some(routing) = &self.routing {
            routing.validate(&group_names).context("[routing]")?;
        }
        if let Some(dns) = &self.dns {
            dns.validate(self).context("[dns]")?;
            for name in self.domain_groups_without_dns() {
                if self
                    .group(name)
                    .is_some_and(|group| group.on_failure == GroupFailurePolicy::Reject)
                {
                    bail!(
                        "[dns]: group {name} requires at least one member with transport = \"h2-stream\" \
                         because it has on_failure = \"reject\" and a domain rule targets it while [dns] is enabled"
                    );
                }
            }
        }
        if let Some(health) = &self.health {
            health.validate(&group_names).context("[health]")?;
        }
        Ok(())
    }

    /// Whether a firewall sends intercepted traffic to this client.
    pub fn has_transparent_inbound(&self) -> bool {
        self.inbounds
            .iter()
            .any(|inbound| inbound.kind.is_transparent())
    }

    /// The Linux `SO_MARK` for every connection this client opens.
    pub fn outbound_mark(&self) -> Option<u32> {
        self.routing
            .as_ref()
            .and_then(|routing| routing.outbound_mark)
    }

    /// Whether any relay of `group` can carry encrypted DNS.
    fn supports_dns(&self, group: &GroupSpec) -> bool {
        group
            .members
            .iter()
            .filter_map(|member| self.relay(member))
            .any(|relay| relay.transport == TransportKind::H2Stream)
    }

    /// The groups that domain rules send names to although none of their relays can resolve
    /// them, in the order of the rules. Always empty without a `[dns]` section.
    pub fn domain_groups_without_dns(&self) -> Vec<&str> {
        let mut found = Vec::new();
        let (Some(_), Some(routing)) = (&self.dns, &self.routing) else {
            return found;
        };
        for rule in &routing.rules {
            if let (RuleMatch::Domain(_), RouteAction::Group(name)) = (&rule.matches, &rule.action)
                && let Some(group) = self.group(name)
                && !self.supports_dns(group)
                && !found.contains(&name.as_str())
            {
                found.push(name.as_str());
            }
        }
        found
    }

    /// Whether any inbound or the DNS server needs a [`Router`].
    ///
    /// Without a `[routing]` section, SOCKS5 inbounds use their group for everything.
    pub fn uses_routing(&self) -> bool {
        self.routing.is_some()
            || self.dns.is_some()
            || self
                .inbounds
                .iter()
                .any(|inbound| inbound.kind.is_transparent())
    }

    /// Loads the rule files and builds the router shared by every routed inbound.
    pub fn build_router(&self) -> anyhow::Result<Router> {
        self.build_router_with_digest().map(|(router, _)| router)
    }

    /// Like [`Self::build_router`], also returning the SHA-256 hex digest of the loaded
    /// rule files (or `None` when no rule files are configured).
    pub fn build_router_with_digest(&self) -> anyhow::Result<(Router, Option<String>)> {
        let (table, digest) = self.build_table_with_digest()?;
        Ok((Router::new(table), digest))
    }

    /// Reads the rule files again and replaces the table in `router`, all or nothing.
    ///
    /// On any error, including files that parse but look truncated or mixed up compared
    /// with the running table, `router` keeps its current table. Relay addresses found so
    /// far are kept, so this must not run concurrently with a change to them, such as
    /// [`Self::track_relay_addresses`] on another thread.
    pub fn reload_router(&self, router: &Router) -> anyhow::Result<()> {
        self.reload_router_with_digest(router).map(|_| ())
    }

    /// Like [`Self::reload_router`], returning the SHA-256 hex digest of the newly loaded
    /// rule files on success.
    pub fn reload_router_with_digest(&self, router: &Router) -> anyhow::Result<Option<String>> {
        let current = router.snapshot();
        let (table, digest) = self.build_table_with_digest()?;
        let table = table.with_relay_ips(current.relay_ips().iter().copied());
        if let Some(routing) = &self.routing {
            if let Some(path) = &routing.direct_cidr_file {
                let (inside, outside): (Vec<_>, Vec<_>) = RELOAD_SENTINELS
                    .into_iter()
                    .partition(|ip| current.direct_cidrs().contains(*ip));
                let required = minimum_after_reload(current.direct_cidrs().len());
                table
                    .direct_cidrs()
                    .validate_sentinels(&inside, &outside, required)
                    .with_context(|| format!("direct_cidr_file {}", path.display()))?;
            }
            if let Some(path) = &routing.direct_domain_file {
                let inline = routing.inline_domains()?.build().len();
                let listed = |table: &RoutingTable| table.domains().len().saturating_sub(inline);
                let (found, before) = (listed(&table), listed(&current));
                let required = minimum_after_reload(before).min(before);
                if found < required {
                    bail!(
                        "direct_domain_file {}: found {found} rules, expected at least {required}",
                        path.display()
                    );
                }
            }
        }
        router.reload(table);
        Ok(digest)
    }

    /// Judges the direct address list of `table` by well-known resolvers, without a running
    /// table to compare it with. A failure is only a hint: the list may be meant for another
    /// region.
    pub fn check_direct_cidrs(&self, table: &RoutingTable) -> anyhow::Result<()> {
        let routing = self.routing.as_ref();
        let Some(path) = routing.and_then(|routing| routing.direct_cidr_file.as_ref()) else {
            return Ok(());
        };
        let (domestic, foreign) = RELOAD_SENTINELS.split_at(2);
        table
            .direct_cidrs()
            .validate_sentinels(domestic, foreign, 1)
            .with_context(|| format!("direct_cidr_file {}", path.display()))
    }

    fn build_table_with_digest(&self) -> anyhow::Result<(RoutingTable, Option<String>)> {
        let mut table = RoutingTable::new(DEFAULT_NAME)
            .with_relay_ips(self.relays.iter().flat_map(RelaySpec::fixed_ips));
        for inbound in &self.inbounds {
            table = table.with_default_group(&inbound.name, &inbound.group);
        }
        let mut digest = None;
        if let Some(routing) = &self.routing {
            let source_rules = routing
                .rules
                .iter()
                .filter_map(|rule| match &rule.matches {
                    RuleMatch::Source(cidr) => Some(SourceRule {
                        cidr: *cidr,
                        action: rule.action.clone(),
                    }),
                    RuleMatch::Domain(_) => None,
                })
                .collect();
            let (domains, domains_raw) = routing.load_domains_with_bytes().context("[routing]")?;
            let (cidrs, cidrs_raw) = routing
                .load_direct_cidrs_with_bytes()
                .context("[routing]")?;
            digest = compute_rules_digest(domains_raw.as_deref(), cidrs_raw.as_deref());
            table = table
                .with_source_rules(source_rules)
                .with_domains(domains)
                .with_direct_cidrs(cidrs);
        }
        Ok((table, digest))
    }

    /// Keeps the relay addresses in `router` current for relays configured by host
    /// name, so traffic to them stays direct. Returns at once if there are none, and
    /// otherwise never.
    pub async fn track_relay_addresses(&self, router: Router) -> Result<(), TransportError> {
        let fixed: Vec<IpAddr> = self.relays.iter().flat_map(RelaySpec::fixed_ips).collect();
        let mut named = Vec::new();
        for relay in &self.relays {
            let url = Url::parse(&relay.endpoint).ok();
            if relay.fixed_ips().is_empty()
                && let Some(host) = url.as_ref().and_then(Url::host_str)
            {
                named.push((host.to_owned(), relay.build_resolver()?, Vec::new()));
            }
        }
        if named.is_empty() {
            return Ok(());
        }
        loop {
            for (host, resolver, ips) in &mut named {
                let deadline = Instant::now() + RELAY_ADDRESS_TIMEOUT;
                // Keep the last known addresses when a lookup fails. The port is unused.
                if let Ok(resolved) = resolver.resolve(host, 443, deadline).await {
                    *ips = resolved.iter().map(SocketAddr::ip).collect();
                }
            }
            let resolved = named.iter().flat_map(|(_, _, ips)| ips.iter().copied());
            router.set_relay_ips(fixed.iter().copied().chain(resolved));
            tokio::time::sleep(RELAY_ADDRESS_REFRESH).await;
        }
    }

    /// Builds one relay group per configured group, sharing carriers across groups.
    ///
    /// Each group keeps its own health state for every member.
    pub fn build_groups(
        &self,
        policy: &SelectorPolicy,
    ) -> anyhow::Result<HashMap<String, Arc<RelayGroup>>> {
        let mut carriers = HashMap::new();
        for relay in &self.relays {
            let carrier = relay
                .build_carrier()
                .with_context(|| format!("relay {}", relay.name))?;
            carriers.insert(relay.name.as_str(), carrier);
        }
        let mut groups = HashMap::new();
        for group in &self.groups {
            let members = group
                .members
                .iter()
                .map(|member| (member.clone(), carriers[member.as_str()].clone()))
                .collect();
            let built = RelayGroup::new(
                group.name.clone(),
                members,
                policy.clone(),
                group.on_failure,
            )
            .with_context(|| format!("group {}", group.name))?
            .with_outbound_mark(self.outbound_mark());
            groups.insert(group.name.clone(), Arc::new(built));
        }
        Ok(groups)
    }

    /// A human-readable summary with every token redacted.
    pub fn summary(&self) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        let format = if self.legacy {
            "single relay (legacy format)"
        } else {
            "multi-relay"
        };
        let _ = writeln!(
            out,
            "Format: {format}, schema_version {}",
            self.schema_version
        );
        let _ = writeln!(out, "Relays:");
        for relay in &self.relays {
            let _ = writeln!(out, "  {}: {}", relay.name, relay.endpoint);
            if let Some(region) = &relay.region {
                let _ = writeln!(out, "    Region: {region}");
            }
            let _ = writeln!(out, "    Transport: {}", relay.transport);
            if relay.transport == TransportKind::H2Stream {
                let _ = writeln!(
                    out,
                    "    Path: {} (credential header: {})",
                    relay.path.as_deref().unwrap_or(DEFAULT_PATH),
                    relay.auth_header.as_deref().unwrap_or(DEFAULT_AUTH_HEADER)
                );
                let _ = writeln!(
                    out,
                    "    Sessions: up to {} x {} streams",
                    relay.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
                    relay
                        .max_concurrent_streams
                        .unwrap_or(DEFAULT_MAX_CONCURRENT_STREAMS)
                );
                let (stream, connection) = relay.h2_windows();
                let _ = writeln!(
                    out,
                    "    Receive windows: {} KiB per stream, {} KiB per session",
                    stream / 1024,
                    connection / 1024
                );
            }
            let token = match &relay.token_source {
                TokenSource::Inline => "[redacted]".to_owned(),
                TokenSource::File(path) => format!("[redacted] from {}", path.display()),
                TokenSource::Override => "[redacted] from command line or environment".to_owned(),
            };
            let _ = writeln!(out, "    Token: {token}");
            let ca = match (&relay.ca, relay.ca_mode) {
                (None, _) => "system root certificates".to_owned(),
                (Some(path), Some(CaMode::CustomOnly)) => {
                    format!("{} only (pinned)", path.display())
                }
                (Some(path), _) => format!("system roots and {}", path.display()),
            };
            let _ = writeln!(out, "    CA: {ca}");
            if let Some(sni) = &relay.sni {
                let _ = writeln!(out, "    SNI: {sni}");
            }
            let resolution = if !relay.static_addrs.is_empty() {
                format!("static {}", join_addrs(&relay.static_addrs))
            } else if !relay.bootstrap_dns.is_empty() {
                format!("bootstrap DNS {}", join_addrs(&relay.bootstrap_dns))
            } else {
                "system DNS".to_owned()
            };
            let _ = writeln!(out, "    Resolution: {resolution}");
            let _ = writeln!(
                out,
                "    Connect timeout: {} ms",
                relay.connect_timeout.as_millis()
            );
            let verification = if relay.insecure {
                "disabled (testing only)"
            } else {
                "enabled"
            };
            let _ = writeln!(out, "    TLS verification: {verification}");
        }
        let _ = writeln!(out, "Groups:");
        for group in &self.groups {
            let on_failure = match group.on_failure {
                GroupFailurePolicy::Reject => "reject",
                GroupFailurePolicy::Direct => "direct",
            };
            let _ = writeln!(
                out,
                "  {}: {} (on failure: {on_failure})",
                group.name,
                group.members.join(", ")
            );
        }
        let _ = writeln!(out, "Inbounds:");
        for inbound in &self.inbounds {
            let _ = writeln!(
                out,
                "  {}: {} {} -> group {}",
                inbound.name, inbound.kind, inbound.listen, inbound.group
            );
            if inbound.kind.is_transparent() {
                let sniffing = match inbound.sniff_timeout {
                    Some(timeout) => format!("up to {} ms", timeout.as_millis()),
                    None => "disabled".to_owned(),
                };
                let _ = writeln!(out, "    Sniffing: {sniffing}");
            }
        }
        let _ = writeln!(
            out,
            "Limits: {} connections per inbound",
            self.limits.max_inbound_connections
        );
        if let Some(routing) = &self.routing {
            let _ = writeln!(out, "Routing:");
            for (label, file) in [
                ("Direct CIDR file", &routing.direct_cidr_file),
                ("Direct domain file", &routing.direct_domain_file),
            ] {
                if let Some(path) = file {
                    let _ = writeln!(out, "  {label}: {}", path.display());
                }
            }
            for (label, domains) in [
                ("Direct domains", &routing.direct_domains),
                ("Proxy domains", &routing.proxy_domains),
                ("Reject domains", &routing.reject_domains),
            ] {
                if !domains.is_empty() {
                    let _ = writeln!(out, "  {label}: {}", domains.join(", "));
                }
            }
            for rule in &routing.rules {
                let _ = match &rule.matches {
                    RuleMatch::Source(cidr) => {
                        writeln!(out, "  Source {cidr} -> {}", rule.action)
                    }
                    RuleMatch::Domain(pattern) => {
                        writeln!(out, "  Domain {pattern} -> {}", rule.action)
                    }
                };
            }
            if let Some(mark) = routing.outbound_mark {
                let _ = writeln!(out, "  Outbound mark: {mark:#x}");
            }
        }
        if let Some(dns) = &self.dns {
            let options = &dns.options;
            let _ = writeln!(out, "DNS:");
            let _ = writeln!(out, "  Listen: {}", dns.listen);
            let _ = writeln!(out, "  Local names: {}", options.local_upstream);
            if !options.local_domains.is_empty() {
                let names: Vec<_> = options
                    .local_domains
                    .iter()
                    .map(DomainName::as_str)
                    .collect();
                let _ = writeln!(out, "  Extra local domains: {}", names.join(", "));
            }
            let _ = writeln!(
                out,
                "  Direct names: {}",
                join_addrs(&options.domestic_upstreams)
            );
            let _ = writeln!(out, "  Other names: encrypted, group {}", dns.relay_group);
        }
        if let Some(health) = &self.health {
            let _ = writeln!(
                out,
                "Health: group {} every {} ms (down after {} failures, up after {} successes)",
                health.relay_group,
                health.interval.as_millis(),
                health.fail_threshold,
                health.recover_threshold
            );
            if let Some(address) = health.wan_check_addr {
                let _ = writeln!(out, "  WAN check: {address}");
            }
            if let Some(program) = health.heartbeat_command.as_ref().and_then(|c| c.first()) {
                let _ = writeln!(out, "  Heartbeat command: {program}");
            }
        }
        out
    }
}

fn parse_raw(contents: &str) -> Result<RawConfig, String> {
    // The TOML error is not chained: its rendering quotes source lines, which would
    // print a bearer token.
    toml::from_str(contents).map_err(|error| crate::auth::toml_error_location(contents, &error))
}

/// The fields that serde accepts for the struct `T`.
fn field_names<'de, T: Deserialize<'de>>() -> &'static [&'static str] {
    /// Notes the field names a struct asks for, and then gives up.
    struct Recorder<'a>(&'a mut &'static [&'static str]);

    impl<'de> Deserializer<'de> for Recorder<'_> {
        type Error = de::value::Error;

        fn deserialize_struct<V: de::Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            self.deserialize_any(visitor)
        }

        fn deserialize_any<V: de::Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("there is no value"))
        }

        forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map enum
            identifier ignored_any
        }
    }

    let mut fields: &'static [&'static str] = &[];
    let _ = T::deserialize(Recorder(&mut fields));
    fields
}

/// Finds the fields that loading a config silently ignores, such as misspelled ones, and
/// describes each with its line. Values are never quoted.
pub fn unknown_fields(contents: &str) -> anyhow::Result<Vec<String>> {
    let document = DeTable::parse(contents)
        .map_err(|error| anyhow::anyhow!(crate::auth::toml_error_location(contents, &error)))?;
    let root = document.get_ref();
    let mut sections = vec![(root, "at the top level", field_names::<RawConfig>())];
    for (key, section, known) in [
        ("relays", "in [[relays]]", field_names::<RawRelay>()),
        ("groups", "in [[groups]]", field_names::<RawGroup>()),
        ("inbounds", "in [[inbounds]]", field_names::<RawInbound>()),
        ("routing", "in [routing]", field_names::<RawRouting>()),
        ("dns", "in [dns]", field_names::<RawDns>()),
        ("health", "in [health]", field_names::<RawHealth>()),
        ("limits", "in [limits]", field_names::<RawLimits>()),
    ] {
        sections.extend(tables(root, key).map(|table| (table, section, known)));
    }
    for routing in tables(root, "routing") {
        let known = field_names::<RawRule>();
        sections
            .extend(tables(routing, "rules").map(|table| (table, "in [[routing.rules]]", known)));
    }

    let mut found: Vec<_> = sections
        .into_iter()
        .flat_map(|(table, section, known)| {
            table
                .keys()
                .filter(|key| !known.contains(&key.get_ref().as_ref()))
                .map(move |key| (key.span().start, key.get_ref(), section))
        })
        .collect();
    found.sort_unstable();
    Ok(found
        .into_iter()
        .map(|(offset, key, section)| {
            let line = contents[..offset].matches('\n').count() + 1;
            format!(
                "line {line}: unknown field `{}` {section}",
                key.escape_debug()
            )
        })
        .collect())
}

/// The table, or the tables of the array, stored under `key`.
fn tables<'a, 'i>(table: &'a DeTable<'i>, key: &str) -> impl Iterator<Item = &'a DeTable<'i>> {
    let value = table.get(key).map(|value| value.get_ref());
    let values = match value {
        Some(DeValue::Array(values)) => values.iter().map(|value| value.get_ref()).collect(),
        value => Vec::from_iter(value),
    };
    values.into_iter().filter_map(|value| match value {
        DeValue::Table(table) => Some(table),
        _ => None,
    })
}

fn resolve_relay(
    raw: RawRelay,
    base_dir: Option<&Path>,
    timeout_override: Option<u64>,
) -> anyhow::Result<RelaySpec> {
    validate_name("relay", &raw.name)?;
    let name = raw.name;
    let (token, token_source) = match (raw.token, raw.token_file) {
        (Some(token), None) => (
            Token::parse(token).with_context(|| format!("relay {name}: invalid token"))?,
            TokenSource::Inline,
        ),
        (None, Some(path)) => {
            let path = relative_to(base_dir, &path);
            // Neither error path below includes the file contents.
            let contents = fs::read_to_string(&path).map_err(|error| {
                anyhow::anyhow!(
                    "relay {name}: could not read token_file {}: {}",
                    path.display(),
                    error.kind()
                )
            })?;
            let token = Token::parse(contents.trim()).map_err(|error| {
                anyhow::anyhow!(
                    "relay {name}: token_file {} is invalid: {error}",
                    path.display()
                )
            })?;
            (token, TokenSource::File(path))
        }
        _ => bail!("relay {name} must set exactly one of `token` or `token_file`"),
    };
    Ok(RelaySpec {
        region: raw.region,
        transport: raw.transport,
        endpoint: raw.endpoint,
        sni: raw.sni,
        ca: raw.ca.as_deref().map(|path| relative_to(base_dir, path)),
        ca_mode: raw.ca_mode,
        token,
        token_source,
        bootstrap_dns: raw.bootstrap_dns,
        static_addrs: raw.static_addrs,
        connect_timeout: timeout_from_ms(timeout_override.unwrap_or(raw.connect_timeout_ms))
            .with_context(|| format!("relay {name}"))?,
        insecure: raw.insecure,
        path: raw.path,
        auth_header: raw.auth_header,
        max_connections: raw.max_connections,
        max_concurrent_streams: raw.max_concurrent_streams,
        initial_stream_window: raw.initial_stream_window,
        initial_connection_window: raw.initial_connection_window,
        outbound_mark: None,
        name,
    })
}

fn resolve_inbound(raw: RawInbound) -> anyhow::Result<InboundSpec> {
    let millis = match raw.sniff_timeout_ms {
        Some(millis) if !(1..=MAX_SNIFF_TIMEOUT_MS).contains(&millis) => bail!(
            "inbound {}: sniff_timeout_ms must be between 1 and {MAX_SNIFF_TIMEOUT_MS}",
            raw.name
        ),
        Some(_) if !raw.kind.is_transparent() => bail!(
            "inbound {}: sniff_timeout_ms only applies to redirect and tproxy inbounds",
            raw.name
        ),
        millis => millis,
    };
    let sniff = raw.sniff.unwrap_or(raw.kind.is_transparent());
    Ok(InboundSpec {
        name: raw.name,
        kind: raw.kind,
        listen: raw.listen,
        group: raw.group,
        sniff_timeout: sniff.then(|| millis.map_or(DEFAULT_SNIFF_TIMEOUT, Duration::from_millis)),
    })
}

fn relative_to(base_dir: Option<&Path>, path: &Path) -> PathBuf {
    match base_dir {
        Some(base) if path.is_relative() => base.join(path),
        _ => path.to_path_buf(),
    }
}

fn timeout_from_ms(millis: u64) -> anyhow::Result<Duration> {
    if !(1..=MAX_CONNECT_TIMEOUT_MS).contains(&millis) {
        bail!("connect-timeout must be between 1 and {MAX_CONNECT_TIMEOUT_MS} milliseconds");
    }
    Ok(Duration::from_millis(millis))
}

fn validate_name(kind: &str, name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!(
            "{kind} name {name:?} must be 1-{MAX_NAME_BYTES} ASCII letters, digits, '-', '_', or '.'"
        );
    }
    Ok(())
}

fn validate_listen(listen: &str) -> anyhow::Result<()> {
    if listen.trim().is_empty() || listen.bytes().any(|byte| byte.is_ascii_whitespace()) {
        bail!("listen address is invalid");
    }
    Ok(())
}

fn is_ephemeral(listen: &str) -> bool {
    listen.ends_with(":0")
}

/// Whether `listen` (`host:port`) names a loopback address.
fn is_loopback(listen: &str) -> bool {
    let host = listen.rsplit_once(':').map_or(listen, |(host, _)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => host.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
    }
}

/// How many entries a list that has `current` ones must keep to be reloaded.
fn minimum_after_reload(current: usize) -> usize {
    if current >= RELOAD_SHRINK_FLOOR {
        current / 2
    } else {
        1
    }
}

fn join_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_owned()
}

fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn secure_directory(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_file(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn secure_file(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_loads_and_redacts_config() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let ca_path = temporary.path().join("ca.pem");
        fs::write(&ca_path, "certificate")?;
        let path = temporary.path().join("nested/config.toml");
        let config = ClientConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            relay: "https://relay.example:8443".to_owned(),
            token: "a-valid-token-with-enough-bytes".to_owned(),
            listen: DEFAULT_LISTEN.to_owned(),
            ca: Some(ca_path.clone()),
            insecure: false,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
        };

        config.save(&path, false)?;
        let loaded = ClientConfig::load(&path)?;
        assert_eq!(loaded.relay, config.relay);
        assert_eq!(loaded.token, config.token);
        assert_eq!(loaded.ca, Some(ca_path));
        assert!(!format!("{loaded:?}").contains(&config.token));
        assert!(config.save(&path, false).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        }
        Ok(())
    }

    #[test]
    fn resolves_ca_relative_to_config() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let ca_path = temporary.path().join("ca.pem");
        fs::write(&ca_path, "certificate")?;
        let path = temporary.path().join("config.toml");
        fs::write(
            &path,
            "relay = \"https://relay.example:8443\"\n\
             token = \"a-valid-token-with-enough-bytes\"\n\
             ca = \"ca.pem\"\n",
        )?;
        assert_eq!(ClientConfig::load(&path)?.ca, Some(ca_path));
        Ok(())
    }

    #[test]
    fn tolerates_unknown_fields_and_defaults_schema_version() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("config.toml");
        fs::write(
            &path,
            "schema_version = 1\n\
             relay = \"https://relay.example:8443\"\n\
             token = \"a-valid-token-with-enough-bytes\"\n\
             future_option = \"ignored\"\n",
        )?;
        assert_eq!(ClientConfig::load(&path)?.schema_version, 1);

        for version in ["0", "2"] {
            fs::write(
                &path,
                format!(
                    "schema_version = {version}\n\
                     relay = \"https://relay.example:8443\"\n\
                     token = \"a-valid-token-with-enough-bytes\"\n"
                ),
            )?;
            assert!(ClientConfig::load(&path).is_err(), "{version}");
        }

        fs::write(
            &path,
            "relay = \"https://relay.example:8443\"\n\
             token = \"a-valid-token-with-enough-bytes\"\n",
        )?;
        assert_eq!(
            ClientConfig::load(&path)?.schema_version,
            CURRENT_SCHEMA_VERSION
        );
        Ok(())
    }

    #[test]
    fn parse_errors_never_leak_the_token() -> anyhow::Result<()> {
        const SECRET: &str = "super-secret-token-value-0123456789";
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("config.toml");
        for contents in [
            format!("relay = \"https://relay.example:8443\"\ntoken = \"{SECRET}\n"),
            format!("relay = \"https://relay.example:8443\"\ntoken = \"{SECRET}\" junk\n"),
            format!("relay = [\"{SECRET}\"]\ntoken = \"{SECRET}\"\n"),
            format!("token = \"{SECRET}\"\ninsecure = \"yes\"\nrelay = \"x\"\n"),
            "relay = \"https://relay.example\"\ntoken = 1234567890123456789\n".to_owned(),
        ] {
            fs::write(&path, &contents)?;
            let error = ClientConfig::load(&path).expect_err("malformed config must fail");
            let rendered = format!("{error:#} {error:?}");
            assert!(rendered.contains("could not parse config"), "{rendered}");
            assert!(!rendered.contains(SECRET), "{rendered}");
            assert!(!rendered.contains("1234567890123456789"), "{rendered}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn only_secures_directories_it_creates() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir()?;
        let shared = temporary.path().join("shared");
        fs::create_dir(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755))?;
        let config = ClientConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            relay: "https://relay.example:8443".to_owned(),
            token: "a-valid-token-with-enough-bytes".to_owned(),
            listen: DEFAULT_LISTEN.to_owned(),
            ca: None,
            insecure: false,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
        };

        config.save(&shared.join("config.toml"), false)?;
        assert_eq!(fs::metadata(&shared)?.permissions().mode() & 0o777, 0o755);

        let created = shared.join("qiankui");
        config.save(&created.join("config.toml"), false)?;
        assert_eq!(fs::metadata(&created)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    #[cfg(feature = "router")]
    #[test]
    fn router_builds_reject_insecure_configs() {
        let config = ClientConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            relay: "https://relay.example:8443".to_owned(),
            token: "a-valid-token-with-enough-bytes".to_owned(),
            listen: DEFAULT_LISTEN.to_owned(),
            ca: None,
            insecure: true,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
        };
        assert!(config.validate().is_err());
    }

    const TOKEN_A: &str = "relay-a-token-0123456789";
    const TOKEN_B: &str = "relay-b-token-0123456789";

    fn resolve(contents: &str, overrides: &Overrides) -> anyhow::Result<ResolvedConfig> {
        ResolvedConfig::from_toml_str(contents, None, overrides)
    }

    fn multi_config() -> String {
        format!(
            r#"
schema_version = 1

[[relays]]
name = "tokyo"
region = "jp"
endpoint = "https://tokyo.example:443"
token = "{TOKEN_A}"
bootstrap_dns = ["1.1.1.1:53", "[2606:4700:4700::1111]:53"]

[[relays]]
name = "osaka"
endpoint = "https://osaka.example:443"
token = "{TOKEN_B}"
static_addrs = ["198.51.100.7:443"]
connect_timeout_ms = 3000

[[relays]]
name = "virginia"
endpoint = "https://virginia.example:443"
token = "{TOKEN_B}"

[[groups]]
name = "jp"
members = ["tokyo", "osaka"]

[[groups]]
name = "us"
members = ["virginia"]
on_failure = "reject"

[[inbounds]]
name = "jp"
listen = "127.0.0.1:1080"
group = "jp"

[[inbounds]]
name = "us"
kind = "socks5"
listen = "127.0.0.1:1081"
group = "us"
"#
        )
    }

    #[test]
    fn normalizes_legacy_configs() -> anyhow::Result<()> {
        let config = resolve(
            &format!(
                "relay = \"https://relay.example:8443\"\ntoken = \"{TOKEN_A}\"\nconnect_timeout_ms = 2500\n"
            ),
            &Overrides::default(),
        )?;
        assert!(config.legacy);
        assert_eq!(config.relays.len(), 1);
        let relay = &config.relays[0];
        assert_eq!(relay.name, DEFAULT_NAME);
        assert_eq!(relay.endpoint, "https://relay.example:8443");
        assert_eq!(relay.token.expose(), TOKEN_A);
        assert_eq!(relay.connect_timeout, Duration::from_millis(2500));
        assert_eq!(
            config.groups,
            vec![GroupSpec {
                name: DEFAULT_NAME.into(),
                members: vec![DEFAULT_NAME.into()],
                on_failure: GroupFailurePolicy::Reject,
            }]
        );
        assert_eq!(config.inbounds[0].listen, DEFAULT_LISTEN);
        assert_eq!(config.inbounds[0].group, DEFAULT_NAME);
        Ok(())
    }

    #[test]
    fn newer_schema_versions_are_rejected_first() {
        // The rest of a newer config may look broken to this build.
        for rest in [
            "",
            "[[relays]]\nname = \"x\"\nendpoint = \"\"\ntoken = \"\"\n",
        ] {
            let text = format!("schema_version = 2\n{rest}");
            let error = resolve(&text, &Overrides::default()).unwrap_err();
            let error = format!("{error:#}");
            assert!(error.contains("schema_version 2 is newer"), "{error}");
            assert!(error.contains("set schema_version = 1"), "{error}");
        }
        let error = resolve(
            &multi_config().replace("schema_version = 1", "schema_version = 0"),
            &Overrides::default(),
        );
        assert!(format!("{:#}", error.unwrap_err()).contains("at least 1"));
    }

    #[test]
    fn inbound_limits_are_configurable() -> anyhow::Result<()> {
        let config = resolve(&multi_config(), &Overrides::default())?;
        assert_eq!(config.limits, ClientLimits::default());
        let limited = |count: &str| {
            let text = format!(
                "{}\n[limits]\nmax_inbound_connections = {count}\n",
                multi_config()
            );
            resolve(&text, &Overrides::default())
        };
        let config = limited("64")?;
        assert_eq!(config.limits.max_inbound_connections, 64);
        assert!(config.summary().contains("64 connections per inbound"));
        for invalid in ["0", "16385"] {
            let error = format!("{:#}", limited(invalid).unwrap_err());
            assert!(error.contains("max_inbound_connections"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn h2_windows_are_configurable_and_always_cover_the_streams() -> anyhow::Result<()> {
        let relay = |extra: &str| {
            let text = format!(
                "[[relays]]\nname = \"r\"\ntransport = \"h2-stream\"\nendpoint = \"https://relay.example\"\ntoken = \"{TOKEN_A}\"\n{extra}\n"
            );
            resolve(&text, &Overrides::default())
        };
        let advertised = |extra: &str| -> anyhow::Result<u32> {
            match relay(extra)?.relays[0].build_carrier()? {
                Carrier::H2Stream(transport) => Ok(transport.connection_window()),
                Carrier::H1Connect(_) => bail!("wrong carrier"),
            }
        };
        assert_eq!(advertised("")?, DEFAULT_CONNECTION_WINDOW);
        // The default grows with the streams; an explicit value has to be large enough.
        let small = "initial_stream_window = 65536\nmax_concurrent_streams = 64";
        assert_eq!(
            advertised(small)?,
            DEFAULT_CONNECTION_WINDOW.max(4 * 1024 * 1024)
        );
        let exact = format!("{small}\ninitial_connection_window = 4194304");
        assert_eq!(advertised(&exact)?, 4 * 1024 * 1024);
        assert!(
            relay(&exact)?
                .summary()
                .contains("64 KiB per stream, 4096 KiB per session")
        );
        for (invalid, expected) in [
            (
                "initial_stream_window = 65536\nmax_concurrent_streams = 64\ninitial_connection_window = 4194303",
                "at least 4194304 bytes",
            ),
            ("initial_stream_window = 65534", "initial_stream_window"),
            ("initial_stream_window = 16777217", "initial_stream_window"),
            ("initial_connection_window = 1", "initial_connection_window"),
        ] {
            let error = format!("{:#}", relay(invalid).unwrap_err());
            assert!(error.contains(expected), "{invalid}: {error}");
        }
        // They mean nothing to the other carrier.
        let text = format!(
            "[[relays]]\nname = \"r\"\nendpoint = \"https://relay.example\"\ntoken = \"{TOKEN_A}\"\ninitial_stream_window = 65536\n"
        );
        let error = resolve(&text, &Overrides::default()).unwrap_err();
        assert!(format!("{error:#}").contains("only apply to transport"));
        Ok(())
    }

    #[test]
    fn loads_structured_multi_relay_configs() -> anyhow::Result<()> {
        let config = resolve(&multi_config(), &Overrides::default())?;
        assert!(!config.legacy);
        assert_eq!(config.schema_version, 1);
        assert_eq!(config.relays.len(), 3);
        let tokyo = config.relay("tokyo").unwrap();
        assert_eq!(tokyo.region.as_deref(), Some("jp"));
        assert_eq!(tokyo.bootstrap_dns.len(), 2);
        assert_eq!(tokyo.connect_timeout, Duration::from_millis(10_000));
        let osaka = config.relay("osaka").unwrap();
        assert_eq!(osaka.static_addrs, vec!["198.51.100.7:443".parse()?]);
        assert_eq!(osaka.connect_timeout, Duration::from_millis(3000));
        assert_eq!(config.group("jp").unwrap().members, ["tokyo", "osaka"]);
        assert_eq!(
            config.group("us").unwrap().on_failure,
            GroupFailurePolicy::Reject
        );
        assert_eq!(config.inbounds.len(), 2);

        let groups = config.build_groups(&SelectorPolicy::default())?;
        assert_eq!(
            groups["jp"].member_names().collect::<Vec<_>>(),
            ["tokyo", "osaka"]
        );
        Ok(())
    }

    #[test]
    fn loads_h2_stream_relays() -> anyhow::Result<()> {
        let contents = format!(
            r#"
[[relays]]
name = "edge"
transport = "h2-stream"
endpoint = "https://edge.example"
token = "{TOKEN_A}"

[[relays]]
name = "custom"
transport = "h2-stream"
endpoint = "https://custom.example:8443"
token = "{TOKEN_B}"
path = "/assets/v2"
auth_header = "X-Edge-Key"
max_connections = 1
max_concurrent_streams = 64

[[relays]]
name = "legacy"
endpoint = "https://legacy.example"
token = "{TOKEN_B}"
"#
        );
        let config = resolve(&contents, &Overrides::default())?;
        let edge = config.relay("edge").unwrap();
        assert_eq!(edge.transport, TransportKind::H2Stream);
        assert_eq!(edge.path, None);
        assert_eq!(edge.max_connections, None);
        let custom = config.relay("custom").unwrap();
        assert_eq!(custom.path.as_deref(), Some("/assets/v2"));
        assert_eq!(custom.auth_header.as_deref(), Some("X-Edge-Key"));
        assert_eq!(custom.max_connections, Some(1));
        assert_eq!(custom.max_concurrent_streams, Some(64));
        assert_eq!(
            config.relay("legacy").unwrap().transport,
            TransportKind::H1Connect
        );

        for relay in &config.relays {
            let carrier = relay.build_carrier()?;
            let expected = relay.transport == TransportKind::H2Stream;
            assert_eq!(carrier.capabilities().multiplex, expected, "{}", relay.name);
        }
        assert!(matches!(custom.build_carrier()?, Carrier::H2Stream(_)));
        let summary = config.summary();
        assert!(summary.contains("Transport: h2-stream"), "{summary}");
        assert!(summary.contains("Path: /qiankui/v2 (credential header: authorization)"));
        assert!(summary.contains("Path: /assets/v2 (credential header: X-Edge-Key)"));
        assert!(summary.contains("Sessions: up to 1 x 64 streams"));
        assert!(!summary.contains(TOKEN_A) && !summary.contains(TOKEN_B));
        Ok(())
    }

    #[test]
    fn validates_h2_stream_fields() {
        let relay = |transport: &str, extra: &str| {
            format!(
                "[[relays]]\nname = \"a\"\ntransport = \"{transport}\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n{extra}\n"
            )
        };
        let cases = [
            (
                relay("h1-connect", "path = \"/x\""),
                "only apply to transport",
            ),
            (
                relay("h1-connect", "max_connections = 1\nauth_header = \"x-a\""),
                "auth_header, max_connections only apply",
            ),
            (relay("h2-stream", "path = \"x\""), "path must start with"),
            (
                relay("h2-stream", "path = \"/a b\""),
                "path must start with",
            ),
            (
                relay("h2-stream", &format!("path = \"/{}\"", "a".repeat(300))),
                "at most 256 bytes",
            ),
            (relay("h2-stream", "auth_header = \"\""), "auth header"),
            (
                relay("h2-stream", "auth_header = \"bad header\""),
                "auth header",
            ),
            (relay("h2-stream", "max_connections = 0"), "max_connections"),
            (
                relay("h2-stream", "max_connections = 99"),
                "max_connections",
            ),
            (
                relay("h2-stream", "max_concurrent_streams = 0"),
                "max_concurrent_streams",
            ),
        ];
        for (contents, expected) in cases {
            let error = resolve(&contents, &Overrides::default()).expect_err(&contents);
            let rendered = format!("{error:#}");
            assert!(rendered.contains(expected), "{contents}\n=> {rendered}");
            assert!(!rendered.contains(TOKEN_A), "{rendered}");
        }
        assert!(resolve(&relay("h2-stream", "path = \"/\""), &Overrides::default()).is_ok());
    }

    #[test]
    fn direct_failure_policy_is_blocked_only_in_router_builds() {
        let raw = format!(
            "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n\
             [[groups]]\nname = \"g\"\nmembers = [\"a\"]\non_failure = \"direct\"\n\
             [[inbounds]]\nname = \"i\"\nlisten = \"127.0.0.1:1080\"\ngroup = \"g\"\n"
        );
        let result = resolve(&raw, &Overrides::default());
        if cfg!(feature = "router") {
            let error = result.expect_err("router builds must reject direct fallback");
            assert!(error.to_string().contains("router builds"), "{error}");
        } else {
            let config = result.expect("desktop builds allow explicit direct fallback");
            assert_eq!(
                config.group("g").unwrap().on_failure,
                GroupFailurePolicy::Direct
            );
        }
    }

    #[test]
    fn relays_without_groups_form_a_default_group() -> anyhow::Result<()> {
        let config = resolve(
            &format!(
                "listen = \"127.0.0.1:2080\"\n\
                 [[relays]]\nname = \"primary\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n\
                 [[relays]]\nname = \"backup\"\nendpoint = \"https://b.example\"\ntoken = \"{TOKEN_B}\"\n"
            ),
            &Overrides::default(),
        )?;
        assert_eq!(config.groups[0].members, ["primary", "backup"]);
        assert_eq!(config.inbounds[0].listen, "127.0.0.1:2080");
        Ok(())
    }

    #[test]
    fn rejects_mixed_legacy_and_structured_fields() {
        let relays = format!(
            "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n"
        );
        for prefix in [
            "relay = \"https://legacy.example\"\n".to_owned(),
            format!("token = \"{TOKEN_B}\"\n"),
            "insecure = false\n".to_owned(),
        ] {
            let error = resolve(&format!("{prefix}{relays}"), &Overrides::default())
                .expect_err("mixing must fail");
            assert!(error.to_string().contains("cannot be combined"), "{error}");
            assert!(!format!("{error:#}").contains(TOKEN_B));
        }
        let error = resolve(
            &relays,
            &Overrides {
                relay: Some("https://other.example".into()),
                token: Some(TOKEN_B.into()),
                ..Overrides::default()
            },
        )
        .expect_err("single-relay flags must fail");
        assert!(error.to_string().contains("--relay"), "{error}");
    }

    #[test]
    fn validates_structured_configs() {
        let relay = |name: &str| {
            format!(
                "[[relays]]\nname = \"{name}\"\nendpoint = \"https://{name}.example\"\ntoken = \"{TOKEN_A}\"\n"
            )
        };
        let group = |name: &str, members: &str| {
            format!("[[groups]]\nname = \"{name}\"\nmembers = [{members}]\n")
        };
        let inbound = |name: &str, listen: &str, group: &str| {
            format!("[[inbounds]]\nname = \"{name}\"\nlisten = \"{listen}\"\ngroup = \"{group}\"\n")
        };
        let cases = [
            (format!("{}{}", relay("a"), relay("a")), "more than once"),
            (
                format!(
                    "{}{}{}{}",
                    relay("a"),
                    group("g", "\"a\""),
                    group("g", "\"a\""),
                    inbound("i", "127.0.0.1:1080", "g")
                ),
                "group name g is defined more than once",
            ),
            (format!("{}{}", relay("a"), group("g", "")), "no members"),
            (
                format!("{}{}", relay("a"), group("g", "\"b\"")),
                "unknown relay",
            ),
            (
                format!("{}{}", relay("a"), group("g", "\"a\", \"a\"")),
                "more than once",
            ),
            (
                format!(
                    "{}{}{}",
                    relay("a"),
                    group("g", "\"a\""),
                    inbound("i", "127.0.0.1:1", "x")
                ),
                "unknown group",
            ),
            (
                format!(
                    "{}{}{}{}",
                    relay("a"),
                    group("g", "\"a\""),
                    inbound("i", "127.0.0.1:1080", "g"),
                    inbound("j", "127.0.0.1:1080", "g")
                ),
                "more than one inbound",
            ),
            (
                format!(
                    "{}{}{}{}",
                    relay("a"),
                    group("g", "\"a\""),
                    inbound("i", "127.0.0.1:1080", "g"),
                    inbound("i", "127.0.0.1:1081", "g")
                ),
                "more than once",
            ),
            (
                format!(
                    "{}{}{}",
                    relay("a"),
                    group("g", "\"a\""),
                    group("h", "\"a\"")
                ),
                "[[inbounds]] are required",
            ),
            (
                "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\n".to_owned(),
                "exactly one of",
            ),
            (
                format!(
                    "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\ntoken_file = \"t\"\n"
                ),
                "exactly one of",
            ),
            (
                format!(
                    "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\nca_mode = \"custom_only\"\n"
                ),
                "requires `ca`",
            ),
            (
                format!(
                    "[[relays]]\nname = \"a b\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n"
                ),
                "name",
            ),
            (
                format!(
                    "[[relays]]\nname = \"a\"\ntransport = \"quic\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n"
                ),
                "could not parse config",
            ),
        ];
        for (contents, expected) in cases {
            let error = resolve(&contents, &Overrides::default()).expect_err(&contents);
            let rendered = format!("{error:#}");
            assert!(rendered.contains(expected), "{contents}\n=> {rendered}");
            assert!(!rendered.contains(TOKEN_A), "{rendered}");
        }

        // Ephemeral ports may repeat (used by tests).
        let contents = format!(
            "{}{}{}{}",
            relay("a"),
            group("g", "\"a\""),
            inbound("i", "127.0.0.1:0", "g"),
            inbound("j", "127.0.0.1:0", "g")
        );
        assert!(resolve(&contents, &Overrides::default()).is_ok());
    }

    #[test]
    fn changing_the_relay_requires_an_explicit_token() -> anyhow::Result<()> {
        let stored = format!("relay = \"https://stored.example:8443\"\ntoken = \"{TOKEN_A}\"\n");
        let error = resolve(
            &stored,
            &Overrides {
                relay: Some("https://other.example:8443".into()),
                ..Overrides::default()
            },
        )
        .expect_err("stored token must not follow a new relay");
        assert!(error.to_string().contains("--token"), "{error}");
        assert!(!format!("{error:#}").contains(TOKEN_A));

        let same = resolve(
            &stored,
            &Overrides {
                relay: Some("https://stored.example:8443".into()),
                ..Overrides::default()
            },
        )?;
        assert_eq!(same.relays[0].token.expose(), TOKEN_A);

        let explicit = resolve(
            &stored,
            &Overrides {
                relay: Some("https://other.example:8443".into()),
                token: Some(TOKEN_B.into()),
                ..Overrides::default()
            },
        )?;
        assert_eq!(explicit.relays[0].endpoint, "https://other.example:8443");
        assert_eq!(explicit.relays[0].token.expose(), TOKEN_B);
        assert_eq!(explicit.relays[0].token_source, TokenSource::Override);
        Ok(())
    }

    #[test]
    fn group_and_listen_overrides_select_one_listener() -> anyhow::Result<()> {
        let config = resolve(
            &multi_config(),
            &Overrides {
                group: Some("us".into()),
                ..Overrides::default()
            },
        )?;
        assert_eq!(config.inbounds.len(), 1);
        assert_eq!(config.inbounds[0].group, "us");
        assert_eq!(config.inbounds[0].listen, "127.0.0.1:1081");

        let config = resolve(
            &multi_config(),
            &Overrides {
                group: Some("jp".into()),
                listen: Some("127.0.0.1:3000".into()),
                ..Overrides::default()
            },
        )?;
        assert_eq!(config.inbounds[0].listen, "127.0.0.1:3000");

        for overrides in [
            Overrides {
                group: Some("eu".into()),
                ..Overrides::default()
            },
            Overrides {
                listen: Some("127.0.0.1:3000".into()),
                ..Overrides::default()
            },
        ] {
            assert!(resolve(&multi_config(), &overrides).is_err());
        }
        Ok(())
    }

    #[test]
    fn token_files_resolve_relative_paths_and_never_leak() -> anyhow::Result<()> {
        const SECRET: &str = "short-secret";
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("config.toml");
        fs::write(temporary.path().join("good.token"), format!("{TOKEN_A}\n"))?;
        fs::write(temporary.path().join("bad.token"), SECRET)?;
        fs::write(temporary.path().join("ca.pem"), "certificate")?;

        let entry = |token_file: &str| {
            format!(
                "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\nca = \"ca.pem\"\nca_mode = \"custom_only\"\ntoken_file = \"{token_file}\"\n"
            )
        };
        fs::write(&path, entry("good.token"))?;
        let config = ResolvedConfig::load(&path, &Overrides::default())?;
        assert_eq!(config.relays[0].token.expose(), TOKEN_A);
        assert_eq!(config.relays[0].ca, Some(temporary.path().join("ca.pem")));
        assert_eq!(
            config.relays[0].token_source,
            TokenSource::File(temporary.path().join("good.token"))
        );
        let summary = config.summary();
        assert!(summary.contains("[redacted]"), "{summary}");
        assert!(summary.contains("only (pinned)"), "{summary}");
        assert!(!summary.contains(TOKEN_A), "{summary}");

        for token_file in ["bad.token", "missing.token"] {
            fs::write(&path, entry(token_file))?;
            let error = ResolvedConfig::load(&path, &Overrides::default())
                .expect_err("invalid token file must fail");
            let rendered = format!("{error:#} {error:?}");
            assert!(rendered.contains("token_file"), "{rendered}");
            assert!(!rendered.contains(SECRET), "{rendered}");
        }
        Ok(())
    }

    #[test]
    fn summaries_redact_every_token() -> anyhow::Result<()> {
        let config = resolve(&multi_config(), &Overrides::default())?;
        let summary = config.summary();
        assert!(!summary.contains(TOKEN_A) && !summary.contains(TOKEN_B));
        assert!(
            summary.contains("jp: tokyo, osaka (on failure: reject)"),
            "{summary}"
        );
        assert!(
            summary.contains("us: socks5 127.0.0.1:1081 -> group us"),
            "{summary}"
        );
        assert!(!format!("{config:?}").contains(TOKEN_A));
        Ok(())
    }

    #[cfg(feature = "router")]
    #[test]
    fn router_builds_reject_insecure_relays() {
        let contents = format!(
            "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\ninsecure = true\n"
        );
        assert!(resolve(&contents, &Overrides::default()).is_err());
    }

    fn routed_config(routing: &str) -> String {
        format!(
            "{}\n[[inbounds]]\nname = \"lan\"\nkind = \"redirect\"\nlisten = \"0.0.0.0:7892\"\n\
             group = \"jp\"\n\n{routing}",
            multi_config()
        )
    }

    #[test]
    fn builds_a_router_from_rule_files() -> anyhow::Result<()> {
        use crate::{DomainName, routing::FlowContext};

        let directory = tempfile::tempdir()?;
        let base = Some(directory.path());
        fs::write(directory.path().join("cn.txt"), "114.114.0.0/16\n")?;
        fs::write(
            directory.path().join("cn-domains.txt"),
            "# domestic\ncn\nglobal.example\n",
        )?;
        let config = ResolvedConfig::from_toml_str(
            &routed_config(
                r#"
[routing]
direct_cidr_file = "cn.txt"
direct_domain_file = "cn-domains.txt"
direct_domains = ["full:direct.example"]
proxy_domains = ["global.example"]
reject_domains = ["ads.example"]
outbound_mark = 0x51

[[routing.rules]]
source_cidr = "192.168.1.50"
action = "group:us"

[[routing.rules]]
domain = "direct.example"
action = "group:us"
"#,
            ),
            base,
            &Overrides::default(),
        )?;
        assert_eq!(config.outbound_mark(), Some(0x51));
        assert!(
            config
                .relays
                .iter()
                .all(|relay| relay.outbound_mark == Some(0x51))
        );
        let summary = config.summary();
        for expected in [
            "lan: redirect 0.0.0.0:7892 -> group jp",
            "Sniffing: up to 200 ms",
            "Source 192.168.1.50/32 -> group:us",
            "Outbound mark: 0x51",
        ] {
            assert!(summary.contains(expected), "{expected}: {summary}");
        }

        let router = config.build_router()?;
        let decide = |inbound: &str, source: &str, address: &str, domain: Option<&str>| {
            router
                .decide(&FlowContext {
                    src_ip: source.parse().unwrap(),
                    dst_ip: Some(address.parse().unwrap()),
                    dst_port: 443,
                    inbound_name: inbound.to_owned(),
                    sniffed_domain: domain.map(|name| DomainName::parse(name).unwrap()),
                    dns_domain: None,
                    explicit_domain: None,
                })
                .to_string()
        };
        const LAN: &str = "192.168.1.9";
        const PUBLIC: &str = "93.184.216.34";
        // Static relay addresses are known without DNS (here a documentation address,
        // which would be direct anyway; the list itself is what matters).
        let relay_ip: IpAddr = "198.51.100.7".parse()?;
        assert_eq!(router.snapshot().relay_ips(), [relay_ip]);
        assert_eq!(decide("lan", LAN, "114.114.1.1", None), "direct");
        assert_eq!(decide("lan", LAN, PUBLIC, Some("www.site.cn")), "direct");
        assert_eq!(decide("lan", LAN, PUBLIC, Some("x.ads.example")), "reject");
        assert_eq!(decide("lan", "192.168.1.50", PUBLIC, None), "group:us");
        assert_eq!(decide("lan", LAN, PUBLIC, None), "group:jp");
        assert_eq!(decide("us", LAN, PUBLIC, None), "group:us");
        // A listed proxy domain beats the same name in the direct file.
        assert_eq!(
            decide("us", LAN, "114.114.1.1", Some("global.example")),
            "group:us"
        );
        assert_eq!(decide("lan", LAN, PUBLIC, Some("direct.example")), "direct");
        assert_eq!(
            decide("lan", LAN, PUBLIC, Some("www.direct.example")),
            "group:us"
        );
        Ok(())
    }

    #[test]
    fn broken_rule_files_fail_the_start() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("cn.txt");
        for (contents, expected) in [
            ("", "expected at least 1"),
            ("# only a comment\n", "expected at least 1"),
            ("1.2.3.0/24\n<html>\n", "line 2"),
        ] {
            fs::write(&path, contents)?;
            let config = ResolvedConfig::from_toml_str(
                &routed_config("[routing]\ndirect_cidr_file = \"cn.txt\"\n"),
                Some(directory.path()),
                &Overrides::default(),
            )?;
            let rendered = format!("{:#}", config.build_router().unwrap_err());
            assert!(rendered.contains(expected), "{expected}: {rendered}");
            assert!(rendered.contains("cn.txt"), "{rendered}");
        }
        Ok(())
    }

    #[test]
    fn group_override_never_reuses_a_transparent_listen_address() -> anyhow::Result<()> {
        let relay = format!(
            "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n\
             [[inbounds]]\nname = \"lan\"\nkind = \"tproxy\"\nlisten = \"0.0.0.0:7893\"\n\
             group = \"default\"\n"
        );
        let config = resolve(
            &relay,
            &Overrides {
                group: Some("default".to_owned()),
                ..Overrides::default()
            },
        )?;
        assert_eq!(config.inbounds[0].kind, InboundKind::Socks5);
        assert_eq!(config.inbounds[0].listen, DEFAULT_LISTEN);
        Ok(())
    }

    #[test]
    fn legacy_configs_accept_a_routing_section() -> anyhow::Result<()> {
        let config = resolve(
            &format!(
                "relay = \"https://203.0.113.9\"\ntoken = \"{TOKEN_A}\"\n\
                 [routing]\nreject_domains = [\"ads.example\"]\n"
            ),
            &Overrides::default(),
        )?;
        assert!(config.legacy && config.uses_routing());
        let relay_ip: IpAddr = "203.0.113.9".parse()?;
        assert_eq!(config.build_router()?.snapshot().relay_ips(), [relay_ip]);
        Ok(())
    }

    /// A config whose groups are `web` (h1 only) and `main` (with an h2-stream relay).
    fn gateway_config(sections: &str) -> String {
        format!(
            "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN_A}\"\n\
             [[relays]]\nname = \"b\"\ntransport = \"h2-stream\"\nendpoint = \"https://b.example\"\n\
             token = \"{TOKEN_B}\"\n\
             [[groups]]\nname = \"web\"\nmembers = [\"a\"]\n\
             [[groups]]\nname = \"main\"\nmembers = [\"a\", \"b\"]\n\
             [[inbounds]]\nname = \"lan\"\nlisten = \"127.0.0.1:1080\"\ngroup = \"main\"\n\
             {sections}"
        )
    }

    #[test]
    fn dns_requires_h2_members_for_explicit_strict_domain_groups() -> anyhow::Result<()> {
        let rule = "[[routing.rules]]\ndomain = \"region.example\"\naction = \"group:web\"\n";
        let dns = "[dns]\ndomestic_upstreams = [\"192.0.2.53:53\"]\nrelay_group = \"main\"\n";
        let error = resolve(
            &gateway_config(&format!("{rule}{dns}")),
            &Overrides::default(),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        for expected in [
            "group web",
            "on_failure = \"reject\"",
            "domain rule",
            "h2-stream",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        resolve(&gateway_config(rule), &Overrides::default())?;
        Ok(())
    }

    #[test]
    fn dns_and_health_sections_have_working_defaults() -> anyhow::Result<()> {
        let config = resolve(
            &gateway_config(
                "[dns]\ndomestic_upstreams = [\"192.0.2.53:53\"]\nrelay_group = \"main\"\n[health]\n",
            ),
            &Overrides::default(),
        )?;
        assert!(config.uses_routing() && config.routing.is_none());
        let dns = config.dns.as_ref().unwrap();
        assert_eq!(dns.listen, "127.0.0.1:5354");
        assert_eq!(dns.options.local_upstream, "127.0.0.1:53".parse()?);
        assert!(dns.options.filter_aaaa_for_proxy && dns.options.filter_https_rr_for_proxy);
        assert_eq!(dns.options.cache_max_entries, 2048);
        assert_eq!(dns.options.cache_max_bytes, 1_048_576);
        assert_eq!(
            config.health,
            Some(HealthSpec {
                interval: Duration::from_millis(5_000),
                probe_timeout: Duration::from_millis(3_000),
                wan_check_addr: None,
                relay_group: "web".to_owned(),
                fail_threshold: 6,
                recover_threshold: 12,
                heartbeat_command: None,
            })
        );

        let without = resolve(&gateway_config(""), &Overrides::default())?;
        assert!(without.dns.is_none() && without.health.is_none());
        assert!(!without.uses_routing());
        Ok(())
    }

    #[test]
    fn dns_and_health_sections_accept_every_field() -> anyhow::Result<()> {
        let text = gateway_config(
            r#"
[routing]
outbound_mark = 0x51

[dns]
listen = "192.168.1.1:5354"
local_upstream = "192.168.1.1:53"
local_domains = [".corp.example", "Office.Example"]
domestic_upstreams = ["192.0.2.53:53", "192.0.2.54:53"]
relay_group = "main"
filter_aaaa_for_proxy = false
filter_https_rr_for_proxy = false
cache_max_entries = 10
cache_max_bytes = 4096

[health]
interval_ms = 1000
probe_timeout_ms = 500
wan_check_addr = "192.0.2.1:443"
relay_group = "main"
fail_threshold = 2
recover_threshold = 3
heartbeat_command = ["/opt/gateway.sh", "heartbeat"]
"#,
        );
        let config = resolve(&text, &Overrides::default())?;
        let dns = config.dns.as_ref().unwrap();
        assert_eq!(
            dns.options
                .local_domains
                .iter()
                .map(DomainName::as_str)
                .collect::<Vec<_>>(),
            ["corp.example", "office.example"]
        );
        assert_eq!(dns.options.outbound_mark, Some(0x51));
        assert!(!dns.options.filter_aaaa_for_proxy && !dns.options.filter_https_rr_for_proxy);
        let health = config.health.as_ref().unwrap();
        assert_eq!((health.fail_threshold, health.recover_threshold), (2, 3));
        let summary = config.summary();
        for expected in [
            "Listen: 192.168.1.1:5354",
            "Extra local domains: corp.example, office.example",
            "Direct names: 192.0.2.53:53, 192.0.2.54:53",
            "Other names: encrypted, group main",
            "Health: group main every 1000 ms",
            "WAN check: 192.0.2.1:443",
            "Heartbeat command: /opt/gateway.sh",
        ] {
            assert!(summary.contains(expected), "{expected}: {summary}");
        }

        // `--group` asks for one plain SOCKS5 listener and nothing else.
        let single = resolve(
            &text,
            &Overrides {
                group: Some("web".to_owned()),
                ..Overrides::default()
            },
        )?;
        assert!(single.dns.is_none() && single.health.is_none());
        Ok(())
    }

    #[test]
    fn validates_dns_and_health_sections() {
        let upstream = "domestic_upstreams = [\"192.0.2.53:53\"]\nrelay_group = \"main\"";
        for (section, expected) in [
            (
                "[dns]\nrelay_group = \"main\"".to_owned(),
                "domestic_upstreams",
            ),
            (
                "[dns]\ndomestic_upstreams = [\"192.0.2.53:53\"]".to_owned(),
                "h2-stream",
            ),
            (
                "[dns]\ndomestic_upstreams = [\"192.0.2.53:53\"]\nrelay_group = \"nope\""
                    .to_owned(),
                "relay_group nope is not defined",
            ),
            (
                format!("[dns]\n{upstream}\nlisten = \"127.0.0.1:53\""),
                "this DNS server itself",
            ),
            (
                format!("[dns]\n{upstream}\nlisten = \"0.0.0.0:53\""),
                "this DNS server itself",
            ),
            (
                format!("[dns]\n{upstream}\nlisten = \"127.0.0.1:1080\""),
                "already used by inbound lan",
            ),
            (
                format!("[dns]\n{upstream}\nlocal_domains = [\"bad name\"]"),
                "local_domains",
            ),
            (
                format!("[dns]\n{upstream}\ncache_max_entries = 0"),
                "cache_max_entries",
            ),
            ("[health]\ninterval_ms = 0".to_owned(), "interval_ms"),
            (
                "[health]\nprobe_timeout_ms = 60000".to_owned(),
                "probe_timeout_ms",
            ),
            ("[health]\nfail_threshold = 0".to_owned(), "fail_threshold"),
            (
                "[health]\nrecover_threshold = 0".to_owned(),
                "recover_threshold",
            ),
            (
                "[health]\nrelay_group = \"nope\"".to_owned(),
                "relay_group nope is not defined",
            ),
            (
                "[health]\nheartbeat_command = []".to_owned(),
                "heartbeat_command",
            ),
        ] {
            let error =
                resolve(&gateway_config(&section), &Overrides::default()).expect_err(&section);
            let rendered = format!("{error:#}");
            assert!(rendered.contains(expected), "{section}: {rendered}");
        }
    }

    #[test]
    fn transparent_inbounds_need_a_dns_server_beyond_loopback() {
        let check = |kind: Option<&str>, listen: Option<&str>| {
            let inbound = kind.map_or(String::new(), |kind| {
                format!(
                    "[[inbounds]]\nname = \"gateway\"\nkind = \"{kind}\"\n\
                     listen = \"0.0.0.0:7892\"\ngroup = \"main\"\n"
                )
            });
            let listen = listen.map_or(String::new(), |listen| format!("listen = \"{listen}\"\n"));
            resolve(
                &gateway_config(&format!(
                    "{inbound}[dns]\n{listen}domestic_upstreams = [\"192.0.2.53:53\"]\n\
                     relay_group = \"main\"\n"
                )),
                &Overrides::default(),
            )
        };
        // Without `listen`, the default is a loopback address as well.
        let loopback = [
            None,
            Some("127.0.0.1:5354"),
            Some("127.1.2.3:5354"),
            Some("[::1]:5354"),
            Some("[::ffff:127.0.0.1]:5354"),
            Some("LocalHost:5354"),
        ];
        let reachable = [
            Some("0.0.0.0:5354"),
            Some("[::]:5354"),
            Some("192.168.50.1:5354"),
        ];
        for kind in ["redirect", "tproxy"] {
            for listen in loopback {
                let error = check(Some(kind), listen).expect_err(kind);
                let rendered = format!("{error:#}");
                assert!(
                    rendered.contains("0.0.0.0:<port>"),
                    "{listen:?}: {rendered}"
                );
            }
            for listen in reachable {
                check(Some(kind), listen).unwrap();
            }
        }
        for listen in loopback.into_iter().chain(reachable) {
            check(None, listen).unwrap();
        }
    }

    /// The example in the router guide has to work with the defaults of the Merlin script.
    #[test]
    fn the_router_guide_matches_the_merlin_script() -> anyhow::Result<()> {
        const BASE: &str = "/jffs/addons/qiankui";
        const SCRIPT: &str = include_str!("../deploy/merlin/qiankui-merlin.sh");
        let example = |guide: &'static str| {
            let (_, rest) = guide.split_once("```toml\n").unwrap();
            rest.split_once("```").unwrap().0
        };
        let guides = [
            include_str!("../docs/ROUTER.md"),
            include_str!("../docs/zh-CN/ROUTER.md"),
        ];
        let [english, chinese] = guides.map(example);
        assert_eq!(english, chinese);
        for guide in guides {
            assert!(!guide.replace(BASE, "").contains("/jffs/qiankui"));
        }

        let default = |name: &str| {
            let (_, rest) = SCRIPT.split_once(&format!(": \"${{{name}:=")).expect(name);
            rest.split_once('}').unwrap().0
        };
        assert_eq!(default("QK_DIR"), BASE);

        // The files named by the example only exist on a router.
        let directory = tempfile::tempdir()?;
        let base = directory.path().to_str().unwrap();
        for file in ["jp-vps.token", "jp-azure.token", "us-vps.token"] {
            fs::write(directory.path().join(file), TOKEN_A)?;
        }
        fs::create_dir(directory.path().join("rules"))?;
        for file in [
            "azure-ca.pem",
            "rules/direct-cidrs.txt",
            "rules/direct-domains.txt",
        ] {
            fs::write(directory.path().join(file), "")?;
        }
        let config = resolve(&english.replace(BASE, base), &Overrides::default())?;
        let inbound = &config.inbounds[0];
        assert_eq!(inbound.kind.to_string(), default("QK_MODE"));
        assert_eq!(
            inbound.listen,
            format!("0.0.0.0:{}", default("QK_TCP_PORT"))
        );
        assert_eq!(
            config.dns.unwrap().listen,
            format!("0.0.0.0:{}", default("QK_DNS_PORT"))
        );
        Ok(())
    }

    #[test]
    fn a_reload_is_all_or_nothing_down_to_the_shrink_threshold() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let (cidrs, domains) = (
            directory.path().join("cn.txt"),
            directory.path().join("domains.txt"),
        );
        // Both lists have exactly as many entries as asked for.
        let list = |count: usize| -> String {
            (0..count - 1)
                .map(|index| format!("100.{}.{}.0/24\n", 64 + index / 128, index % 128 * 2))
                .chain(["114.114.0.0/16\n".to_owned()])
                .collect()
        };
        let names = |prefix: &str, count: usize| -> String {
            (0..count)
                .map(|index| format!("{prefix}{index}.example\n"))
                .collect()
        };
        fs::write(&cidrs, list(201))?;
        fs::write(&domains, names("old", 200))?;
        let config = ResolvedConfig::from_toml_str(
            &routed_config(
                "[routing]\ndirect_cidr_file = \"cn.txt\"\ndirect_domain_file = \"domains.txt\"\n\
                 direct_domains = [\"inline.example\"]\n",
            ),
            Some(directory.path()),
            &Overrides::default(),
        )?;
        let router = config.build_router()?;
        let discovered: IpAddr = "203.0.113.77".parse()?;
        router.set_relay_ips([discovered]);
        let before = router.snapshot();
        let knows = |name: &str| {
            let name = DomainName::parse(name).unwrap();
            router.snapshot().domains().lookup(&name).is_some()
        };

        // A new, valid domain list must not get in alongside a broken address list.
        let whole = list(300);
        for broken in [
            // Cut off inside a line.
            &whole[..whole.len() / 2 + 3],
            "100.64.0.0/24\n100.64.2.0/",
            "\u{0}\u{1}binary",
            "<html>502 Bad Gateway</html>",
            "",
        ] {
            fs::write(&cidrs, broken)?;
            fs::write(&domains, names("new", 300))?;
            config
                .reload_router(&router)
                .expect_err("a broken address list");
            assert!(Arc::ptr_eq(&before, &router.snapshot()), "{broken:?}");
            assert!(knows("old0.example") && !knows("new0.example"));
            assert_eq!(router.snapshot().relay_ips(), [discovered]);
        }

        // Half of 201 addresses and of 200 listed names, one entry short of it each.
        for (addresses, listed) in [(99, 100), (100, 99)] {
            fs::write(&cidrs, list(addresses))?;
            fs::write(&domains, names("new", listed))?;
            let error = config.reload_router(&router).expect_err("too short");
            assert!(
                format!("{error:#}").contains("expected at least 100"),
                "{error:#}"
            );
            assert!(Arc::ptr_eq(&before, &router.snapshot()));
        }
        fs::write(&cidrs, list(100))?;
        fs::write(&domains, names("new", 100))?;
        config.reload_router(&router)?;
        let after = router.snapshot();
        // The inline name comes on top of the listed ones.
        assert_eq!(
            (after.direct_cidrs().len(), after.domains().len()),
            (100, 101)
        );
        assert!(knows("new0.example") && !knows("old0.example"));
        assert_eq!(after.relay_ips(), [discovered]);

        // Lists below the floor may shrink to a single entry.
        assert_eq!(
            minimum_after_reload(RELOAD_SHRINK_FLOOR),
            RELOAD_SHRINK_FLOOR / 2
        );
        assert_eq!(minimum_after_reload(RELOAD_SHRINK_FLOOR - 1), 1);
        assert_eq!(minimum_after_reload(0), 1);
        Ok(())
    }

    #[test]
    fn reloading_replaces_the_rules_or_keeps_the_old_ones() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let (cidrs, domains) = (
            directory.path().join("cn.txt"),
            directory.path().join("domains.txt"),
        );
        let list = |count: usize| -> String {
            (0..count)
                .map(|index| format!("100.{}.{}.0/24\n", 64 + index / 128, index % 128 * 2))
                .chain(["114.114.0.0/16\n".to_owned()])
                .collect()
        };
        let names = |count: usize| -> String {
            (0..count)
                .map(|index| format!("site{index}.example\n"))
                .collect()
        };
        fs::write(&cidrs, list(200))?;
        fs::write(&domains, names(200))?;
        let config = ResolvedConfig::from_toml_str(
            &routed_config(
                "[routing]\ndirect_cidr_file = \"cn.txt\"\ndirect_domain_file = \"domains.txt\"\n\
                 direct_domains = [\"inline.example\"]\n",
            ),
            Some(directory.path()),
            &Overrides::default(),
        )?;
        assert!(config.routing.as_ref().unwrap().has_rule_files());
        let router = config.build_router()?;
        let discovered: IpAddr = "203.0.113.77".parse()?;
        router.set_relay_ips([discovered]);
        let sizes = || {
            let table = router.snapshot();
            (table.direct_cidrs().len(), table.domains().len())
        };
        assert_eq!(sizes(), (201, 201));

        fs::write(&cidrs, list(150))?;
        fs::write(&domains, names(300))?;
        config.reload_router(&router)?;
        assert_eq!(sizes(), (151, 301));
        assert_eq!(router.snapshot().relay_ips(), [discovered]);

        let foreign = format!("{}8.8.8.0/24\n", list(150));
        let missing = list(150).replace("114.114.0.0/16", "9.9.9.0/24");
        for (bad_cidrs, bad_domains, expected) in [
            ("", names(300), "cn.txt"),
            ("<html>", names(300), "cn.txt"),
            (list(20).as_str(), names(300), "expected at least 75"),
            (foreign.as_str(), names(300), "8.8.8.8"),
            (missing.as_str(), names(300), "114.114.114.114"),
            (list(150).as_str(), String::new(), "domains.txt"),
            (list(150).as_str(), names(100), "expected at least 150"),
            (list(150).as_str(), "bad name!".to_owned(), "domains.txt"),
        ] {
            fs::write(&cidrs, bad_cidrs)?;
            fs::write(&domains, bad_domains)?;
            let error = config.reload_router(&router).expect_err(expected);
            let rendered = format!("{error:#}");
            assert!(rendered.contains(expected), "{expected}: {rendered}");
            assert_eq!(sizes(), (151, 301), "{expected}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_address_tracking_ends_without_host_names() -> anyhow::Result<()> {
        let config = resolve(
            &format!("relay = \"https://[2001:db8::9]\"\ntoken = \"{TOKEN_A}\"\n"),
            &Overrides::default(),
        )?;
        let router = config.build_router()?;
        config.track_relay_addresses(router).await?;

        let config = resolve(
            &format!("relay = \"https://localhost:8443\"\ntoken = \"{TOKEN_A}\"\n"),
            &Overrides::default(),
        )?;
        let router = config.build_router()?;
        assert!(router.snapshot().relay_ips().is_empty());
        tokio::select! {
            result = config.track_relay_addresses(router.clone()) => panic!("{result:?}"),
            () = async {
                while router.snapshot().relay_ips().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        assert!(router.snapshot().relay_ips()[0].is_loopback());
        Ok(())
    }

    #[test]
    fn unknown_fields_are_found_in_every_section() -> anyhow::Result<()> {
        const SECRET: &str = "a-secret-value-0123456789";
        // Every section with one field that exists and one that does not.
        let text = format!(
            r#"schema_version = 1
tokn = "{SECRET}"
relays = [{{ name = "inline", endpont = "x" }}]
"quoted\nkey" = 1

[[groups]]
name = "g"
on_failur = "direct"

[[groups]]
member = []

[[inbounds]]
kind = "socks5"
lisen = "127.0.0.1:1"

[routing]
direct_domains = []
proxy_domain_file = "x"

[[routing.rules]]
action = "direct"
source = "192.0.2.0/24"

[dns]
listen = "127.0.0.1:0"
domestic_upstream = []

[health]
interval = 1

[limits]
max_inbound_connection = 1

[extra]
name = "not looked into"
"#
        );
        let found = unknown_fields(&text)?;
        assert_eq!(
            found,
            [
                "line 2: unknown field `tokn` at the top level",
                "line 3: unknown field `endpont` in [[relays]]",
                "line 4: unknown field `quoted\\nkey` at the top level",
                "line 8: unknown field `on_failur` in [[groups]]",
                "line 11: unknown field `member` in [[groups]]",
                "line 15: unknown field `lisen` in [[inbounds]]",
                "line 19: unknown field `proxy_domain_file` in [routing]",
                "line 23: unknown field `source` in [[routing.rules]]",
                "line 27: unknown field `domestic_upstream` in [dns]",
                "line 30: unknown field `interval` in [health]",
                "line 33: unknown field `max_inbound_connection` in [limits]",
                "line 35: unknown field `extra` at the top level",
            ]
        );

        let error = unknown_fields(&format!("token = \"{SECRET}\" junk")).unwrap_err();
        assert!(!format!("{error:#}").contains(SECRET));
        Ok(())
    }

    /// The files in `deploy/examples` have to load in every build, and must not contain
    /// fields that the schema would silently ignore.
    #[test]
    fn deployment_examples_are_valid() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let base = directory.path();
        fs::create_dir(base.join("rules"))?;
        for file in ["jp-vps.token", "jp-azure.token", "us-vps.token"] {
            fs::write(base.join(file), TOKEN_A)?;
        }
        for (file, contents) in [
            ("azure-ca.pem", ""),
            ("rules/direct-cidrs.txt", "114.114.0.0/16\n"),
            ("rules/direct-domains.txt", "cn\n"),
        ] {
            fs::write(base.join(file), contents)?;
        }
        // Installed paths only exist on the target, so they become relative to `base`.
        let load = |example: &str, installed: &str| {
            let text = example.replace(&format!("\"{installed}/"), "\"");
            assert_eq!(unknown_fields(&text)?, Vec::<String>::new());
            let config = ResolvedConfig::from_toml_str(&text, Some(base), &Overrides::default())?;
            assert_eq!(config.schema_version, CURRENT_SCHEMA_VERSION);
            config.build_router()?;
            for (group, members) in [("auto", &["jp-vps", "jp-azure"][..]), ("us", &["us-vps"])] {
                let group = config.group(group).unwrap();
                assert_eq!(group.members, members);
                assert_eq!(group.on_failure, GroupFailurePolicy::Reject);
            }
            anyhow::Ok(config)
        };
        let inbounds = |config: &ResolvedConfig| -> Vec<String> {
            let describe = |inbound: &InboundSpec| {
                format!("{} {} {}", inbound.kind, inbound.listen, inbound.group)
            };
            config.inbounds.iter().map(describe).collect()
        };

        let router = load(
            include_str!("../deploy/examples/router-merlin.toml"),
            "/jffs/addons/qiankui",
        )?;
        assert_eq!(
            inbounds(&router),
            ["redirect 0.0.0.0:7892 auto", "socks5 192.168.50.1:1081 us"]
        );
        // One session pool can carry every connection that the inbound admits.
        for relay in &router.relays {
            let streams = relay.max_connections.unwrap() * relay.max_concurrent_streams.unwrap();
            assert_eq!(streams, router.limits.max_inbound_connections);
        }
        assert!(router.routing.as_ref().unwrap().has_rule_files());
        assert_eq!(router.dns.as_ref().unwrap().listen, "0.0.0.0:5354");
        let heartbeat = router.health.unwrap().heartbeat_command.unwrap();
        assert_eq!(heartbeat, ["qiankui-merlin.sh", "heartbeat"]);

        let mac = load(
            include_str!("../deploy/examples/mac-gateway.toml"),
            "/usr/local/etc/qiankui",
        )?;
        assert_eq!(
            inbounds(&mac),
            ["socks5 0.0.0.0:1080 auto", "socks5 0.0.0.0:1081 us"]
        );
        assert!(mac.routing.as_ref().unwrap().has_rule_files());
        assert_eq!(mac.dns.as_ref().unwrap().listen, "0.0.0.0:5354");
        assert!(mac.health.is_some());

        let desktop = load(
            include_str!("../deploy/examples/desktop-multi-region.toml"),
            "~/.config/qiankui",
        )?;
        assert_eq!(
            inbounds(&desktop),
            ["socks5 127.0.0.1:1080 auto", "socks5 127.0.0.1:1081 us"]
        );
        assert!(!desktop.uses_routing());
        Ok(())
    }

    #[test]
    fn rules_digest_tracks_loaded_rule_files_across_reload() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let cidrs = temporary.path().join("direct-cidrs.txt");
        let domains = temporary.path().join("direct-domains.txt");
        fs::write(&cidrs, "114.114.114.114/32\n223.5.5.5/32\n")?;
        fs::write(&domains, "cn.example\n")?;

        let config_text = format!(
            r#"
[[relays]]
name = "r"
endpoint = "https://192.0.2.1:8443"
token = "a-rules-digest-test-token-012345"

[[groups]]
name = "auto"
members = ["r"]

[[inbounds]]
name = "lan"
kind = "socks5"
listen = "127.0.0.1:1080"
group = "auto"

[routing]
direct_cidr_file = "{}"
direct_domain_file = "{}"
"#,
            cidrs.display(),
            domains.display(),
        );
        let config = ResolvedConfig::from_toml_str(
            &config_text,
            Some(temporary.path()),
            &Overrides::default(),
        )?;
        let (router, initial_digest) = config.build_router_with_digest()?;
        let initial_digest = initial_digest.expect("rule files produce a digest");
        assert_eq!(initial_digest.len(), 64);
        assert!(initial_digest.bytes().all(|b| b.is_ascii_hexdigit()));

        fs::write(&cidrs, "114.114.114.114/32\n223.5.5.5/32\n1.0.1.0/24\n")?;
        let updated_digest = config
            .reload_router_with_digest(&router)?
            .expect("updated rule files produce a digest");
        assert_ne!(updated_digest, initial_digest);
        assert_eq!(updated_digest.len(), 64);

        // A corrupt reload fails without changing the router table.
        fs::write(&cidrs, "not-a-cidr\n")?;
        assert!(config.reload_router_with_digest(&router).is_err());
        assert!(
            router
                .snapshot()
                .direct_cidrs()
                .contains("1.0.1.5".parse()?)
        );
        Ok(())
    }
}
