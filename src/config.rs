use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::{Host, Url};

use crate::{
    auth::Token,
    bootstrap::{BootstrapOptions, BootstrapResolver},
    error::TransportError,
    routing::{
        CidrTable, DomainRuleSet, DomainRuleSetBuilder, IpCidr, RouteAction, Router, RoutingTable,
        SourceRule, read_rule_file,
    },
    selector::{GroupFailurePolicy, RelayGroup, SelectorPolicy},
    sniff::DEFAULT_SNIFF_TIMEOUT,
    transport::{
        self, CaMode, Carrier, DEFAULT_AUTH_HEADER, DEFAULT_PATH, H2StreamOptions,
        H2StreamTransport, HttpConnectOptions, HttpConnectTransport,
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
/// Schema version written by this build. Unknown fields are ignored on load so an older
/// binary can still read a config written by a newer one.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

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
        if self.schema_version == 0 {
            bail!("schema_version must be at least 1");
        }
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
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect()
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

    fn load_domains(&self) -> anyhow::Result<DomainRuleSet> {
        let mut builder = self.inline_domains()?;
        if let Some(path) = &self.direct_domain_file {
            let max_bytes = DomainRuleSet::DEFAULT_MAX_BYTES;
            read_rule_file(path, max_bytes)
                .map_err(anyhow::Error::from)
                .and_then(|text| Ok(builder.add_text(&text, max_bytes, &RouteAction::Direct)?))
                .with_context(|| format!("direct_domain_file {}", path.display()))?;
        }
        Ok(builder.build())
    }

    fn load_direct_cidrs(&self) -> anyhow::Result<CidrTable> {
        let Some(path) = &self.direct_cidr_file else {
            return Ok(CidrTable::default());
        };
        let max_bytes = CidrTable::DEFAULT_MAX_BYTES;
        read_rule_file(path, max_bytes)
            .map_err(anyhow::Error::from)
            .and_then(|text| {
                let table = CidrTable::parse_text(&text, max_bytes)?;
                // A truncated download must not pass as "nothing is domestic".
                table.validate_sentinels(&[], &[], 1)?;
                Ok(table)
            })
            .with_context(|| format!("direct_cidr_file {}", path.display()))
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
    /// `None` when there is no `[routing]` section; SOCKS5 inbounds then relay
    /// everything.
    pub routing: Option<RoutingSpec>,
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
        let routing = raw
            .routing
            .take()
            .map(|routing| RoutingSpec::resolve(routing, base_dir))
            .transpose()
            .context("[routing]")?;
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
            routing: None,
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
            routing: None,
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

    pub fn relay(&self, name: &str) -> Option<&RelaySpec> {
        self.relays.iter().find(|relay| relay.name == name)
    }

    pub fn group(&self, name: &str) -> Option<&GroupSpec> {
        self.groups.iter().find(|group| group.name == name)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema_version == 0 {
            bail!("schema_version must be at least 1");
        }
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
            let ephemeral = inbound.listen.rsplit(':').next() == Some("0");
            if !ephemeral && !listens.insert(inbound.listen.to_ascii_lowercase()) {
                bail!(
                    "listen address {} is used by more than one inbound",
                    inbound.listen
                );
            }
        }
        if let Some(routing) = &self.routing {
            routing.validate(&group_names).context("[routing]")?;
        }
        Ok(())
    }

    /// The Linux `SO_MARK` for every connection this client opens.
    pub fn outbound_mark(&self) -> Option<u32> {
        self.routing
            .as_ref()
            .and_then(|routing| routing.outbound_mark)
    }

    /// Whether any inbound needs a [`Router`].
    ///
    /// Without a `[routing]` section, SOCKS5 inbounds use their group for everything.
    pub fn uses_routing(&self) -> bool {
        self.routing.is_some()
            || self
                .inbounds
                .iter()
                .any(|inbound| inbound.kind.is_transparent())
    }

    /// Loads the rule files and builds the router shared by every routed inbound.
    pub fn build_router(&self) -> anyhow::Result<Router> {
        let mut table = RoutingTable::new(DEFAULT_NAME)
            .with_relay_ips(self.relays.iter().flat_map(RelaySpec::fixed_ips));
        for inbound in &self.inbounds {
            table = table.with_default_group(&inbound.name, &inbound.group);
        }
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
            table = table
                .with_source_rules(source_rules)
                .with_domains(routing.load_domains().context("[routing]")?)
                .with_direct_cidrs(routing.load_direct_cidrs().context("[routing]")?);
        }
        Ok(Router::new(table))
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
        out
    }
}

fn parse_raw(contents: &str) -> Result<RawConfig, String> {
    // The TOML error is not chained: its rendering quotes source lines, which would
    // print a bearer token.
    toml::from_str(contents).map_err(|error| crate::auth::toml_error_location(contents, &error))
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
            "schema_version = 7\n\
             relay = \"https://relay.example:8443\"\n\
             token = \"a-valid-token-with-enough-bytes\"\n\
             future_option = \"ignored\"\n",
        )?;
        assert_eq!(ClientConfig::load(&path)?.schema_version, 7);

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
schema_version = 2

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
    fn loads_structured_multi_relay_configs() -> anyhow::Result<()> {
        let config = resolve(&multi_config(), &Overrides::default())?;
        assert!(!config.legacy);
        assert_eq!(config.schema_version, 2);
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
}
