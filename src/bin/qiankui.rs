use std::{
    fs,
    io::{self, Read, Write as _},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use clap::{Args as ClapArgs, Parser, Subcommand};
#[cfg(feature = "client-update")]
use qiankui::update::{self, UpdateStatus};
use qiankui::{
    TransportError,
    auth::Token,
    check::{self, CheckOptions},
    config::{
        self, CURRENT_SCHEMA_VERSION, ClientConfig, HealthSpec, LOOPBACK_DNS_HINT, Overrides,
        ResolvedConfig,
    },
    dns::{DnsListeners, DnsServer},
    health::{HealthMonitor, HealthOptions, Heartbeat, SharedPhase},
    inbound::{
        self, DEFAULT_DIRECT_TIMEOUT, DirectDialer, RoutedOpener, SelfListeners, TransparentHandler,
    },
    limits::DropReporter,
    routing::{Router, RoutingTable},
    runtime::{HangupSignal, shutdown_signal},
    selector::{RelayGroup, SelectorPolicy},
    socket, socks5,
    status::{
        self, GroupStatus, InboundStatus, RingLog, STATUS_FILE_ENV, STATUS_INTERVAL, StatusSnapshot,
    },
    transport::HttpConnectTransport,
};
use tokio::task::JoinSet;

#[derive(Parser)]
#[command(name = "qiankui", version, about = "Qiankui local proxy client")]
struct Args {
    /// Path to client config file (or set QIANKUI_CONFIG)
    #[arg(short, long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Write a runtime status snapshot to this file while running, and read it for
    /// `qiankui status` (or set QIANKUI_STATUS_FILE; nothing is written by default)
    #[arg(long, global = true, value_name = "PATH")]
    status_file: Option<PathBuf>,

    #[command(flatten)]
    proxy: ProxyOptions,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Clone, Default, ClapArgs)]
struct ProxyOptions {
    /// Local SOCKS5 listen address
    #[arg(long, global = true)]
    listen: Option<String>,

    /// Relay HTTPS endpoint URL
    #[arg(long, global = true)]
    relay: Option<String>,

    /// Bearer token (prefer config file or QIANKUI_TOKEN over CLI flags)
    #[arg(long, global = true)]
    token: Option<String>,

    /// Custom CA or self-signed certificate PEM path
    #[arg(long, global = true)]
    ca: Option<PathBuf>,

    /// Disable TLS certificate verification (local testing only)
    #[arg(long, global = true)]
    #[cfg_attr(feature = "router", arg(hide = true))]
    insecure: bool,

    /// Connection timeout in milliseconds
    #[arg(long, global = true)]
    connect_timeout: Option<u64>,

    /// Serve a single SOCKS5 listener for this relay group
    #[arg(long, global = true)]
    group: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the configured local listeners (default when no subcommand is given)
    Run,
    /// Manage local client configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Validate the configuration and its rule files without starting anything
    Check {
        /// Also connect to every relay and verify its certificate and the token
        #[arg(long)]
        probe_relays: bool,

        /// Time limit for each relay probe, from 1 to 60 seconds
        #[arg(long, value_name = "N", default_value_t = 5)]
        timeout_secs: u64,

        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the status of a running client from its status file
    Status,
    /// Check for and install signed client updates
    #[cfg(feature = "client-update")]
    Update {
        /// Check for an available update without installing it
        #[arg(long)]
        check: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Create or replace the local configuration file
    Init {
        /// Read bearer token from standard input
        #[arg(long)]
        token_stdin: bool,

        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
    },
    /// Display stored configuration with tokens redacted
    Show,
    /// Print the active configuration file path
    Path,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let failure = match &args.command {
        #[cfg(feature = "client-update")]
        Some(Command::Update { .. }) => "Qiankui update failed",
        Some(Command::Check { .. }) => "Qiankui check failed",
        Some(Command::Status) => "Qiankui status unavailable",
        _ => "Qiankui failed to start",
    };
    match dispatch(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{failure}: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(args: Args) -> anyhow::Result<()> {
    let Args {
        config,
        status_file,
        proxy,
        command,
    } = args;
    let status_file = status_file.or_else(|| std::env::var_os(STATUS_FILE_ENV).map(PathBuf::from));
    if cfg!(feature = "router") && proxy.insecure {
        bail!("--insecure is not supported in router builds");
    }
    match command {
        #[cfg(feature = "client-update")]
        Some(Command::Update { check }) => handle_update(check),
        Some(Command::Config { command }) => {
            let config_path = config.map(Ok).unwrap_or_else(config::default_path)?;
            handle_config(command, &config_path, proxy)
        }
        Some(Command::Check {
            probe_relays,
            timeout_secs,
            json,
        }) => {
            let config_path = config.map(Ok).unwrap_or_else(config::default_path)?;
            let options = CheckOptions {
                overrides: overrides(proxy, std::env::var("QIANKUI_TOKEN").ok()),
                probe_timeout: probe_relays.then(|| Duration::from_secs(timeout_secs.clamp(1, 60))),
            };
            let report = check::check(&config_path, &options).await;
            let text = if json {
                report.to_json()
            } else {
                report.render()
            };
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
                .context("could not print the report")?;
            // Returning would wait for a system DNS lookup that outlived its probe.
            std::process::exit(if report.is_ok() { 0 } else { 1 });
        }
        Some(Command::Status) => show_status(status_file.as_deref()),
        Some(Command::Run) | None => {
            let config_path = config.map(Ok).unwrap_or_else(config::default_path)?;
            run_proxy(&config_path, proxy, status_file).await
        }
    }
}

#[cfg(feature = "client-update")]
fn handle_update(check_only: bool) -> anyhow::Result<()> {
    match update::update(check_only)? {
        UpdateStatus::UpToDate { current, latest } if current == latest => {
            println!("qiankui {current} is already up to date.");
        }
        UpdateStatus::UpToDate { current, latest } => {
            println!(
                "Local version {current} is newer than the signed stable release {latest}; no changes made."
            );
        }
        UpdateStatus::Available { current, latest } => {
            println!(
                "Update available: {latest} (current: {current}); manifest signature verified."
            );
        }
        UpdateStatus::ManagedByHomebrew { current, latest } => {
            println!(
                "Update available: {latest} (current: {current}). This installation is managed by Homebrew; run:"
            );
            println!("brew upgrade ProgrammerAsahi/qiankui/qiankui");
        }
        UpdateStatus::Updated { previous, current } => {
            println!("Updated qiankui from {previous} to {current}.");
        }
    }
    Ok(())
}

fn handle_config(
    command: ConfigCommand,
    config_path: &Path,
    options: ProxyOptions,
) -> anyhow::Result<()> {
    match command {
        ConfigCommand::Init { token_stdin, force } => {
            let config = new_config(options, token_stdin)?;
            validate_transport(&config)?;
            config.save(config_path, force)?;
            println!("Saved configuration to {}", config_path.display());
        }
        ConfigCommand::Show => {
            if !config_path.exists() {
                bail!(
                    "config {} does not exist; run `qiankui config init --relay <url>`",
                    config_path.display()
                );
            }
            let config = ResolvedConfig::load(config_path, &Overrides::default())?;
            println!("Config: {}", config_path.display());
            print!("{}", config.summary());
        }
        ConfigCommand::Path => println!("{}", config_path.display()),
    }
    Ok(())
}

fn new_config(options: ProxyOptions, token_stdin: bool) -> anyhow::Result<ClientConfig> {
    let relay = options
        .relay
        .context("relay is required; pass --relay when initializing config")?;
    let token = read_token(options.token, token_stdin)?;
    let ca = options
        .ca
        .map(|path| {
            fs::canonicalize(&path)
                .with_context(|| format!("could not resolve CA file {}", path.display()))
        })
        .transpose()?;

    Ok(ClientConfig {
        schema_version: CURRENT_SCHEMA_VERSION,
        relay,
        token,
        listen: options
            .listen
            .unwrap_or_else(|| "127.0.0.1:1080".to_owned()),
        ca,
        insecure: options.insecure,
        connect_timeout_ms: options.connect_timeout.unwrap_or(10_000),
    })
}

fn read_token(argument: Option<String>, token_stdin: bool) -> anyhow::Result<String> {
    if argument.is_some() && token_stdin {
        bail!("--token and --token-stdin cannot be used together");
    }
    if token_stdin {
        let mut value = String::new();
        io::stdin()
            .read_to_string(&mut value)
            .context("could not read token from standard input")?;
        return Ok(value.trim_end_matches(['\r', '\n']).to_owned());
    }
    if let Some(value) = argument.or_else(|| std::env::var("QIANKUI_TOKEN").ok()) {
        return Ok(value);
    }
    rpassword::prompt_password("Bearer token (input hidden): ").context("could not read token")
}

fn show_status(status_file: Option<&Path>) -> anyhow::Result<()> {
    let Some(path) = status_file else {
        bail!("no status file configured; pass --status-file <path> or set {STATUS_FILE_ENV}");
    };
    let snapshot = match status::read_snapshot(path) {
        Ok(snapshot) => snapshot,
        Err(error) if error.kind() == io::ErrorKind::NotFound => bail!(
            "no status file at {}; is qiankui running with `--status-file {}`?",
            path.display(),
            path.display()
        ),
        Err(error) => {
            return Err(error).with_context(|| format!("could not read {}", path.display()));
        }
    };
    print!("{}", snapshot.render(status::unix_now()));
    Ok(())
}

/// Collects runtime state for the status file.
struct StatusReporter {
    path: PathBuf,
    started: Instant,
    started_at_unix: u64,
    log: Arc<RingLog>,
    active: Arc<AtomicUsize>,
    groups: Vec<Arc<RelayGroup>>,
    inbounds: Vec<InboundStatus>,
    health: Option<SharedPhase>,
    rules_generation: u64,
    rules_reload_attempts: u64,
    rules_reload_error: Option<&'static str>,
    rules_digest: Option<String>,
    last_groups: Vec<GroupStatus>,
    last_error: Option<String>,
}

impl StatusReporter {
    fn snapshot(&mut self, running: bool) -> StatusSnapshot {
        let groups: Vec<_> = self
            .groups
            .iter()
            .map(|group| GroupStatus::from_group(group))
            .collect();
        for change in status::health_changes(&self.last_groups, &groups) {
            self.log.warn(&change);
        }
        self.last_groups.clone_from(&groups);
        StatusSnapshot {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            running,
            started_at_unix: self.started_at_unix,
            updated_at_unix: status::unix_now(),
            uptime_secs: self.started.elapsed().as_secs(),
            active_connections: self.active.load(Ordering::Relaxed) as u64,
            rules_generation: self.rules_generation,
            rules_reload_attempts: self.rules_reload_attempts,
            rules_reload_ok: self.rules_reload_error.is_none(),
            rules_reload_error: self.rules_reload_error.map(str::to_owned),
            rules_digest: self.rules_digest.clone(),
            health_phase: self.health.as_ref().map(SharedPhase::get),
            groups,
            inbounds: self.inbounds.clone(),
            recent_events: self.log.entries(),
        }
    }

    /// Writes a fresh snapshot, reporting each distinct write error once.
    fn write(&mut self, running: bool) {
        let snapshot = self.snapshot(running);
        match status::write_snapshot(&self.path, &snapshot) {
            Ok(()) => self.last_error = None,
            Err(error) => {
                let error = error.to_string();
                if self.last_error.as_ref() != Some(&error) {
                    eprintln!(
                        "Warning: could not write status file {}: {error}",
                        self.path.display()
                    );
                    self.last_error = Some(error);
                }
            }
        }
    }
}

fn describe_table(table: &RoutingTable) -> String {
    format!(
        "routing table: {} direct ranges, {} domain rules, {} KiB",
        table.direct_cidrs().len(),
        table.domains().len(),
        table.approx_bytes().div_ceil(1024)
    )
}

/// Handles `SIGHUP`: loads the rule files again. A broken file changes nothing.
///
/// Without rule files there is nothing to load, which counts as a successful reload, so
/// that whoever sent the signal can see that it was handled.
fn reload_rules(
    config: &ResolvedConfig,
    router: Option<&Router>,
    log: &RingLog,
) -> Result<Option<String>, &'static str> {
    let rule_files = config
        .routing
        .as_ref()
        .is_some_and(|routing| routing.has_rule_files());
    let Some(router) = router.filter(|_| rule_files) else {
        log.info("SIGHUP: no rule files to reload");
        return Ok(None);
    };
    match config.reload_router_with_digest(router) {
        Ok(digest) => {
            log.info(&format!("reloaded {}", describe_table(&router.snapshot())));
            Ok(digest)
        }
        Err(_) => {
            // Parser errors can contain file contents and paths.
            let summary = "Rule files could not be loaded or failed validation";
            let message = format!("reload failed, keeping the current rules: {summary}");
            eprintln!("{message}");
            log.error(&message);
            Err(summary)
        }
    }
}

/// Starts the health monitor on its own thread.
fn start_health(
    spec: &HealthSpec,
    mark: Option<u32>,
    local_listeners: Vec<SocketAddr>,
    dns_listener: Option<SocketAddr>,
    group: Arc<RelayGroup>,
    log: Arc<RingLog>,
) -> anyhow::Result<HealthMonitor> {
    HealthMonitor::start(
        HealthOptions {
            interval: spec.interval,
            probe_timeout: spec.probe_timeout,
            wan_check_addr: spec.wan_check_addr,
            local_listeners,
            dns_listener,
            fail_threshold: spec.fail_threshold,
            recover_threshold: spec.recover_threshold,
            outbound_mark: mark,
        },
        group,
        tokio::runtime::Handle::current(),
        match &spec.heartbeat_command {
            Some(command) => Heartbeat::Command(command.clone()),
            None => Heartbeat::Disabled,
        },
        Some(log),
    )
    .context("could not start the health monitor")
}

async fn run_proxy(
    config_path: &Path,
    options: ProxyOptions,
    status_file: Option<PathBuf>,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let started_at_unix = status::unix_now();
    let config = resolve_config(config_path, options)?;
    for relay in config.relays.iter().filter(|relay| relay.insecure) {
        eprintln!(
            "Warning: TLS certificate verification is disabled for relay {}; use only for local testing.",
            relay.name
        );
    }

    let groups = Arc::new(config.build_groups(&SelectorPolicy::default())?);
    let mark = config.outbound_mark();
    socket::check_mark(mark)
        .context("could not set outbound_mark (CAP_NET_ADMIN is required on Linux)")?;
    let (router, initial_rules_digest) = if config.uses_routing() {
        let (router, digest) = config.build_router_with_digest()?;
        (Some(router), digest)
    } else {
        (None, None)
    };
    // Bind every listener before serving any, so a bad address fails the whole start.
    let mut listeners = Vec::with_capacity(config.inbounds.len());
    for inbound in &config.inbounds {
        let listener = inbound::bind(inbound.kind, &inbound.listen)
            .await
            .with_context(|| {
                format!(
                    "inbound {}: could not listen on {}",
                    inbound.name, inbound.listen
                )
            })?;
        let group = groups[&inbound.group].clone();
        println!(
            "Qiankui {} listening on {} -> group {} [{}]",
            inbound.kind,
            listener.local_addr()?,
            inbound.group,
            group.member_names().collect::<Vec<_>>().join(", ")
        );
        listeners.push((inbound, listener, group));
    }
    let addresses = listeners
        .iter()
        .map(|(_, listener, _)| listener.local_addr())
        .collect::<io::Result<Vec<_>>>()?;
    let transparent = config.has_transparent_inbound();
    let dns_listeners = match &config.dns {
        Some(dns) => {
            let bound = DnsListeners::bind(&dns.listen)
                .await
                .with_context(|| format!("dns: could not listen on {}", dns.listen))?;
            let address = bound.local_addr()?;
            // The configuration was checked already, but a host name is only known now.
            if transparent && address.ip().to_canonical().is_loopback() {
                bail!(
                    "dns: {} is a loopback address, {LOOPBACK_DNS_HINT}",
                    dns.listen
                );
            }
            println!(
                "Qiankui dns listening on {address} -> group {}",
                dns.relay_group
            );
            Some((dns, bound, address))
        }
        None => None,
    };
    // Installed before the client reports that it runs: the default action of an
    // unhandled SIGHUP ends the process.
    let mut hangup = HangupSignal::new().context("could not install SIGHUP handler")?;

    let log = Arc::new(RingLog::default());
    let active = Arc::new(AtomicUsize::new(0));
    log.info(&format!("qiankui {} started", env!("CARGO_PKG_VERSION")));
    let mut inbounds = Vec::with_capacity(listeners.len());
    for ((spec, _, _), address) in listeners.iter().zip(&addresses) {
        let listen = address.to_string();
        log.info(&format!(
            "inbound {} ({}) listening on {listen} -> group {}",
            spec.name, spec.kind, spec.group
        ));
        inbounds.push(InboundStatus {
            name: spec.name.clone(),
            kind: spec.kind.to_string(),
            listen,
            group: spec.group.clone(),
        });
    }
    if let Some(router) = &router {
        log.info(&describe_table(&router.snapshot()));
    }
    let health = match &config.health {
        Some(spec) => {
            // The heartbeat redirects traffic to every transparent inbound and to the DNS
            // server, so all of them have to work. Other inbounds only matter by themselves.
            let mut local: Vec<_> = listeners
                .iter()
                .zip(&addresses)
                .filter(|((inbound, _, _), _)| !transparent || inbound.kind.is_transparent())
                .map(|(_, address)| *address)
                .collect();
            let dns = dns_listeners.as_ref().map(|(_, _, address)| *address);
            local.extend(dns);
            let group = groups[&spec.relay_group].clone();
            Some(start_health(spec, mark, local, dns, group, log.clone())?)
        }
        None => None,
    };
    let mut reporter = status_file.map(|path| {
        let mut group_names: Vec<_> = groups.keys().collect();
        group_names.sort();
        StatusReporter {
            path,
            started,
            started_at_unix,
            log: log.clone(),
            active: active.clone(),
            groups: group_names
                .into_iter()
                .map(|name| groups[name].clone())
                .collect(),
            inbounds,
            health: health.as_ref().map(HealthMonitor::shared_phase),
            rules_generation: 1,
            rules_reload_attempts: 0,
            rules_reload_error: None,
            rules_digest: initial_rules_digest,
            last_groups: Vec::new(),
            last_error: None,
        }
    });
    if let Some(reporter) = &mut reporter {
        reporter.last_groups = reporter
            .groups
            .iter()
            .map(|group| GroupStatus::from_group(group))
            .collect();
        reporter.write(true);
    }

    let mut servers = JoinSet::new();
    let mut own_addresses = addresses;
    let mut dns_map = None;
    if let (Some((dns, bound, address)), Some(router)) = (dns_listeners, &router) {
        own_addresses.push(address);
        log.info(&format!(
            "dns listening on {address} -> group {}",
            dns.relay_group
        ));
        let server = DnsServer::new(
            dns.options.clone(),
            router.clone(),
            groups[&dns.relay_group].clone(),
            Some(log.clone()),
        )
        .with_groups(groups.values());
        let server = Arc::new(server);
        dns_map = Some(server.ip_map());
        servers.spawn(async move { ("dns".to_owned(), server.serve(bound).await) });
    }
    let self_listeners = SelfListeners::new(own_addresses);
    let dialer =
        Arc::new(DirectDialer::new(DEFAULT_DIRECT_TIMEOUT, self_listeners.clone()).with_mark(mark));
    for (spec, listener, group) in listeners {
        let name = spec.name.clone();
        let active = active.clone();
        let limits = config.limits.clone();
        let drops = DropReporter::new(&name, Some(log.clone()));
        let opener = router
            .clone()
            .map(|router| RoutedOpener::new(&name, router, groups.clone(), dialer.clone()));
        match opener {
            Some(opener) if spec.kind.is_transparent() => {
                let mut handler = TransparentHandler::new(
                    opener,
                    self_listeners.clone(),
                    spec.sniff_timeout,
                    limits,
                )
                .with_log(log.clone());
                if let Some(map) = &dns_map {
                    handler = handler.with_dns_map(map.clone());
                }
                let kind = spec.kind;
                servers.spawn(async move {
                    let handler = Arc::new(handler);
                    let result = inbound::serve_transparent(listener, kind, handler, active).await;
                    (name, result)
                });
            }
            // Only an explicit [routing] section changes how SOCKS5 requests are served.
            Some(opener) if config.routing.is_some() => {
                servers.spawn(async move {
                    let opener = Arc::new(opener);
                    let result =
                        socks5::serve_counted(listener, opener, limits, active, drops).await;
                    (name, result)
                });
            }
            _ => {
                servers.spawn(async move {
                    let result =
                        socks5::serve_counted(listener, group, limits, active, drops).await;
                    (name, result)
                });
            }
        }
    }
    let relay_addresses = async {
        if let Some(router) = router.clone() {
            config.track_relay_addresses(router).await?;
        }
        std::future::pending::<Result<(), TransportError>>().await
    };
    tokio::pin!(relay_addresses);
    let mut ticker = tokio::time::interval(STATUS_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.reset();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let outcome = loop {
        tokio::select! {
            Some(finished) = servers.join_next() => {
                servers.abort_all();
                break Err(match finished {
                    Err(error) => anyhow::Error::new(error).context("server task failed"),
                    Ok((name, Err(error))) => {
                        anyhow::Error::new(error).context(format!("listener {name} stopped"))
                    }
                    Ok((name, Ok(()))) => anyhow::anyhow!("listener {name} stopped unexpectedly"),
                });
            }
            _ = ticker.tick(), if reporter.is_some() => {
                if let Some(reporter) = &mut reporter {
                    reporter.write(true);
                }
            }
            // Runs between two polls of `relay_addresses`, so neither loses an update.
            () = hangup.recv() => {
                let result = reload_rules(&config, router.as_ref(), &log);
                if let Some(reporter) = &mut reporter {
                    reporter.rules_reload_attempts += 1;
                    match result {
                        Ok(digest) => {
                            reporter.rules_generation += 1;
                            reporter.rules_digest = digest;
                            reporter.rules_reload_error = None;
                        }
                        Err(error) => {
                            reporter.rules_reload_error = Some(error);
                        }
                    }
                    reporter.write(true);
                }
            }
            result = &mut relay_addresses => {
                servers.abort_all();
                break result.context("could not track relay addresses");
            }
            () = &mut shutdown => {
                servers.abort_all();
                while servers.join_next().await.is_some() {}
                break Ok(());
            }
        }
    };
    // First, so that no heartbeat outlives the listeners for longer than necessary. The
    // thread ends within moments; at most it has to kill a stuck heartbeat command.
    if let Some(health) = health {
        health.stop();
    }
    match &outcome {
        Ok(()) => log.info("qiankui stopped"),
        Err(error) => log.error(&format!("{error:#}")),
    }
    if let Some(reporter) = &mut reporter {
        reporter.write(false);
    }
    if outcome.is_ok() {
        println!("Qiankui stopped.");
    }
    outcome
}

fn resolve_config(path: &Path, options: ProxyOptions) -> anyhow::Result<ResolvedConfig> {
    resolve_config_with_env(path, options, std::env::var("QIANKUI_TOKEN").ok())
}

fn resolve_config_with_env(
    path: &Path,
    options: ProxyOptions,
    env_token: Option<String>,
) -> anyhow::Result<ResolvedConfig> {
    ResolvedConfig::load(path, &overrides(options, env_token))
        .with_context(|| format!("could not load config {}", path.display()))
}

fn overrides(options: ProxyOptions, env_token: Option<String>) -> Overrides {
    Overrides {
        relay: options.relay,
        token: options.token.or(env_token),
        listen: options.listen,
        ca: options.ca,
        insecure: options.insecure,
        connect_timeout_ms: options.connect_timeout,
        group: options.group,
    }
}

fn validate_transport(config: &ClientConfig) -> anyhow::Result<()> {
    config.validate()?;
    build_transport(config).map(|_| ())
}

fn build_transport(config: &ClientConfig) -> anyhow::Result<HttpConnectTransport> {
    Ok(HttpConnectTransport::new(
        &config.relay,
        Token::parse(config.token.clone())?,
        config.ca.as_deref(),
        config.insecure,
        Duration::from_millis(config.connect_timeout_ms),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_config(ca: PathBuf) -> ClientConfig {
        ClientConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            relay: "https://stored.example:8443".to_owned(),
            token: "a-stored-token-with-enough-bytes".to_owned(),
            listen: "127.0.0.1:1080".to_owned(),
            ca: Some(ca),
            insecure: false,
            connect_timeout_ms: 10_000,
        }
    }

    #[test]
    fn command_line_overrides_stored_config() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let ca = temporary.path().join("ca.pem");
        fs::write(&ca, "not parsed until transport construction")?;
        let path = temporary.path().join("config.toml");
        stored_config(ca).save(&path, false)?;

        let resolved = resolve_config_with_env(
            &path,
            ProxyOptions {
                relay: Some("https://override.example:9443".to_owned()),
                token: Some("an-override-token-with-enough-bytes".to_owned()),
                listen: Some("127.0.0.1:2080".to_owned()),
                connect_timeout: Some(2_000),
                ..ProxyOptions::default()
            },
            None,
        )?;
        let relay = &resolved.relays[0];
        assert_eq!(relay.endpoint, "https://override.example:9443");
        assert_eq!(resolved.inbounds[0].listen, "127.0.0.1:2080");
        assert_eq!(relay.connect_timeout, Duration::from_millis(2_000));
        assert_eq!(relay.token.expose(), "an-override-token-with-enough-bytes");
        Ok(())
    }

    #[test]
    fn changing_the_relay_alone_does_not_reuse_the_stored_token() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let ca = temporary.path().join("ca.pem");
        fs::write(&ca, "not parsed until transport construction")?;
        let path = temporary.path().join("config.toml");
        stored_config(ca).save(&path, false)?;

        let error = resolve_config_with_env(
            &path,
            ProxyOptions {
                relay: Some("https://override.example:9443".to_owned()),
                ..ProxyOptions::default()
            },
            None,
        )
        .expect_err("stored token must not be sent to a new relay");
        let rendered = format!("{error:#}");
        assert!(rendered.contains("--token"), "{rendered}");
        assert!(!rendered.contains("a-stored-token-with-enough-bytes"));

        // The environment token counts as an explicit choice.
        let resolved = resolve_config_with_env(
            &path,
            ProxyOptions {
                relay: Some("https://override.example:9443".to_owned()),
                ..ProxyOptions::default()
            },
            Some("an-environment-token-with-bytes".to_owned()),
        )?;
        assert_eq!(
            resolved.relays[0].token.expose(),
            "an-environment-token-with-bytes"
        );
        Ok(())
    }

    #[test]
    fn missing_config_explains_how_to_initialize() {
        let error =
            resolve_config_with_env(Path::new("/does/not/exist"), ProxyOptions::default(), None)
                .expect_err("missing relay must fail");
        assert!(format!("{error:#}").contains("config init"));
    }
}
