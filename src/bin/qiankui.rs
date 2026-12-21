use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Args as ClapArgs, Parser, Subcommand};
#[cfg(feature = "client-update")]
use qiankui::update::{self, UpdateStatus};
use qiankui::{
    auth::Token,
    config::{self, CURRENT_SCHEMA_VERSION, ClientConfig},
    runtime::shutdown_signal,
    socks5,
    transport::HttpConnectTransport,
};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "qiankui", version, about = "Qiankui local proxy client")]
struct Args {
    /// Path to client config file (or set QIANKUI_CONFIG)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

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
}

#[derive(Subcommand)]
enum Command {
    /// Start the local SOCKS5 listener (default when no subcommand is given)
    Run,
    /// Manage local client configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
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
    /// Display stored configuration with the token redacted
    Show,
    /// Print the active configuration file path
    Path,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    #[cfg(feature = "client-update")]
    let updating = matches!(&args.command, Some(Command::Update { .. }));
    #[cfg(not(feature = "client-update"))]
    let updating = false;
    match dispatch(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if updating {
                eprintln!("Qiankui update failed: {error:#}");
            } else {
                eprintln!("Qiankui failed to start: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(args: Args) -> anyhow::Result<()> {
    let Args {
        config,
        proxy,
        command,
    } = args;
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
        Some(Command::Run) | None => {
            let config_path = config.map(Ok).unwrap_or_else(config::default_path)?;
            run_proxy(&config_path, proxy).await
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
            let config = ClientConfig::load(config_path)?;
            println!("Config: {}", config_path.display());
            println!("Listen: {}", config.listen);
            println!("Relay: {}", config.relay);
            println!("Token: [redacted]");
            match config.ca {
                Some(path) => println!("CA: {}", path.display()),
                None => println!("CA: system root certificates"),
            }
            println!("Connect timeout: {} ms", config.connect_timeout_ms);
            if config.insecure {
                println!("TLS verification: disabled (testing only)");
            } else {
                println!("TLS verification: enabled");
            }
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

async fn run_proxy(config_path: &Path, options: ProxyOptions) -> anyhow::Result<()> {
    let config = resolve_config(config_path, options)?;
    if config.insecure {
        eprintln!("Warning: TLS certificate verification is disabled; use only for local testing.");
    }

    let transport = Arc::new(build_transport(&config)?);
    let listener = TcpListener::bind(&config.listen)
        .await
        .with_context(|| format!("could not listen on {}", config.listen))?;
    println!(
        "Qiankui listening on {} -> relay {}",
        listener.local_addr()?,
        config.relay
    );

    tokio::select! {
        result = socks5::serve(listener, transport) => result?,
        _ = shutdown_signal() => println!("Qiankui stopped."),
    }
    Ok(())
}

fn resolve_config(path: &Path, options: ProxyOptions) -> anyhow::Result<ClientConfig> {
    let stored = path
        .exists()
        .then(|| ClientConfig::load(path))
        .transpose()?;
    let relay = options
        .relay
        .or_else(|| stored.as_ref().map(|config| config.relay.clone()))
        .with_context(|| {
            format!(
                "relay is required; run `qiankui config init --relay <url>` or pass --relay (looked for {})",
                path.display()
            )
        })?;
    let token = options
        .token
        .or_else(|| std::env::var("QIANKUI_TOKEN").ok())
        .or_else(|| stored.as_ref().map(|config| config.token.clone()))
        .context("token is required; initialize config, pass --token, or set QIANKUI_TOKEN")?;
    let config = ClientConfig {
        schema_version: stored
            .as_ref()
            .map_or(CURRENT_SCHEMA_VERSION, |config| config.schema_version),
        relay,
        token,
        listen: options
            .listen
            .or_else(|| stored.as_ref().map(|config| config.listen.clone()))
            .unwrap_or_else(|| "127.0.0.1:1080".to_owned()),
        ca: options
            .ca
            .or_else(|| stored.as_ref().and_then(|config| config.ca.clone())),
        insecure: options.insecure || stored.as_ref().is_some_and(|config| config.insecure),
        connect_timeout_ms: options
            .connect_timeout
            .or_else(|| stored.as_ref().map(|config| config.connect_timeout_ms))
            .unwrap_or(10_000),
    };
    config.validate()?;
    Ok(config)
}

fn validate_transport(config: &ClientConfig) -> anyhow::Result<()> {
    config.validate()?;
    build_transport(config).map(|_| ())
}

fn build_transport(config: &ClientConfig) -> anyhow::Result<HttpConnectTransport> {
    HttpConnectTransport::new(
        &config.relay,
        Token::parse(config.token.clone())?,
        config.ca.as_deref(),
        config.insecure,
        Duration::from_millis(config.connect_timeout_ms),
    )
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

        let resolved = resolve_config(
            &path,
            ProxyOptions {
                relay: Some("https://override.example:9443".to_owned()),
                token: Some("an-override-token-with-enough-bytes".to_owned()),
                listen: Some("127.0.0.1:2080".to_owned()),
                connect_timeout: Some(2_000),
                ..ProxyOptions::default()
            },
        )?;
        assert_eq!(resolved.relay, "https://override.example:9443");
        assert_eq!(resolved.listen, "127.0.0.1:2080");
        assert_eq!(resolved.connect_timeout_ms, 2_000);
        assert_eq!(resolved.token, "an-override-token-with-enough-bytes");
        Ok(())
    }

    #[test]
    fn missing_config_explains_how_to_initialize() {
        let error = resolve_config(Path::new("/does/not/exist"), ProxyOptions::default())
            .expect_err("missing relay must fail");
        assert!(error.to_string().contains("config init"));
    }
}
