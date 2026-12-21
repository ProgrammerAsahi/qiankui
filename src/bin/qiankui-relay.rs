use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::Parser;
use qiankui::{
    auth::{CredentialStore, Token},
    policy::{Policy, parse_allowed_ports},
    relay::{self, RelayConfig},
    runtime::shutdown_signal,
};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(name = "qiankui-relay", version, about = "Qiankui remote relay server")]
struct Args {
    /// TLS listen address
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,

    /// TLS certificate PEM path
    #[arg(long)]
    cert: PathBuf,

    /// TLS private key PEM path
    #[arg(long)]
    key: PathBuf,

    /// Bearer token, accepted as the "default" credential (or set QIANKUI_TOKEN)
    #[arg(long, conflicts_with = "credentials_file")]
    token: Option<String>,

    /// TOML file with one or more named credentials ([[credentials]] id = "..." token = "...")
    #[arg(long, value_name = "PATH")]
    credentials_file: Option<PathBuf>,

    /// Comma-separated list of allowed destination ports
    #[arg(long, default_value = "80,443")]
    ports: String,

    /// Allow private, loopback, and reserved destination addresses
    #[arg(long)]
    allow_private: bool,

    /// Outbound connection timeout in milliseconds
    #[arg(long, default_value_t = 10_000)]
    connect_timeout: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Qiankui relay failed to start: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> anyhow::Result<()> {
    if !(1..=300_000).contains(&args.connect_timeout) {
        bail!("connect-timeout must be between 1 and 300000 milliseconds");
    }
    let credentials = load_credentials(args.token, args.credentials_file.as_deref())?;
    let allowed_ports = parse_allowed_ports(&args.ports)?;
    let policy = Policy::new(
        allowed_ports.clone(),
        args.allow_private,
        Duration::from_millis(args.connect_timeout),
    )?;
    let config = Arc::new(RelayConfig::new(
        &args.cert,
        &args.key,
        credentials,
        policy,
    )?);
    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("could not listen on {}", args.listen))?;

    println!("Qiankui relay listening on {}", listener.local_addr()?);
    let mut ports: Vec<_> = allowed_ports.into_iter().collect();
    ports.sort_unstable();
    println!(
        "Allowed destination ports: {}",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    if args.allow_private {
        eprintln!(
            "Warning: private and reserved destination addresses are allowed; use only for controlled testing."
        );
    }

    tokio::select! {
        result = relay::serve(listener, config) => result?,
        _ = shutdown_signal() => println!("Qiankui relay stopped."),
    }
    Ok(())
}

fn load_credentials(
    token: Option<String>,
    credentials_file: Option<&Path>,
) -> anyhow::Result<CredentialStore> {
    let Some(path) = credentials_file else {
        return Ok(CredentialStore::single(&Token::from_arg_or_env(token)?));
    };
    if std::env::var_os("QIANKUI_TOKEN").is_some() {
        eprintln!("Warning: QIANKUI_TOKEN is ignored because --credentials-file is set.");
    }
    warn_if_readable_by_others(path);
    let store = CredentialStore::load(path)?;
    println!(
        "Loaded {} credential(s): {}",
        store.len(),
        store.ids().collect::<Vec<_>>().join(",")
    );
    Ok(store)
}

#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.permissions().mode() & 0o077 != 0
    {
        eprintln!(
            "Warning: credentials file {} is accessible by other users; restrict it to mode 0600.",
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}
