use std::{
    ffi::OsString,
    io::Write as _,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use qiankui::{
    auth::{CredentialStore, Token},
    compat::{
        CompatClientRecord, CompatCredentials, CompatError, Fingerprint, ShareParams, share_uri,
        validate_compat_path,
    },
    policy::{Policy, parse_allowed_ports},
    relay::{self, CompatRelayConfig, DEFAULT_DNS_UPSTREAM, RelayConfig},
    runtime::{HangupSignal, shutdown_signal},
    transport::{DEFAULT_AUTH_HEADER, DEFAULT_PATH},
};
use tokio::{net::TcpListener, sync::watch};

#[derive(Debug, Parser)]
#[command(
    name = "qiankui-relay",
    version,
    about = "Qiankui remote relay server",
    args_conflicts_with_subcommands = true
)]
struct Args {
    #[command(subcommand)]
    command: Option<Action>,

    /// Listen address (TLS, or plaintext HTTP/2 with --h2c)
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,

    /// TLS certificate PEM path (required unless --h2c is set)
    #[arg(long)]
    cert: Option<PathBuf>,

    /// TLS private key PEM path (required unless --h2c is set)
    #[arg(long)]
    key: Option<PathBuf>,

    /// Serve plaintext HTTP/2 (prior knowledge) for a local TLS-terminating reverse proxy
    #[arg(long)]
    h2c: bool,

    /// Refuse HTTP/1.1: TLS offers only "h2", which disables the h1-connect carrier
    #[arg(long)]
    h2_only: bool,

    /// HTTP/2 request path that carries v2 streams [default: /qiankui/v2]
    ///
    /// Other local users can read command lines, so keep a secret path in --path-file or
    /// QIANKUI_RELAY_PATH instead.
    #[arg(long, conflicts_with = "path_file")]
    path: Option<String>,

    /// File that contains the request path (or set QIANKUI_RELAY_PATH)
    #[arg(long, value_name = "PATH")]
    path_file: Option<PathBuf>,

    /// Header that carries the bearer token on v2 streams
    #[arg(long, default_value = DEFAULT_AUTH_HEADER)]
    auth_header: String,

    /// Trusted DNS resolver (ip:port) for authenticated DNS streams
    #[arg(long, default_value = DEFAULT_DNS_UPSTREAM)]
    dns_upstream: SocketAddr,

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

    /// Also serve VLESS over WebSocket, in plaintext, on this loopback address (ip:port)
    ///
    /// For third-party clients, behind a TLS-terminating reverse proxy. Needs a request
    /// path and a client UUID from the files below or from the environment.
    #[arg(long, value_name = "ADDR")]
    compat_ws_listen: Option<SocketAddr>,

    /// File that contains the WebSocket path (or set QIANKUI_COMPAT_WS_PATH)
    #[arg(long, value_name = "PATH", requires = "compat_ws_listen")]
    compat_ws_path_file: Option<PathBuf>,

    /// File with one UUID, or [[clients]] entries with id and uuid (or set
    /// QIANKUI_COMPAT_WS_UUID to one UUID)
    #[arg(long, value_name = "PATH", requires = "compat_ws_listen")]
    compat_ws_uuid_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Print the vless:// share URI of each compatibility client, without going online
    ///
    /// The output contains the clients' secrets.
    ExportVless(ExportArgs),
}

#[derive(Debug, clap::Args)]
struct ExportArgs {
    /// Public domain name that clients connect to
    #[arg(long)]
    host: String,

    /// Public port that clients connect to
    #[arg(long, default_value_t = 443)]
    port: u16,

    /// File that contains the WebSocket path (or set QIANKUI_COMPAT_WS_PATH)
    #[arg(long, value_name = "PATH")]
    compat_ws_path_file: Option<PathBuf>,

    /// The relay's UUID file (or set QIANKUI_COMPAT_WS_UUID)
    #[arg(long, value_name = "PATH")]
    compat_ws_uuid_file: Option<PathBuf>,

    /// Print only the client with this id
    #[arg(long, value_name = "CLIENT_ID")]
    id: Option<String>,

    /// TLS fingerprint the importing client is asked to imitate
    #[arg(long, value_enum, default_value_t = FingerprintArg::Chrome)]
    fingerprint: FingerprintArg,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FingerprintArg {
    Chrome,
    None,
}

const COMPAT_PATH_VARIABLE: &str = "QIANKUI_COMPAT_WS_PATH";
const COMPAT_UUID_VARIABLE: &str = "QIANKUI_COMPAT_WS_UUID";

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let (failure, result) = match &args.command {
        Some(Action::ExportVless(export)) => ("export-vless failed", export_vless(export)),
        None => ("failed to start", run(args).await),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Qiankui relay {failure}: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> anyhow::Result<()> {
    if !(1..=300_000).contains(&args.connect_timeout) {
        bail!("connect-timeout must be between 1 and 300000 milliseconds");
    }
    let tls = tls_files(&args)?;
    let (path, path_source) = request_path(
        args.path.clone(),
        args.path_file.as_deref(),
        std::env::var_os("QIANKUI_RELAY_PATH"),
    )?;
    let credentials = load_credentials(args.token.clone(), args.credentials_file.as_deref())?;
    let allowed_ports = parse_allowed_ports(&args.ports)?;
    let policy = Policy::new(
        allowed_ports.clone(),
        args.allow_private,
        Duration::from_millis(args.connect_timeout),
    )?;
    let config = match tls {
        Some((cert, key)) => {
            RelayConfig::new(cert, key, credentials, policy)?.with_h2_only(args.h2_only)?
        }
        None => RelayConfig::h2c(credentials, policy),
    };
    let config = Arc::new(
        config
            .with_path(path)
            .with_context(|| format!("the path from {path_source} is invalid"))?
            .with_auth_header(&args.auth_header)
            .context("invalid --auth-header")?
            .with_dns_upstream(args.dns_upstream),
    );
    let compat = load_compat(&args, &config)?;
    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("could not listen on {}", args.listen))?;
    let compat = match compat {
        Some(compat) => {
            let listener = TcpListener::bind(compat.listen)
                .await
                .with_context(|| format!("could not listen on {}", compat.listen))?;
            Some((listener, compat))
        }
        None => None,
    };

    let local = listener.local_addr()?;
    // Installed before the relay says that it listens: the default action of an
    // unhandled SIGHUP ends the process.
    let mut hangup = HangupSignal::new().context("could not install SIGHUP handler")?;
    if args.h2c {
        println!("Qiankui relay listening on {local} (plaintext HTTP/2, h2c)");
        if !local.ip().is_loopback() {
            eprintln!(
                "Warning: --h2c carries credentials in plaintext; bind it to a loopback address behind a TLS reverse proxy."
            );
        }
    } else if args.h2_only {
        println!("Qiankui relay listening on {local} (TLS: HTTP/2 only)");
    } else {
        println!("Qiankui relay listening on {local} (TLS: HTTP/2 and HTTP/1.1 CONNECT)");
    }
    // The path keeps probes away from the relay, so it stays out of the logs.
    println!("v2 stream path: from {path_source}");
    if let Some((listener, compat)) = &compat {
        // Deliberately not "listening on", which announces the native listener.
        println!("Compat listener on {}", listener.local_addr()?);
        println!("Compat path: from {}", compat.path_source);
        println!(
            "Compat client(s): {} (from {})",
            compat.client_ids, compat.uuid_source
        );
    }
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

    let reload_config = config.clone();
    tokio::spawn(async move {
        loop {
            hangup.recv().await;
            reload_tls(&reload_config);
        }
    });

    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        println!("Qiankui relay draining connections...");
        let _ = stop.send(true);
    });
    match compat {
        Some((compat_listener, compat)) => {
            // A fatal error on either listener ends the process.
            tokio::try_join!(
                relay::serve_with_shutdown(listener, config, stopped.clone()),
                relay::serve_compat_with_shutdown(compat_listener, compat.config, stopped),
            )?;
        }
        None => relay::serve_with_shutdown(listener, config, stopped).await?,
    }
    println!("Qiankui relay stopped.");
    Ok(())
}

/// Handles `SIGHUP`: reloads the TLS certificate and key, keeping the old ones on error.
fn reload_tls(config: &RelayConfig) {
    let Some(tls) = config.tls() else {
        eprintln!(
            "Received SIGHUP; TLS reload is not applicable in --h2c mode (the front door manages certificates)."
        );
        return;
    };
    match tls.reload() {
        Ok(()) => println!(
            "Reloaded TLS certificate {} and key {}.",
            tls.certificate_path().display(),
            tls.key_path().display()
        ),
        Err(error) => {
            eprintln!("TLS reload failed; still serving the previous certificate: {error:#}")
        }
    }
}

/// The request path and a description of where it came from. The path itself must not
/// appear in any message.
fn request_path(
    argument: Option<String>,
    file: Option<&Path>,
    environment: Option<OsString>,
) -> anyhow::Result<(String, &'static str)> {
    if let Some(path) = argument {
        return Ok((path, "--path"));
    }
    if let Some(file) = file {
        let contents = std::fs::read_to_string(file)
            .with_context(|| format!("could not read --path-file {}", file.display()))?;
        return Ok((contents.trim().to_owned(), "--path-file"));
    }
    match environment.map(OsString::into_string) {
        // An empty value is rejected later: falling back to the well-known default would
        // hide a mistake in the environment file.
        Some(Ok(path)) => Ok((path.trim().to_owned(), "QIANKUI_RELAY_PATH")),
        Some(Err(_)) => bail!("QIANKUI_RELAY_PATH is not valid UTF-8"),
        None => Ok((DEFAULT_PATH.to_owned(), "the built-in default")),
    }
}

/// The compatibility listener, ready to be bound.
struct Compat {
    listen: SocketAddr,
    config: Arc<CompatRelayConfig>,
    path_source: String,
    uuid_source: String,
    client_ids: String,
}

/// Loads the compatibility settings, or `None` without `--compat-ws-listen`.
fn load_compat(args: &Args, relay: &Arc<RelayConfig>) -> anyhow::Result<Option<Compat>> {
    let Some(listen) = args.compat_ws_listen else {
        return Ok(None);
    };
    // The listener speaks plaintext, so the UUID must not cross a network.
    if !listen.ip().is_loopback() {
        bail!("--compat-ws-listen must be a loopback address, behind a TLS reverse proxy");
    }
    let (path, path_source) = compat_path(
        args.compat_ws_path_file.as_deref(),
        std::env::var_os(COMPAT_PATH_VARIABLE),
    )?;
    let (credentials, uuid_source) = compat_clients(
        args.compat_ws_uuid_file.as_deref(),
        std::env::var_os(COMPAT_UUID_VARIABLE),
        CompatCredentials::single,
        CompatCredentials::load,
    )?;
    let client_ids = credentials.ids().collect::<Vec<_>>().join(",");
    let config = CompatRelayConfig::new(relay.clone(), &path, credentials)
        .with_context(|| format!("the compatibility path {path_source} cannot be used"))?;
    Ok(Some(Compat {
        listen,
        config: Arc::new(config),
        path_source,
        uuid_source,
        client_ids,
    }))
}

/// A compatibility secret, from its file or else from its environment variable, without
/// trailing line endings, and where it came from. The secret must not appear in any
/// message.
fn compat_secret(
    file: Option<&Path>,
    environment: Option<OsString>,
    flag: &str,
    variable: &str,
) -> anyhow::Result<(String, String)> {
    let (mut secret, source) = if let Some(file) = file {
        qiankui::compat::warn_if_readable_by_others(file);
        let contents = std::fs::read_to_string(file)
            .with_context(|| format!("could not read {flag} {}", file.display()))?;
        (contents, flag)
    } else if let Some(value) = environment {
        let Ok(value) = value.into_string() else {
            bail!("{variable} is not valid UTF-8");
        };
        (value, variable)
    } else {
        bail!("set {flag} or {variable}");
    };
    secret.truncate(secret.trim_end_matches(['\r', '\n']).len());
    Ok((secret, source.to_owned()))
}

fn compat_path(
    file: Option<&Path>,
    environment: Option<OsString>,
) -> anyhow::Result<(String, String)> {
    let (path, source) = compat_secret(
        file,
        environment,
        "--compat-ws-path-file",
        COMPAT_PATH_VARIABLE,
    )?;
    let path = validate_compat_path(&path)
        .with_context(|| format!("the compatibility path from {source} is invalid"))?;
    Ok((path, source))
}

/// The clients and where they came from. The variable holds one UUID; the file holds one
/// UUID or a `[[clients]]` document.
fn compat_clients<T>(
    file: Option<&Path>,
    environment: Option<OsString>,
    single: fn(&str) -> Result<T, CompatError>,
    load: fn(&Path) -> Result<T, CompatError>,
) -> anyhow::Result<(T, String)> {
    let (secret, source) = compat_secret(
        file,
        environment,
        "--compat-ws-uuid-file",
        COMPAT_UUID_VARIABLE,
    )?;
    let clients = match (single(&secret), file) {
        (Ok(clients), _) => clients,
        // A bare UUID is never a valid TOML document, so this is not ambiguous.
        (Err(_), Some(file)) => load(file)?,
        (Err(_), None) => bail!("{source} must be a 36-character hyphenated UUID"),
    };
    Ok((clients, source))
}

/// Prints one share URI per client. Only the URIs go to standard output.
fn export_vless(args: &ExportArgs) -> anyhow::Result<()> {
    let (path, _) = compat_path(
        args.compat_ws_path_file.as_deref(),
        std::env::var_os(COMPAT_PATH_VARIABLE),
    )?;
    let (mut clients, _) = compat_clients(
        args.compat_ws_uuid_file.as_deref(),
        std::env::var_os(COMPAT_UUID_VARIABLE),
        |uuid| CompatClientRecord::single(uuid).map(|client| vec![client]),
        CompatClientRecord::load,
    )?;
    if let Some(id) = &args.id {
        clients.retain(|client| client.id() == id);
        if clients.is_empty() {
            // The id is not echoed: a UUID is easily pasted in its place.
            bail!("no client has the id given with --id");
        }
    }
    let fingerprint = match args.fingerprint {
        FingerprintArg::Chrome => Fingerprint::Chrome,
        FingerprintArg::None => Fingerprint::None,
    };
    let mut uris = String::new();
    for client in &clients {
        let uri = share_uri(&ShareParams {
            uuid: &client.uuid(),
            host: &args.host,
            port: args.port,
            path: &path,
            label: &format!("qiankui-{}", client.id()),
            fingerprint,
        })?;
        uris.push_str(&uri);
        uris.push('\n');
    }
    std::io::stdout()
        .write_all(uris.as_bytes())
        .context("could not write to standard output")
}

/// The certificate and key paths in TLS mode, or `None` in `--h2c` mode.
fn tls_files(args: &Args) -> anyhow::Result<Option<(&Path, &Path)>> {
    match (args.h2c, args.cert.as_deref(), args.key.as_deref()) {
        (true, None, None) => Ok(None),
        (true, _, _) => bail!("--cert and --key cannot be used with --h2c"),
        (false, Some(cert), Some(key)) => Ok(Some((cert, key))),
        (false, _, _) => bail!("--cert and --key are required unless --h2c is set"),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Args {
        Args::try_parse_from(["qiankui-relay"].iter().chain(extra)).unwrap()
    }

    #[test]
    fn tls_mode_requires_a_certificate_and_key() {
        let args = parse(&["--cert", "c.pem", "--key", "k.pem"]);
        assert_eq!(
            tls_files(&args).unwrap(),
            Some((Path::new("c.pem"), Path::new("k.pem")))
        );
        assert_eq!(args.path, None);
        assert!(!args.h2_only);
        assert_eq!(args.auth_header, "authorization");
        assert_eq!(args.dns_upstream, "1.1.1.1:53".parse().unwrap());
        assert!(tls_files(&parse(&[])).is_err());
        assert!(tls_files(&parse(&["--cert", "c.pem"])).is_err());
    }

    #[test]
    fn the_request_path_has_several_sources() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("path");
        std::fs::write(&file, "/from-file\n").unwrap();
        let argument = || Some("/from-argument".to_owned());
        let environment = || Some(OsString::from("/from-environment"));

        let resolve = |argument, file, environment| {
            request_path(argument, file, environment).map(|(path, _)| path)
        };
        assert_eq!(
            resolve(argument(), None, environment()).unwrap(),
            "/from-argument"
        );
        assert_eq!(
            resolve(None, Some(&file), environment()).unwrap(),
            "/from-file"
        );
        assert_eq!(
            resolve(None, None, environment()).unwrap(),
            "/from-environment"
        );
        assert_eq!(resolve(None, None, None).unwrap(), DEFAULT_PATH);
        // An empty variable must not select the well-known default.
        assert_eq!(resolve(None, None, Some(OsString::new())).unwrap(), "");
        assert!(resolve(None, Some(&directory.path().join("missing")), None).is_err());

        let both = ["qiankui-relay", "--path", "/a", "--path-file", "b"];
        assert!(Args::try_parse_from(both).is_err());
    }

    #[test]
    fn h2c_mode_rejects_tls_files() {
        let args = parse(&["--h2c", "--listen", "127.0.0.1:8443"]);
        assert_eq!(tls_files(&args).unwrap(), None);
        assert!(tls_files(&parse(&["--h2c", "--cert", "c.pem", "--key", "k.pem"])).is_err());
        assert!(tls_files(&parse(&["--h2c", "--key", "k.pem"])).is_err());
    }

    #[test]
    fn compatibility_is_off_unless_asked_for() {
        let args = parse(&["--h2c"]);
        assert_eq!(args.compat_ws_listen, None);
        let relay = Arc::new(RelayConfig::h2c(
            Token::parse("a-relay-test-token-0123456789").unwrap(),
            Policy::new([443].into_iter().collect(), false, Duration::from_secs(1)).unwrap(),
        ));
        assert!(load_compat(&args, &relay).unwrap().is_none());
        for listen in ["0.0.0.0:8444", "192.0.2.1:8444", "[::]:8444"] {
            let args = parse(&["--h2c", "--compat-ws-listen", listen]);
            let Err(error) = load_compat(&args, &relay) else {
                panic!("{listen} was accepted");
            };
            assert!(error.to_string().contains("loopback"), "{error}");
        }
    }

    #[test]
    fn compatibility_secrets_are_only_read_from_files_and_the_environment() {
        for flag in ["--compat-ws-path", "--compat-ws-uuid"] {
            assert!(Args::try_parse_from(["qiankui-relay", flag, "x"]).is_err());
        }
        // A file without a listener is a mistake, not a silently ignored option.
        for flag in ["--compat-ws-path-file", "--compat-ws-uuid-file"] {
            assert!(Args::try_parse_from(["qiankui-relay", flag, "x"]).is_err());
        }
        let secret = |environment: &str| {
            compat_secret(None, Some(environment.into()), "--flag", "VARIABLE").unwrap()
        };
        assert_eq!(secret("/a\r\n"), ("/a".to_owned(), "VARIABLE".to_owned()));
        assert_eq!(secret(" /a \n").0, " /a ");
        assert!(compat_secret(None, None, "--flag", "VARIABLE").is_err());
    }

    #[test]
    fn export_is_a_separate_command() {
        let args = parse(&["export-vless", "--host", "relay.example.com"]);
        let Some(Action::ExportVless(export)) = args.command else {
            panic!("not an export");
        };
        assert_eq!(export.port, 443);
        assert!(matches!(export.fingerprint, FingerprintArg::Chrome));
        assert!(Args::try_parse_from(["qiankui-relay", "--h2c", "export-vless"]).is_err());
        assert!(parse(&["--h2c"]).command.is_none());
    }

    #[test]
    fn parses_v2_options() {
        let args = parse(&[
            "--h2c",
            "--path",
            "/edge",
            "--auth-header",
            "x-relay-auth",
            "--dns-upstream",
            "[2606:4700:4700::1111]:53",
        ]);
        assert_eq!(args.path.as_deref(), Some("/edge"));
        assert_eq!(args.auth_header, "x-relay-auth");
        assert!(args.dns_upstream.is_ipv6());
        assert!(Args::try_parse_from(["qiankui-relay", "--dns-upstream", "resolver"]).is_err());
    }
}
