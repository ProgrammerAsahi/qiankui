//! Runs `qiankui check` as an operator would, against real files and loopback relays.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::{Duration, Instant},
};

use qiankui::{
    auth::Token,
    policy::Policy,
    relay::{self, RelayConfig},
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tokio::{net::TcpListener, task::JoinHandle};

const TOKEN: &str = "a-check-command-token-0123456789";
const WRONG_TOKEN: &str = "hunter2-is-not-the-right-password";

/// A directory with a certificate, a token file, and rule files.
struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> anyhow::Result<Self> {
        let directory = tempfile::tempdir()?;
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        for (file, contents) in [
            ("cert.pem", cert.pem()),
            ("key.pem", signing_key.serialize_pem()),
            ("relay.token", format!("{TOKEN}\n")),
            (
                "cidrs.txt",
                "114.114.0.0/16\n223.5.5.0/24\n198.18.0.0/15\n".to_owned(),
            ),
            ("domains.txt", "cn\nfull:example.com\n".to_owned()),
        ] {
            fs::write(directory.path().join(file), contents)?;
        }
        Ok(Self { directory })
    }

    fn path(&self, file: &str) -> PathBuf {
        self.directory.path().join(file)
    }

    fn write_config(&self, contents: &str) -> anyhow::Result<()> {
        Ok(fs::write(self.path("config.toml"), contents)?)
    }

    /// Runs `qiankui check`, and makes sure that it shows no token.
    fn check(&self, arguments: &[&str]) -> anyhow::Result<(bool, String)> {
        let output = run_check(&self.path("config.toml"), arguments)?;
        let shown = String::from_utf8(output.stdout)? + &String::from_utf8(output.stderr)?;
        for secret in [TOKEN, WRONG_TOKEN, "Bearer"] {
            assert!(!shown.contains(secret), "{secret:?} in:\n{shown}");
        }
        assert!(matches!(output.status.code(), Some(0 | 1)), "{shown}");
        Ok((output.status.success(), shown))
    }

    /// Like [`Self::check`], without blocking the relays that run in this process.
    async fn check_live(
        self: &Arc<Self>,
        arguments: &'static [&'static str],
    ) -> anyhow::Result<(bool, String)> {
        let fixture = self.clone();
        tokio::task::spawn_blocking(move || fixture.check(arguments)).await?
    }

    async fn start_relay(&self) -> anyhow::Result<(u16, JoinHandle<std::io::Result<()>>)> {
        let policy = Policy::new(HashSet::from([443]), false, Duration::from_secs(2))?;
        let config = RelayConfig::new(
            &self.path("cert.pem"),
            &self.path("key.pem"),
            Token::parse(TOKEN)?,
            policy,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        Ok((port, tokio::spawn(relay::serve(listener, Arc::new(config)))))
    }
}

fn run_check(config: &Path, arguments: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_qiankui"))
        .args(["check", "-c"])
        .arg(config)
        .args(arguments)
        .env_remove("QIANKUI_TOKEN")
        .env_remove("QIANKUI_CONFIG")
        .output()
}

fn relay_entry(name: &str, transport: &str, port: u16, token: &str) -> String {
    format!(
        "[[relays]]\nname = \"{name}\"\ntransport = \"{transport}\"\n\
         endpoint = \"https://127.0.0.1:{port}\"\nca = \"cert.pem\"\nca_mode = \"custom_only\"\n\
         {token}\n"
    )
}

/// A gateway with every section. The relay does not exist.
fn gateway_config() -> String {
    format!(
        r#"schema_version = 1
{}
[[groups]]
name = "auto"
members = ["home"]
on_failure = "reject"

[[inbounds]]
name = "lan"
kind = "redirect"
listen = "0.0.0.0:7892"
group = "auto"

[routing]
direct_cidr_file = "cidrs.txt"
direct_domain_file = "domains.txt"
reject_domains = ["ads.example"]

[[routing.rules]]
source_cidr = "192.0.2.7/32"
action = "group:auto"

[dns]
listen = "0.0.0.0:5354"
domestic_upstreams = ["192.0.2.53:53"]
"#,
        relay_entry("home", "h2-stream", 9, "token_file = \"relay.token\"")
    )
}

#[test]
fn a_valid_configuration_passes() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_config(&gateway_config())?;

    let (passed, shown) = fixture.check(&[])?;
    assert!(passed, "{shown}");
    for expected in [
        "home: h2-stream 127.0.0.1:9, token from ",
        "auto: home (on_failure = reject)",
        "lan: redirect 0.0.0.0:7892 -> group auto",
        "DNS: 0.0.0.0:5354 -> group auto",
        "Routing table: 3 direct CIDR ranges, 3 domain rules, 1 source rules, ",
        "Result: OK",
    ] {
        assert!(shown.contains(expected), "no {expected:?} in:\n{shown}");
    }
    assert!(!shown.contains("Probe:"), "{shown}");

    let (passed, json) = fixture.check(&["--json"])?;
    assert!(passed, "{json}");
    assert!(json.starts_with(r#"{"ok":true,"#), "{json}");
    // Router builds do not include a JSON parser.
    #[cfg(feature = "client-update")]
    {
        let json: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(json["relays"][0]["name"], "home");
        assert!(json["relays"][0]["probe"].is_null());
        assert_eq!(json["groups"][0]["on_failure"], "reject");
        assert_eq!(json["inbounds"][0]["listen"], "0.0.0.0:7892");
        assert_eq!(json["dns"]["relay_group"], "auto");
        assert_eq!(json["routing"]["direct_cidr_ranges"], 3);
        assert!(json["routing"]["approx_bytes"].as_u64() > Some(0));
        assert_eq!(json["errors"], serde_json::json!([]));
    }
    Ok(())
}

#[test]
fn problems_fail_the_check_and_are_named() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.path("broken.txt"), "192.0.2.0/24\nnot a network\n")?;
    fs::write(fixture.path("empty.txt"), "# nothing\n")?;
    for (old, new, expected) in [
        (
            "on_failure",
            "on_failur",
            "line 13: unknown field `on_failur` in [[groups]]",
        ),
        ("cidrs.txt", "missing.txt", "missing.txt does not exist"),
        (
            "cidrs.txt",
            "broken.txt",
            "broken.txt: line 2: invalid CIDR",
        ),
        ("cidrs.txt", "empty.txt", "expected at least 1"),
        ("domains.txt", "broken.txt", "invalid domain rule"),
        ("relay.token", "missing.token", "could not read token_file"),
        ("0.0.0.0:5354", "127.0.0.1:5354", "is a loopback address"),
        ("cert.pem", "empty.txt", "contains no certificates"),
        ("schema_version = 1", "schema_version", "line 1, column"),
        (
            "schema_version = 1",
            "schema_version = 2",
            "schema_version 2 is newer",
        ),
    ] {
        let config = gateway_config();
        assert!(config.contains(old), "{old}");
        fixture.write_config(&config.replace(old, new))?;
        for arguments in [&[][..], &["--json"]] {
            let (passed, shown) = fixture.check(arguments)?;
            assert!(!passed, "{new}: {shown}");
            assert!(shown.contains(expected), "no {expected:?} in:\n{shown}");
        }
    }

    let output = run_check(&fixture.path("nowhere.toml"), &[])?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stdout)?.contains("could not read config"));
    Ok(())
}

#[cfg(feature = "router")]
#[test]
fn router_builds_reject_direct_fallback() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_config(&gateway_config().replace("\"reject\"", "\"direct\""))?;
    let (passed, shown) = fixture.check(&[])?;
    assert!(!passed, "{shown}");
    assert!(shown.contains("not permitted in router builds"), "{shown}");
    Ok(())
}

#[test]
fn an_implausible_address_list_is_only_a_warning() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_config(&gateway_config())?;
    for (list, address) in [
        ("192.0.2.0/24\n", "required address 114.114.114.114"),
        ("0.0.0.0/0\n", "covers the address 1.1.1.1"),
    ] {
        fs::write(fixture.path("cidrs.txt"), list)?;
        let (passed, shown) = fixture.check(&[])?;
        assert!(passed, "{shown}");
        assert!(shown.contains("Warnings:"), "{shown}");
        assert!(shown.contains(address), "{shown}");
    }
    Ok(())
}

#[test]
fn domain_rules_for_strict_groups_require_dns_support() -> anyhow::Result<()> {
    const WARNING: &str = "group legacy has no relay with transport = \"h2-stream\"";
    let fixture = Fixture::new()?;
    let config = format!(
        "{}{}\n[[groups]]\nname = \"legacy\"\nmembers = [\"old\"]\n",
        gateway_config(),
        relay_entry("old", "h1-connect", 9, "token_file = \"relay.token\"")
    );
    let rule = |matches: &str, group: &str| {
        format!("[[routing.rules]]\n{matches}\naction = \"group:{group}\"\n")
    };
    let legacy_rule = rule("domain = \"a.example\"", "legacy");
    fixture.write_config(&format!("{config}{legacy_rule}"))?;
    let (passed, shown) = fixture.check(&[])?;
    assert!(!passed, "{shown}");
    for expected in [
        "group legacy",
        "on_failure = \"reject\"",
        "domain rule",
        "h2-stream",
    ] {
        assert!(shown.contains(expected), "{shown}");
    }
    for rules in [
        rule("domain = \"a.example\"", "auto"),
        // DNS queries are not routed by their source.
        rule("source_cidr = \"192.0.2.8/32\"", "legacy"),
    ] {
        fixture.write_config(&format!("{config}{rules}"))?;
        let (passed, shown) = fixture.check(&[])?;
        assert!(passed, "{shown}");
        assert!(!shown.contains(WARNING), "{shown}");
    }
    if !cfg!(feature = "router") {
        fixture.write_config(&format!("{config}on_failure = \"direct\"\n{legacy_rule}"))?;
        let (passed, shown) = fixture.check(&[])?;
        assert!(passed, "{shown}");
        assert_eq!(shown.matches(WARNING).count(), 1, "{shown}");
        assert!(shown.contains("receive SERVFAIL"), "{shown}");
    }
    Ok(())
}

#[tokio::test]
async fn probes_verify_the_relay_and_the_token() -> anyhow::Result<()> {
    let fixture = Arc::new(Fixture::new()?);
    let (port, relay) = fixture.start_relay().await?;
    let good = format!("token = \"{TOKEN}\"");
    let wrong = format!("token = \"{WRONG_TOKEN}\"");
    let heartbeat = format!(
        "[health]\nheartbeat_command = [\"touch\", \"{}\"]\n",
        fixture.path("heartbeat").display()
    );

    fixture.write_config(&format!(
        "{}{}{heartbeat}",
        relay_entry("multiplexed", "h2-stream", port, &good),
        relay_entry("plain", "h1-connect", port, &good),
    ))?;
    let before = fs::read_dir(fixture.directory.path())?.count();
    let (passed, shown) = fixture.check_live(&["--probe-relays"]).await?;
    assert!(passed, "{shown}");
    let probes: Vec<_> = shown
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Probe: OK "))
        .collect();
    assert_eq!(probes.len(), 2, "{shown}");
    for (probe, method) in probes.iter().zip(["ms (h2-ping)", "ms (h1-auth)"]) {
        let latency = probe.strip_suffix(method).expect(method);
        assert!(latency.parse::<u32>()? >= 1, "{shown}");
    }
    let (passed, json) = fixture.check_live(&["--probe-relays", "--json"]).await?;
    assert!(passed, "{json}");
    assert!(
        json.contains(r#""probe":{"ok":true,"method":"h2-ping","latency_ms":"#),
        "{json}"
    );
    assert_eq!(fs::read_dir(fixture.directory.path())?.count(), before);

    // Without probes, a wrong token cannot be noticed.
    fixture.write_config(&format!(
        "{}{}{}",
        relay_entry("multiplexed", "h2-stream", port, &wrong),
        relay_entry("plain", "h1-connect", port, &wrong),
        relay_entry("good", "h2-stream", port, &good),
    ))?;
    assert!(fixture.check_live(&[]).await?.0);
    let (passed, shown) = fixture.check_live(&["--probe-relays"]).await?;
    assert!(!passed, "{shown}");
    for expected in [
        "Probe: FAIL relay returned unexpected HTTP 404; the token,",
        "Probe: FAIL relay rejected the credential (HTTP 401) (h1-auth)",
        "Probe: OK ",
        "Result: FAILED (2 problems)",
    ] {
        assert!(shown.contains(expected), "no {expected:?} in:\n{shown}");
    }

    relay.abort();
    let _ = relay.await;
    let (passed, shown) = fixture.check_live(&["--probe-relays", "--json"]).await?;
    assert!(!passed, "{shown}");
    assert!(shown.contains("could not connect to the relay"), "{shown}");
    Ok(())
}

#[tokio::test]
async fn probes_of_silent_relays_end_in_time() -> anyhow::Result<()> {
    let fixture = Arc::new(Fixture::new()?);
    // Connections are completed by the kernel, but nobody answers.
    let silent = TcpListener::bind("127.0.0.1:0").await?;
    let port = silent.local_addr()?.port();
    let token = format!("token = \"{TOKEN}\"");
    fixture.write_config(&format!(
        "{}{}",
        relay_entry("multiplexed", "h2-stream", port, &token),
        relay_entry("plain", "h1-connect", port, &token),
    ))?;
    let started = Instant::now();
    // Zero is raised to one second.
    let (passed, shown) = fixture
        .check_live(&["--probe-relays", "--timeout-secs", "0"])
        .await?;
    assert!(!passed, "{shown}");
    assert_eq!(
        shown.matches("FAIL deadline exceeded").count(),
        2,
        "{shown}"
    );
    let elapsed = started.elapsed();
    assert!((1..5).contains(&elapsed.as_secs()), "{elapsed:?}");
    Ok(())
}
