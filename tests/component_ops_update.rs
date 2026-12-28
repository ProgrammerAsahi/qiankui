//! Component tests for operating the real binaries: configuration commands, secrets,
//! the status file, and `SIGHUP`.

#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, bail, ensure};
use rcgen::{CertifiedKey, generate_simple_self_signed};

/// How long any single step may take before the test is considered stuck.
const STEP: Duration = Duration::from_secs(30);

/// A directory with a certificate for `127.0.0.1` and whatever a test adds.
struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> anyhow::Result<Self> {
        let fixture = Self {
            directory: tempfile::tempdir()?,
        };
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        fixture.write("cert.pem", &cert.pem())?;
        fixture.write("key.pem", &signing_key.serialize_pem())?;
        Ok(fixture)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.directory.path().join(file)
    }

    fn write(&self, file: &str, contents: &str) -> anyhow::Result<()> {
        Ok(fs::write(self.path(file), contents)?)
    }

    /// A `qiankui` invocation that reads `config.toml` and nothing from the environment.
    fn client(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_qiankui"));
        command
            .arg("--config")
            .arg(self.path("config.toml"))
            .args(arguments)
            .env_remove("QIANKUI_TOKEN")
            .env_remove("QIANKUI_CONFIG")
            .env_remove("QIANKUI_STATUS_FILE")
            .stdin(Stdio::null());
        command
    }

    fn relay(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_qiankui-relay"));
        command
            .current_dir(self.directory.path())
            .args(["--listen", "127.0.0.1:0"])
            .args(["--cert", "cert.pem", "--key", "key.pem"])
            .env_remove("QIANKUI_TOKEN")
            .env_remove("QIANKUI_RELAY_PATH")
            .stdin(Stdio::null());
        command
    }
}

/// What a process has printed so far, and how many of its two pipes are still open.
#[derive(Default)]
struct Printed {
    text: String,
    closed: usize,
}

type Output = Arc<(Mutex<Printed>, Condvar)>;

fn collect(source: impl Read + Send + 'static, output: Output) {
    thread::spawn(move || {
        let mut lines = BufReader::new(source);
        let mut line = String::new();
        while lines.read_line(&mut line).is_ok_and(|read| read > 0) {
            output.0.lock().unwrap().text.push_str(&line);
            output.1.notify_all();
            line.clear();
        }
        output.0.lock().unwrap().closed += 1;
        output.1.notify_all();
    });
}

/// A running binary, killed when dropped.
struct Process {
    child: Child,
    output: Output,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    fn spawn(mut command: Command) -> anyhow::Result<Self> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let output = Output::default();
        collect(child.stdout.take().context("stdout")?, output.clone());
        collect(child.stderr.take().context("stderr")?, output.clone());
        Ok(Self { child, output })
    }

    /// Waits until the output satisfies `done`. Returns `false` if the process ended
    /// without ever satisfying it.
    fn wait_output(&self, done: impl Fn(&str) -> bool) -> anyhow::Result<bool> {
        let deadline = Instant::now() + STEP;
        let (lock, changed) = &*self.output;
        let mut printed = lock.lock().unwrap();
        loop {
            if done(&printed.text) {
                return Ok(true);
            }
            if printed.closed == 2 {
                return Ok(false);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            ensure!(!left.is_zero(), "timed out; output:\n{}", printed.text);
            printed = changed.wait_timeout(printed, left).unwrap().0;
        }
    }

    fn expect_output(&self, needle: &str) -> anyhow::Result<()> {
        self.expect_times(needle, 1)
    }

    fn expect_times(&self, needle: &str, times: usize) -> anyhow::Result<()> {
        ensure!(
            self.wait_output(|text| text.matches(needle).count() >= times)?,
            "the process ended before printing {needle:?} {times} time(s):\n{}",
            self.text()
        );
        Ok(())
    }

    fn text(&self) -> String {
        self.output.0.lock().unwrap().text.clone()
    }

    fn signal(&self, name: &str) -> anyhow::Result<()> {
        signal(&self.child, name)
    }

    fn assert_running(&mut self) -> anyhow::Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("the process ended with {status}:\n{}", self.text());
        }
        Ok(())
    }

    /// Kills the process and returns everything it printed.
    fn stop(mut self) -> anyhow::Result<String> {
        self.child.kill()?;
        self.child.wait()?;
        self.wait_output(|_| false)?;
        Ok(self.text())
    }

    /// The address after `prefix` in the output.
    fn address(&self, prefix: &str) -> anyhow::Result<SocketAddr> {
        // The whole line has to be there.
        ensure!(self.wait_output(|text| {
            text.split_once(prefix)
                .is_some_and(|(_, rest)| rest.contains('\n'))
        })?);
        let text = self.text();
        let (_, rest) = text.split_once(prefix).context("no address")?;
        Ok(rest.split_whitespace().next().context("address")?.parse()?)
    }
}

fn signal(child: &Child, name: &str) -> anyhow::Result<()> {
    let status = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status()?;
    ensure!(status.success(), "kill {name} failed");
    Ok(())
}

/// Polls state that no pipe announces, such as the contents of a file.
fn wait_until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> anyhow::Result<T> {
    let deadline = Instant::now() + STEP;
    loop {
        if let Some(value) = ready() {
            return Ok(value);
        }
        ensure!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Runs a command to completion.
fn finish(mut command: Command) -> anyhow::Result<(ExitStatus, String)> {
    let output = command.output()?;
    let shown = String::from_utf8(output.stdout)? + &String::from_utf8(output.stderr)?;
    Ok((output.status, shown))
}

fn relay_entry(name: &str, port: u16, token: &str) -> String {
    format!(
        "[[relays]]\nname = \"{name}\"\ntransport = \"h2-stream\"\n\
         endpoint = \"https://127.0.0.1:{port}\"\nca = \"cert.pem\"\n\
         ca_mode = \"custom_only\"\n{token}\n"
    )
}

// C8: `check`, `config show`, and `run` agree about what can be loaded.

const C8_TOKEN: &str = "a-matrix-command-token-0123456789";

fn matrix_config() -> String {
    format!(
        r#"schema_version = 1
{}
[[groups]]
name = "auto"
members = ["home"]
on_failure = "reject"

[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "auto"

[routing]
direct_cidr_file = "cidrs.txt"
direct_domain_file = "domains.txt"
reject_domains = ["ads.example"]

[[routing.rules]]
source_cidr = "192.0.2.7/32"
action = "group:auto"

[dns]
listen = "127.0.0.1:0"
domestic_upstreams = ["192.0.2.53:53"]
"#,
        relay_entry("home", 9, "token_file = \"relay.token\"")
    )
}

#[test]
fn c8_check_config_show_and_run_agree_about_broken_configurations() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    fixture.write("relay.token", &format!("{C8_TOKEN}\n"))?;
    fixture.write("short.token", "short\n")?;
    fixture.write("cidrs.txt", "192.0.2.0/24\n2001:db8::/32\n")?;
    fixture.write("domains.txt", "cn\nfull:example.com\n")?;
    fixture.write("broken-cidrs.txt", "192.0.2.0/24\n198.51.100.0/99\n")?;
    fixture.write("broken-domains.txt", "cn\nnot a domain!\n")?;
    fixture.write("empty.txt", "# nothing\n")?;

    // (replaced, replacement, whether `check` accepts the result, whether `run` loads it)
    let cases = [
        ("", "", true, true),
        ("192.0.2.7/32", "2001:db8::7/128", true, true),
        ("cidrs.txt", "missing.txt", false, false),
        ("cidrs.txt", "broken-cidrs.txt", false, false),
        ("cidrs.txt", "empty.txt", false, false),
        ("domains.txt", "missing.txt", false, false),
        ("domains.txt", "broken-domains.txt", false, false),
        ("ads.example", "not a domain!", false, false),
        ("192.0.2.7/32", "192.0.2.7/33", false, false),
        ("group:auto", "group:nowhere", false, false),
        ("group = \"auto\"", "group = \"nowhere\"", false, false),
        (
            "members = [\"home\"]",
            "members = [\"nowhere\"]",
            false,
            false,
        ),
        ("members = [\"home\"]", "members = []", false, false),
        ("relay.token", "missing.token", false, false),
        ("relay.token", "short.token", false, false),
        ("cert.pem", "missing.pem", false, false),
        ("cert.pem", "empty.txt", false, false),
        ("on_failure", "on_failur", false, true),
        ("schema_version = 1", "schema_version = 2", false, false),
        ("schema_version = 1", "schema_version", false, false),
        ("h2-stream", "h1-connect\"\npath = \"/x", false, false),
        ("192.0.2.53:53", "not-an-address", false, false),
    ];
    // `run` tolerates fields that a newer version may have added; `check` names them.
    for (old, new, accepted, loads) in cases {
        let mut config = matrix_config();
        if !old.is_empty() {
            assert!(config.contains(old), "{old}");
            config = config.replace(old, new);
        }
        fixture.write("config.toml", &config)?;
        let case = format!("{old:?} -> {new:?}");

        let (checked, check) = finish(fixture.client(&["check"]))?;
        let (shown, show) = finish(fixture.client(&["config", "show"]))?;
        let run = Process::spawn(fixture.client(&["run"]))?;
        // Every file is loaded before the first listener is announced.
        let ran = run.wait_output(|text| text.contains("listening on"))?;
        let run = run.stop()?;

        assert_eq!(checked.success(), accepted, "{case}: check:\n{check}");
        assert_eq!(ran, loads, "{case}: run:\n{run}");
        // `config show` does not read the rule files, so it may accept more than `run`
        // does, but never less.
        assert!(shown.success() || !loads, "{case}: config show:\n{show}");
    }
    Ok(())
}

// C9: secrets stay secret.

/// Every output of every command is checked for these.
const INLINE_TOKEN: &str = "CANARY-inline-token-1f9a3c5e7b2d4680";
const FILE_TOKEN: &str = "CANARY-file-token-8c1e4a7d0b3f6925";
const RELAY_TOKEN: &str = "CANARY-credential-token-5b7d9f1a3c6e8024";
const BROKEN_TOKEN: &str = "CANARY-broken-token-2a4c6e8f1b3d5790";
const PATH_CANARY: &str = "CANARY-path-77aa1c3e";
const RULE_CANARY: &str = "CANARY rule contents 90ff!";

fn assert_no_leak(source: &str, text: &str, canaries: &[&str]) {
    for canary in canaries {
        assert!(!text.contains(canary), "{canary} leaked in {source}");
    }
}

/// Asks the SOCKS5 proxy at `proxy` for a public address and returns the reply code. The
/// address is never dialed here: the tests only use ports that the relay refuses.
fn socks_connect(proxy: SocketAddr, port: u16) -> anyhow::Result<u8> {
    let mut stream = TcpStream::connect_timeout(&proxy, STEP)?;
    stream.set_read_timeout(Some(STEP))?;
    stream.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    stream.read_exact(&mut method)?;
    let mut request = vec![5, 1, 0, 1, 93, 184, 216, 34];
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    Ok(reply[1])
}

#[test]
fn c9_no_command_output_or_status_file_contains_a_secret() -> anyhow::Result<()> {
    const TOKENS: [&str; 4] = [INLINE_TOKEN, FILE_TOKEN, RELAY_TOKEN, BROKEN_TOKEN];
    const EVERYTHING: [&str; 6] = [
        INLINE_TOKEN,
        FILE_TOKEN,
        RELAY_TOKEN,
        BROKEN_TOKEN,
        PATH_CANARY,
        "CANARY rule",
    ];
    let fixture = Fixture::new()?;
    fixture.write("relay.token", &format!("{FILE_TOKEN}\n"))?;
    fixture.write("relay.path", &format!("/{PATH_CANARY}\n"))?;
    fixture.write("domains.txt", "cn\n")?;
    fixture.write(
        "credentials.toml",
        &format!("[[credentials]]\nid = \"good\"\ntoken = \"{RELAY_TOKEN}\"\n"),
    )?;
    fs::set_permissions(
        fixture.path("credentials.toml"),
        fs::Permissions::from_mode(0o644),
    )?;

    let mut relay = fixture.relay();
    relay.args(["--credentials-file", "credentials.toml"]);
    relay.args(["--path-file", "relay.path"]);
    let relay = Process::spawn(relay)?;
    relay.expect_output("Allowed destination ports")?;
    let port = relay.address("Qiankui relay listening on ")?.port();

    // One relay accepts the client; the other two present tokens it does not know.
    let path = format!("path = \"/{PATH_CANARY}\"");
    let config = format!(
        r#"schema_version = 1
{}
{}
{}
[[groups]]
name = "auto"
members = ["inline", "file", "good"]
on_failure = "reject"

[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "auto"

[routing]
direct_domain_file = "domains.txt"

[health]
interval_ms = 100
probe_timeout_ms = 5000
"#,
        relay_entry("good", port, &format!("token = \"{RELAY_TOKEN}\"\n{path}")),
        relay_entry(
            "inline",
            port,
            &format!("token = \"{INLINE_TOKEN}\"\n{path}")
        ),
        relay_entry(
            "file",
            port,
            &format!("token_file = \"relay.token\"\n{path}")
        ),
    );
    fixture.write("config.toml", &config)?;

    for arguments in [
        &["check"][..],
        &["check", "--json"],
        &["check", "--probe-relays", "--timeout-secs", "10"],
        &["check", "--probe-relays", "--timeout-secs", "10", "--json"],
    ] {
        let (_, shown) = finish(fixture.client(arguments))?;
        assert!(shown.contains("inline"), "{shown}");
        assert_no_leak(&format!("{arguments:?}"), &shown, &EVERYTHING);
    }
    // `config show` prints the request path on purpose, but no token.
    let (status, shown) = finish(fixture.client(&["config", "show"]))?;
    assert!(status.success(), "{shown}");
    assert!(shown.contains("[redacted]"), "{shown}");
    assert_no_leak("config show", &shown, &TOKENS);

    let status_file = fixture.path("status.toml");
    let status_argument = status_file.to_str().context("path")?;
    let client = Process::spawn(fixture.client(&["--status-file", status_argument]))?;
    let proxy = client.address("Qiankui socks5 listening on ")?;
    // The relay refuses the port, which makes the client log a failed connection.
    assert_ne!(socks_connect(proxy, 1)?, 0);
    // A rejected rule file is reported without its contents.
    fixture.write("domains.txt", RULE_CANARY)?;
    client.signal("-HUP")?;
    client.expect_output("reload failed")?;
    let snapshot = wait_until("health events in the status file", || {
        fs::read_to_string(&status_file).ok().filter(|text| {
            text.contains("rules_reload_ok = false") && text.contains("member inline: healthy -> ")
        })
    })?;
    assert_no_leak("status file", &snapshot, &EVERYTHING);
    let (status, shown) = finish(fixture.client(&["--status-file", status_argument, "status"]))?;
    assert!(status.success(), "{shown}");
    assert_no_leak("status command", &shown, &EVERYTHING);
    assert_no_leak("client output", &client.stop()?, &EVERYTHING);
    let printed = relay.stop()?;
    assert!(printed.contains("accessible by other users"), "{printed}");
    assert_no_leak("relay output", &printed, &EVERYTHING);

    // Parse errors are where a file's contents are most likely to be echoed.
    for broken in [
        format!("token = \"{BROKEN_TOKEN}"),
        format!("token = \"{BROKEN_TOKEN}\"\ntoken = \"{BROKEN_TOKEN}\""),
        format!("tokne = \"{BROKEN_TOKEN}\""),
        format!("token = \"{BROKEN_TOKEN} with spaces\""),
        format!("token = [\"{BROKEN_TOKEN}\"]"),
    ] {
        fixture.write("config.toml", &relay_entry("home", port, &broken))?;
        for arguments in [
            &["run"][..],
            &["check"],
            &["check", "--json"],
            &["config", "show"],
        ] {
            let (status, shown) = finish(fixture.client(arguments))?;
            assert!(!status.success(), "{arguments:?}: {shown}");
            assert_no_leak(&format!("{arguments:?}"), &shown, &TOKENS);
        }
        fixture.write(
            "credentials.toml",
            &format!("[[credentials]]\nid = \"a\"\n{broken}\n"),
        )?;
        let mut relay = fixture.relay();
        relay.args(["--credentials-file", "credentials.toml"]);
        let relay = Process::spawn(relay)?;
        assert!(!relay.wait_output(|text| text.contains("listening on"))?);
        assert_no_leak("relay startup error", &relay.text(), &TOKENS);
    }
    Ok(())
}

// C10: an unwritable status file is reported once and does not stop the client.

fn plain_config(extra: &str) -> String {
    format!(
        "schema_version = 1\n{}\n[[groups]]\nname = \"home\"\nmembers = [\"home\"]\n\
         on_failure = \"reject\"\n\n[[inbounds]]\nname = \"socks\"\nlisten = \"127.0.0.1:0\"\ngroup = \"home\"\n{extra}",
        relay_entry("home", 9, "token = \"a-plain-command-token-0123456789\"")
    )
}

#[test]
fn c10_an_unwritable_status_file_is_reported_once_until_it_recovers() -> anyhow::Result<()> {
    const WARNING: &str = "could not write status file";
    let fixture = Fixture::new()?;
    fixture.write("domains.txt", "cn\n")?;
    fixture.write(
        "config.toml",
        &plain_config("[routing]\ndirect_domain_file = \"domains.txt\"\n"),
    )?;
    let status_file = fixture.path("status.toml");
    fs::create_dir(&status_file)?;
    let status_argument = status_file.to_str().context("path")?;
    let mut client = Process::spawn(fixture.client(&["--status-file", status_argument]))?;
    client.expect_output(WARNING)?;

    // Each rejected reload is announced and then writes the status, so announcing the
    // next one proves that the previous write was attempted.
    fixture.write("domains.txt", "not a domain!\n")?;
    for attempt in 1..=3 {
        client.signal("-HUP")?;
        client.expect_times("reload failed", attempt)?;
    }
    client.assert_running()?;
    assert_eq!(
        client.text().matches(WARNING).count(),
        1,
        "{}",
        client.text()
    );

    fs::remove_dir(&status_file)?;
    fixture.write("domains.txt", "cn\n")?;
    client.signal("-HUP")?;
    let pid = format!("pid = {}\n", client.child.id());
    wait_until("the status file to recover", || {
        fs::read_to_string(&status_file)
            .ok()
            .filter(|text| text.contains(&pid) && text.contains("rules_reload_attempts = 4"))
    })?;
    client.assert_running()?;
    assert_eq!(
        client.text().matches(WARNING).count(),
        1,
        "{}",
        client.text()
    );
    Ok(())
}

// C11: Merlin's `reload` can confirm a `SIGHUP` when there are no rule files.

/// The awk program that `qiankui-merlin.sh reload` runs over the status file.
fn merlin_reload_awk() -> anyhow::Result<&'static str> {
    const SCRIPT: &str = include_str!("../deploy/merlin/qiankui-merlin.sh");
    let (_, function) = SCRIPT
        .split_once("reload_status() {")
        .context("qiankui-merlin.sh has no reload_status")?;
    let (_, program) = function
        .split_once("awk -v pid=\"$1\" '")
        .context("reload_status does not run awk")?;
    let (program, _) = program
        .split_once("' \"$STATUS_FILE\"")
        .context("the awk program does not end as expected")?;
    Ok(program)
}

/// `generation attempts ok`, as the script sees them.
fn merlin_reload_status(status_file: &Path, pid: u32) -> anyhow::Result<Option<String>> {
    let output = Command::new("awk")
        .arg("-v")
        .arg(format!("pid={pid}"))
        .arg(merlin_reload_awk()?)
        .arg(status_file)
        .stderr(Stdio::null())
        .output()?;
    Ok(output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .take(3)
            .collect::<Vec<_>>()
            .join(" ")
    }))
}

#[test]
fn c11_a_reload_without_rule_files_is_confirmed_to_merlin() -> anyhow::Result<()> {
    const MESSAGE: &str = "SIGHUP: no rule files to reload";
    for routing in ["", "[routing]\nreject_domains = [\"ads.example\"]\n"] {
        let fixture = Fixture::new()?;
        fixture.write("config.toml", &plain_config(routing))?;
        let status_file = fixture.path("status.toml");
        let status_argument = status_file.to_str().context("path")?;
        let client = Process::spawn(fixture.client(&["--status-file", status_argument]))?;
        let pid = client.child.id();
        let initial = wait_until("the first snapshot", || {
            merlin_reload_status(&status_file, pid).transpose()
        })??;
        assert_eq!(initial, "1 0 true");

        for reload in 1..=2 {
            client.signal("-HUP")?;
            let snapshot = wait_until("the handled SIGHUP", || {
                fs::read_to_string(&status_file)
                    .ok()
                    .filter(|text| text.matches(MESSAGE).count() == reload)
            })?;
            assert_eq!(
                merlin_reload_status(&status_file, pid)?.as_deref(),
                Some(format!("{} {reload} true", reload + 1).as_str()),
                "{snapshot}"
            );
            // TOML puts top-level keys before the first table header.
            let (top_level, _) = snapshot.split_once("\n[").context("no tables")?;
            assert!(top_level.contains(&format!("rules_generation = {}", reload + 1)));
            assert!(top_level.contains(&format!("rules_reload_attempts = {reload}")));
        }
    }
    Ok(())
}

// C12: the relay survives `SIGHUP` as soon as it says that it is listening.

#[test]
fn c12_a_sighup_right_after_the_listening_line_does_not_kill_the_relay() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    let mut command = fixture.relay();
    command.arg("--allow-private");
    command.env("QIANKUI_TOKEN", "a-relay-signal-token-0123456789");

    // Nothing reads standard error yet, so the relay stops at its first warning, just
    // after announcing that it listens. That holds it there for the signal.
    let (mut stderr, writer) = std::io::pipe()?;
    let mut filler = writer.try_clone()?;
    let filler = thread::spawn(move || filler.write_all(&[b'.'; 1 << 20]));
    let mut child = command.stdout(Stdio::piped()).stderr(writer).spawn()?;
    // The command holds the writing end of the pipe.
    drop(command);
    let output = Output::default();
    collect(child.stdout.take().context("stdout")?, output.clone());
    let mut relay = Process { child, output };

    relay.expect_output("Allowed destination ports")?;
    relay.signal("-HUP")?;
    let drain = thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    // Standard error is not collected, so only standard output closes.
    let reloaded = wait_until("the reload or the end of the relay", || {
        if relay.text().contains("Reloaded TLS certificate") {
            Some(true)
        } else {
            relay.child.try_wait().ok().flatten().map(|_| false)
        }
    })?;
    ensure!(
        reloaded || relay.text().contains("Reloaded TLS certificate"),
        "the relay ended with {:?}:\n{}",
        relay.child.try_wait()?,
        relay.text()
    );
    relay.assert_running()?;
    drop(relay);
    filler.join().expect("filler")?;
    drain.join().expect("drain")?;
    Ok(())
}

#[test]
fn c12_a_readable_credentials_file_is_warned_about_and_sighup_reloads() -> anyhow::Result<()> {
    const FIRST: &str = "CANARY-first-relay-credential-4d8a2c6e";
    const SECOND: &str = "CANARY-second-relay-credential-9b3f7a1d";
    let fixture = Fixture::new()?;
    fixture.write(
        "credentials.toml",
        &format!(
            "[[credentials]]\nid = \"one\"\ntoken = \"{FIRST}\"\n\
             [[credentials]]\nid = \"two\"\ntoken = \"{SECOND}\"\n"
        ),
    )?;
    fs::set_permissions(
        fixture.path("credentials.toml"),
        fs::Permissions::from_mode(0o644),
    )?;
    let mut command = fixture.relay();
    command.args(["--credentials-file", "credentials.toml"]);
    let mut relay = Process::spawn(command)?;
    relay.expect_output("listening on")?;
    relay.signal("-HUP")?;
    relay.expect_output("Reloaded TLS certificate")?;
    relay.assert_running()?;

    let printed = relay.stop()?;
    assert!(
        printed.contains("credentials.toml is accessible by other users"),
        "{printed}"
    );
    assert_no_leak("relay output", &printed, &[FIRST, SECOND]);
    Ok(())
}
