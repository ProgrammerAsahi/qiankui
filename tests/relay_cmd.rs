//! Runs `qiankui-relay` as a service manager would.

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use anyhow::Context;
use qiankui::{
    auth::Token,
    transport::{H2StreamOptions, H2StreamTransport, OpenContext},
};
use rcgen::{CertifiedKey, generate_simple_self_signed};

const TOKEN: &str = "a-relay-command-token-0123456789";
const SECRET_PATH: &str = "/s3cret-7f1c0a55";

/// Kills the relay when a test ends early.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn relay_command(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_qiankui-relay"));
    command
        .current_dir(directory)
        .args(["--listen", "127.0.0.1:0"])
        .args(["--cert", "cert.pem", "--key", "key.pem"])
        .env_remove("QIANKUI_RELAY_PATH")
        .env("QIANKUI_TOKEN", TOKEN)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn write_certificate(directory: &Path) -> anyhow::Result<()> {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
    fs::write(directory.join("cert.pem"), cert.pem())?;
    fs::write(directory.join("key.pem"), signing_key.serialize_pem())?;
    Ok(())
}

/// Starts a relay, sends a `PING` to `path`, and returns everything the relay printed.
async fn ping(directory: &Path, mut command: Command, path: &str) -> anyhow::Result<String> {
    let mut relay = Relay(command.spawn()?);
    let mut stdout = BufReader::new(relay.0.stdout.take().context("stdout")?);
    let mut output = String::new();
    while !output.contains("Allowed destination ports") {
        assert_ne!(stdout.read_line(&mut output)?, 0, "the relay stopped");
    }
    let (_, rest) = output.split_once("127.0.0.1:").context("address")?;
    let port: u16 = rest.split(' ').next().context("port")?.parse()?;

    let transport = H2StreamTransport::from_options(H2StreamOptions {
        path: path.to_owned(),
        ca_path: Some(directory.join("cert.pem")),
        ..H2StreamOptions::new(format!("https://127.0.0.1:{port}"), Token::parse(TOKEN)?)
    })?;
    transport
        .ping(&OpenContext::with_timeout(Duration::from_secs(10)))
        .await?;

    relay.0.kill()?;
    stdout.read_to_string(&mut output)?;
    let mut stderr = relay.0.stderr.take().context("stderr")?;
    stderr.read_to_string(&mut output)?;
    Ok(output)
}

#[tokio::test]
async fn the_request_path_is_used_but_never_printed() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    write_certificate(directory.path())?;
    fs::write(directory.path().join("path"), format!("{SECRET_PATH}\n"))?;

    let mut from_environment = relay_command(directory.path());
    from_environment.env("QIANKUI_RELAY_PATH", SECRET_PATH);
    let mut from_file = relay_command(directory.path());
    from_file.args(["--path-file", "path", "--h2-only"]);
    let mut from_argument = relay_command(directory.path());
    from_argument.args(["--path", SECRET_PATH]);
    for (command, source) in [
        (from_environment, "QIANKUI_RELAY_PATH"),
        (from_file, "--path-file"),
        (from_argument, "--path"),
    ] {
        let output = ping(directory.path(), command, SECRET_PATH).await?;
        assert!(!output.contains(&SECRET_PATH[1..]), "{output}");
        let expected = format!("v2 stream path: from {source}\n");
        assert!(output.contains(&expected), "{output}");
        let h2_only = source == "--path-file";
        assert_eq!(output.contains("HTTP/2 only"), h2_only, "{output}");
    }

    let output = ping(
        directory.path(),
        relay_command(directory.path()),
        "/qiankui/v2",
    )
    .await?;
    assert!(output.contains("from the built-in default"), "{output}");
    Ok(())
}

#[test]
fn an_unusable_path_is_an_error_that_does_not_quote_it() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    write_certificate(directory.path())?;
    // Falling back to the well-known default would hide the mistake.
    for path in ["", "s3cret-without-slash", "/s3cret?query"] {
        let output = relay_command(directory.path())
            .env("QIANKUI_RELAY_PATH", path)
            .output()?;
        assert!(!output.status.success(), "{path:?}");
        let shown = String::from_utf8(output.stdout)? + &String::from_utf8(output.stderr)?;
        assert!(shown.contains("QIANKUI_RELAY_PATH is invalid"), "{shown}");
        assert!(!shown.contains("s3cret"), "{shown}");
    }
    Ok(())
}
