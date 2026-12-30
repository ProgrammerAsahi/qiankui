use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::Duration,
};

use anyhow::{Context, ensure};
use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/ProgrammerAsahi/qiankui/releases/latest/download/qiankui-update.json";

const RELEASE_PUBLIC_KEY: &str = include_str!("../packaging/qiankui-release.pub");
const MANIFEST_LIMIT: u64 = 64 * 1024;
const SIGNATURE_LIMIT: u64 = 16 * 1024;
const BINARY_LIMIT: u64 = 100 * 1024 * 1024;
const USER_AGENT: &str = concat!("qiankui/", env!("CARGO_PKG_VERSION"));
/// How often a freshly written candidate is run while the kernel reports it busy.
#[cfg(unix)]
const BUSY_ATTEMPTS: u32 = 20;
/// Pause between those runs, which bounds the whole wait to about 200 ms.
#[cfg(unix)]
const BUSY_DELAY: Duration = Duration::from_millis(10);

#[derive(Debug, Eq, PartialEq)]
pub enum UpdateStatus {
    UpToDate { current: Version, latest: Version },
    Available { current: Version, latest: Version },
    ManagedByHomebrew { current: Version, latest: Version },
    Updated { previous: Version, current: Version },
}

#[derive(Debug, Deserialize)]
struct UpdateManifest {
    schema_version: u32,
    channel: String,
    version: String,
    published_at: String,
    artifacts: BTreeMap<String, ManifestArtifact>,
}

#[derive(Debug, Deserialize)]
struct ManifestArtifact {
    url: String,
    sha256: String,
    size: u64,
}

#[derive(Debug)]
struct ValidatedUpdate {
    version: Version,
    artifact: ValidatedArtifact,
}

#[derive(Debug)]
struct ValidatedArtifact {
    url: Url,
    sha256: String,
    size: u64,
}

pub fn update(check_only: bool) -> anyhow::Result<UpdateStatus> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .context("the built-in client version is invalid")?;
    let release = Release {
        manifest_url: DEFAULT_MANIFEST_URL,
        public_key: RELEASE_PUBLIC_KEY,
        target: supported_target()?,
        current,
    };
    let agent = http_agent();
    update_from(
        release,
        check_only,
        |url, limit| fetch_bytes(&agent, url, limit),
        || std::env::current_exe().context("could not locate the running qiankui"),
    )
}

/// Where releases come from, whom to trust, and what is running. [`update`] fills in the
/// built-in values; tests substitute their own.
pub(crate) struct Release<'a> {
    pub manifest_url: &'a str,
    pub public_key: &'a str,
    pub target: &'a str,
    pub current: Version,
}

/// Installs the latest release over `executable` if it is newer and correctly signed.
/// `fetch` downloads at most the given number of bytes from a URL.
pub(crate) fn update_from(
    release: Release<'_>,
    check_only: bool,
    fetch: impl Fn(&Url, u64) -> anyhow::Result<Vec<u8>>,
    executable: impl FnOnce() -> anyhow::Result<PathBuf>,
) -> anyhow::Result<UpdateStatus> {
    let manifest_url = parse_https_url(release.manifest_url, "update manifest URL")?;
    let update = fetch_update(&fetch, &manifest_url, release.public_key, release.target)?;
    let current = release.current;

    if update.version <= current {
        return Ok(UpdateStatus::UpToDate {
            current,
            latest: update.version,
        });
    }
    if check_only {
        return Ok(UpdateStatus::Available {
            current,
            latest: update.version,
        });
    }

    let executable = executable()?;
    if is_homebrew_managed(&executable) {
        return Ok(UpdateStatus::ManagedByHomebrew {
            current,
            latest: update.version,
        });
    }

    let binary = fetch(&update.artifact.url, update.artifact.size + 1)
        .context("could not download the client update")?;
    verify_artifact(&binary, &update.artifact)?;
    install_candidate(&executable, &binary, &update.version)?;

    Ok(UpdateStatus::Updated {
        previous: current,
        current: update.version,
    })
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(5)
        .timeout_global(Some(Duration::from_secs(90)))
        .build()
        .into()
}

fn fetch_update(
    fetch: &impl Fn(&Url, u64) -> anyhow::Result<Vec<u8>>,
    manifest_url: &Url,
    public_key: &str,
    target: &str,
) -> anyhow::Result<ValidatedUpdate> {
    let manifest =
        fetch(manifest_url, MANIFEST_LIMIT).context("could not download the update manifest")?;
    let signature_url = signature_url(manifest_url)?;
    let signature = fetch(&signature_url, SIGNATURE_LIMIT)
        .context("could not download the update manifest signature")?;
    let signature = std::str::from_utf8(&signature).context("manifest signature is not UTF-8")?;

    verify_signature(&manifest, signature, public_key)?;
    validate_manifest(&manifest, target)
}

fn fetch_bytes(agent: &ureq::Agent, url: &Url, limit: u64) -> anyhow::Result<Vec<u8>> {
    let mut response = agent
        .get(url.as_str())
        .header("User-Agent", USER_AGENT)
        .call()
        .with_context(|| format!("GET {url} failed"))?;
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .with_context(|| format!("could not read {url}"))
}

fn verify_signature(content: &[u8], encoded: &str, public_key: &str) -> anyhow::Result<()> {
    let public_key = PublicKey::decode(public_key).context("release public key is invalid")?;
    let signature = Signature::decode(encoded).context("manifest signature is malformed")?;
    public_key
        .verify(content, &signature, false)
        .context("manifest signature verification failed")
}

fn validate_manifest(content: &[u8], target: &str) -> anyhow::Result<ValidatedUpdate> {
    let mut manifest: UpdateManifest =
        serde_json::from_slice(content).context("update manifest is invalid JSON")?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported update manifest schema {}",
        manifest.schema_version
    );
    ensure!(
        manifest.channel == "stable",
        "manifest channel is not stable"
    );
    ensure!(
        !manifest.published_at.trim().is_empty(),
        "manifest publication time is missing"
    );

    let version = Version::parse(&manifest.version).context("manifest version is invalid")?;
    ensure!(
        version.pre.is_empty() && version.build.is_empty(),
        "stable manifest version must not contain prerelease or build metadata"
    );
    let artifact = manifest
        .artifacts
        .remove(target)
        .with_context(|| format!("manifest has no client for {target}"))?;
    ensure!(
        artifact.size > 0 && artifact.size <= BINARY_LIMIT,
        "manifest artifact size is outside the allowed range"
    );
    ensure!(
        artifact.sha256.len() == 64
            && artifact
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "manifest artifact SHA-256 is not canonical"
    );

    Ok(ValidatedUpdate {
        version,
        artifact: ValidatedArtifact {
            url: parse_https_url(&artifact.url, "artifact URL")?,
            sha256: artifact.sha256,
            size: artifact.size,
        },
    })
}

fn parse_https_url(value: &str, label: &str) -> anyhow::Result<Url> {
    let url = Url::parse(value).with_context(|| format!("{label} is invalid"))?;
    ensure!(url.scheme() == "https", "{label} must use HTTPS");
    ensure!(url.host_str().is_some(), "{label} has no host");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "{label} must not contain credentials"
    );
    Ok(url)
}

fn signature_url(manifest_url: &Url) -> anyhow::Result<Url> {
    ensure!(
        !manifest_url.path().ends_with('/'),
        "manifest URL must name a file"
    );
    let mut url = manifest_url.clone();
    url.set_path(&format!("{}.minisig", manifest_url.path()));
    Ok(url)
}

fn verify_artifact(binary: &[u8], artifact: &ValidatedArtifact) -> anyhow::Result<()> {
    ensure!(
        binary.len() as u64 == artifact.size,
        "downloaded client size differs from the signed manifest"
    );
    ensure!(
        sha256_hex(binary) == artifact.sha256,
        "downloaded client SHA-256 differs from the signed manifest"
    );
    Ok(())
}

fn sha256_hex(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(unix)]
fn install_candidate(path: &Path, binary: &[u8], version: &Version) -> anyhow::Result<()> {
    install_candidate_with(path, binary, version, version_check, thread::sleep)
}

#[cfg(unix)]
fn version_check(candidate: &Path) -> io::Result<Output> {
    Command::new(candidate).arg("--version").output()
}

/// [`install_candidate`] with the way the candidate is run, and waited for, supplied by
/// the caller.
#[cfg(unix)]
fn install_candidate_with(
    path: &Path,
    binary: &[u8],
    version: &Version,
    mut run: impl FnMut(&Path) -> io::Result<Output>,
    mut wait: impl FnMut(Duration),
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let parent = path
        .parent()
        .context("the running client has no parent directory")?;
    let mode = fs::metadata(path)
        .with_context(|| format!("could not inspect {}", path.display()))?
        .permissions()
        .mode();
    let mut candidate = tempfile::Builder::new()
        .prefix(".qiankui-update-")
        .tempfile_in(parent)
        .with_context(|| format!("could not stage an update in {}", parent.display()))?;
    candidate
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    candidate.write_all(binary)?;
    candidate.as_file().sync_all()?;
    let candidate = candidate.into_temp_path();

    // Linux refuses to execute a file that is open for writing (`ETXTBSY`). Another
    // thread that forks can inherit the staging descriptor and keep it open until its
    // own `exec`, so only that error is worth a short wait.
    let mut attempt = 1;
    let output = loop {
        match run(&candidate) {
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy && attempt < BUSY_ATTEMPTS =>
            {
                attempt += 1;
                wait(BUSY_DELAY);
            }
            result => break result,
        }
    }
    .context("downloaded client could not be executed")?;
    ensure!(
        output.status.success(),
        "downloaded client failed its version check"
    );
    let reported = std::str::from_utf8(&output.stdout)
        .context("downloaded client returned a non-UTF-8 version")?
        .trim();
    ensure!(
        reported == format!("qiankui {version}"),
        "downloaded client reports an unexpected version: {reported}"
    );

    candidate
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("could not replace {} atomically", path.display()))?;
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
fn install_candidate(_path: &Path, _binary: &[u8], _version: &Version) -> anyhow::Result<()> {
    anyhow::bail!("self-update is not supported on this operating system")
}

fn is_homebrew_managed(path: &Path) -> bool {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical
        .components()
        .any(|component| component.as_os_str() == OsStr::new("Cellar"))
}

fn supported_target() -> anyhow::Result<&'static str> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok("aarch64-apple-darwin")
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        anyhow::bail!("updates are available only for macOS arm64")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBLIC_KEY: &str = "untrusted comment: minisign public key E7620F1842B4E81F\n\
RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    const TEST_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\n\
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n\
trusted comment: timestamp:1556193335\tfile:test\n\
y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==\n";

    fn manifest() -> Vec<u8> {
        br#"{
          "schema_version": 1,
          "channel": "stable",
          "version": "0.2.0",
          "published_at": "2026-07-10T00:00:00Z",
          "artifacts": {
            "aarch64-apple-darwin": {
              "url": "https://github.com/ProgrammerAsahi/qiankui/releases/download/v0.2.0/qiankui-aarch64-apple-darwin",
              "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "size": 123
            }
          }
        }"#
        .to_vec()
    }

    #[test]
    fn verifies_prehashed_minisign_signature() -> anyhow::Result<()> {
        verify_signature(b"test", TEST_SIGNATURE, TEST_PUBLIC_KEY)?;
        assert!(verify_signature(b"tampered", TEST_SIGNATURE, TEST_PUBLIC_KEY).is_err());
        Ok(())
    }

    #[test]
    fn release_public_key_is_well_formed() -> anyhow::Result<()> {
        PublicKey::decode(RELEASE_PUBLIC_KEY)?;
        Ok(())
    }

    #[test]
    fn validates_stable_target_artifact() -> anyhow::Result<()> {
        let update = validate_manifest(&manifest(), "aarch64-apple-darwin")?;
        assert_eq!(update.version, Version::new(0, 2, 0));
        assert_eq!(update.artifact.size, 123);
        Ok(())
    }

    #[test]
    fn schema_v1_tolerates_unknown_fields_and_extra_targets() -> anyhow::Result<()> {
        // Later releases may list more targets or add fields; v1 clients must keep
        // validating their own artifact.
        let extended = String::from_utf8(manifest())?.replace(
            r#""artifacts": {"#,
            r#""notes": "future field",
          "artifacts": {
            "x86_64-unknown-linux-musl": {
              "url": "https://github.com/ProgrammerAsahi/qiankui/releases/download/v0.2.0/qiankui-router-x86_64-unknown-linux-musl",
              "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              "size": 456,
              "kind": "router"
            },"#,
        );
        let update = validate_manifest(extended.as_bytes(), "aarch64-apple-darwin")?;
        assert_eq!(update.artifact.size, 123);
        assert!(
            update
                .artifact
                .url
                .path()
                .ends_with("/qiankui-aarch64-apple-darwin")
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_target_and_non_https_artifact() {
        assert!(validate_manifest(&manifest(), "x86_64-apple-darwin").is_err());
        let insecure = String::from_utf8(manifest())
            .unwrap()
            .replace("https://github.com", "http://github.com");
        assert!(validate_manifest(insecure.as_bytes(), "aarch64-apple-darwin").is_err());
    }

    #[test]
    fn rejects_prerelease_build_metadata_and_malformed_versions() -> anyhow::Result<()> {
        let with_version = |version: &str| -> anyhow::Result<Vec<u8>> {
            let manifest = String::from_utf8(manifest())?;
            let replaced = manifest.replace(
                r#""version": "0.2.0""#,
                &format!(r#""version": "{version}""#),
            );
            assert_ne!(replaced, manifest);
            Ok(replaced.into_bytes())
        };
        let rejection = |version: &str| -> anyhow::Result<String> {
            let error = validate_manifest(&with_version(version)?, "aarch64-apple-darwin")
                .expect_err(version);
            Ok(error.to_string())
        };

        let accepted = validate_manifest(&with_version("1.2.3")?, "aarch64-apple-darwin")?;
        assert_eq!(accepted.version, Version::new(1, 2, 3));
        for version in ["1.2.3-rc.1", "1.2.3+meta", "1.2.3-rc.1+meta"] {
            assert_eq!(
                rejection(version)?,
                "stable manifest version must not contain prerelease or build metadata",
                "{version}"
            );
        }
        for version in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "v1.2.3",
            " 1.2.3",
            "1.2.3 ",
            "01.2.3",
            "1.2.x",
            "1.2.-3",
            "1.2.3-",
            "1.2.3+",
            "18446744073709551616.0.0",
        ] {
            assert_eq!(
                rejection(version)?,
                "manifest version is invalid",
                "{version:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn recognizes_homebrew_cellar() {
        assert!(is_homebrew_managed(Path::new(
            "/opt/homebrew/Cellar/qiankui/0.1.0/bin/qiankui"
        )));
        assert!(!is_homebrew_managed(Path::new(
            "/Users/example/.cargo/bin/qiankui"
        )));
    }

    #[test]
    fn derives_signature_url_and_hash() -> anyhow::Result<()> {
        let manifest = Url::parse(DEFAULT_MANIFEST_URL)?;
        assert_eq!(
            signature_url(&manifest)?.as_str(),
            "https://github.com/ProgrammerAsahi/qiankui/releases/latest/download/qiankui-update.json.minisig"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn atomically_installs_a_version_checked_candidate() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir()?;
        let destination = temporary.path().join("qiankui");
        fs::write(&destination, b"old client")?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))?;
        let candidate = b"#!/bin/sh\nprintf 'qiankui 0.2.0\\n'\n";

        install_candidate(&destination, candidate, &Version::new(0, 2, 0))?;

        assert_eq!(fs::read(&destination)?, candidate);
        assert_eq!(
            fs::metadata(&destination)?.permissions().mode() & 0o777,
            0o755
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn failed_candidate_check_preserves_current_client() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir()?;
        let destination = temporary.path().join("qiankui");
        fs::write(&destination, b"old client")?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))?;
        let wrong_version = b"#!/bin/sh\nprintf 'qiankui 9.9.9\\n'\n";

        assert!(install_candidate(&destination, wrong_version, &Version::new(0, 2, 0)).is_err());
        assert_eq!(fs::read(&destination)?, b"old client");
        Ok(())
    }

    // Fixtures signed with a throwaway key for an artifact that only prints a version.
    const SIGNER_PUBLIC_KEY: &str =
        "untrusted comment: test key\nRWQBAgMEBQYHCEeJryRZBfwGC1ikVLI2QRbhD+HgtEi9BBr1HqJCG/7b\n";
    const OTHER_PUBLIC_KEY: &str =
        "untrusted comment: test key\nRWQBAgMEBQYHCKDoX9LuGTqQuj7aH8O9xvaFWcoyLcCFfIROgf6Js8eh\n";
    const MANIFEST: &str = r#"{"schema_version":1,"channel":"stable","version":"999.0.0","published_at":"2026-01-01T00:00:00Z","artifacts":{"test-target":{"url":"https://releases.test/qiankui","sha256":"a6f4c3d5662ea66e611b93209137e36d365e2df3839f3c8ea6e612c877d96eab","size":37}}}"#;
    const MANIFEST_SHORT: &str = r#"{"schema_version":1,"channel":"stable","version":"999.0.0","published_at":"2026-01-01T00:00:00Z","artifacts":{"test-target":{"url":"https://releases.test/qiankui","sha256":"a6f4c3d5662ea66e611b93209137e36d365e2df3839f3c8ea6e612c877d96eab","size":36}}}"#;
    const MANIFEST_LONG: &str = r#"{"schema_version":1,"channel":"stable","version":"999.0.0","published_at":"2026-01-01T00:00:00Z","artifacts":{"test-target":{"url":"https://releases.test/qiankui","sha256":"a6f4c3d5662ea66e611b93209137e36d365e2df3839f3c8ea6e612c877d96eab","size":38}}}"#;
    const MANIFEST_SIGNATURE: &str = "untrusted comment: signature from a test key\n\
RUQBAgMEBQYHCNzAjbQsulbB3ZWYD4YzDczmEDaTmYYkIlJ/ud8RgvEIXw4iyDJvEfbPKl8FvOiFaun5RXRxQTK9rZgXZUe67Qs=\n\
trusted comment: timestamp:1700000000\tfile:qiankui-update.json\n\
aIi0pRHmszc7S2lcTQPIPSiNfi+Is8ICENCQhNdvSB7TCdRON2FNxJZIztQslnWSnZ7zpGTUyRlnQ+cRh1jcAA==\n";
    const LEGACY_SIGNATURE: &str = "untrusted comment: signature from a test key\n\
RWQBAgMEBQYHCBFfOAz9C3K/zCBvTXjuFRjWDScKTJ9SruDFsMN+KJjxEnS8fjX3c5vxhpyqCyN8dwK25/f2hEoNGesGjNZC4w0=\n\
trusted comment: timestamp:1700000000\tfile:qiankui-update.json\n\
f3nCMkH2FuXbtL20PcI1VaoHxTVQf2o5NeXduJ6N+nwdIeC5w2LmskmiSVBVkvsM2YKlmphd/7m97h8NfYgOBQ==\n";
    const SHORT_SIGNATURE: &str = "untrusted comment: signature from a test key\n\
RUQBAgMEBQYHCNCVJhy2sKIBmqkPi3EfQYeQQKFsb7ECNfJYIBbFpBJ+BG8Y1U26mRhGBDqyEqhZawgSg+jth+qVVSX/kCZBAAY=\n\
trusted comment: timestamp:1700000000\tfile:qiankui-update.json\n\
TeOY6r99+dY7ytq/k4XCJnGHM5B8xFu+ey5Ms+OZfrPdBhOnCuIJgrTavrGnQMoxx0UPx0+nORQ02kXqP0YjCw==\n";
    const LONG_SIGNATURE: &str = "untrusted comment: signature from a test key\n\
RUQBAgMEBQYHCER3hyevx+yNaM+XiROBKQbYppnD3sT2CjYZ3woWj57vXsbDzKp5NBGoRsEtM+bkY9jNjZIGUmxnSnNlI42YdAE=\n\
trusted comment: timestamp:1700000000\tfile:qiankui-update.json\n\
7RnEd+2gJnSN7hXPteE8T6w/4zVZEWy6sJsdn26g1phO/wUqnqOevp9TVz1pHijYp4cbHQMZD9XANbucuCGmBA==\n";

    const ARTIFACT: &[u8] = b"#!/bin/sh\nprintf 'qiankui 999.0.0\\n'\n";
    const OLD_CLIENT: &[u8] = b"old client";

    /// Serves `files` over HTTP on loopback until the test process ends.
    fn serve_files(files: Vec<(&'static str, Vec<u8>)>) -> std::net::SocketAddr {
        use std::io::{BufRead, BufReader};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = BufReader::new(stream.try_clone().unwrap()).lines();
                let request = head.next().unwrap().unwrap();
                while head.next().is_some_and(|line| !line.unwrap().is_empty()) {}
                let path = request.split(' ').nth(1).unwrap();
                let body = files.iter().find(|(name, _)| *name == path);
                let (status, body) = match body {
                    Some((_, body)) => ("200 OK", body.as_slice()),
                    None => ("404 Not Found", &[][..]),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                // A client that has read enough may hang up first.
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        address
    }

    /// The names in `directory`, sorted.
    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Updates an installed `qiankui` from a server with these three files, and returns
    /// the result with what is installed afterwards.
    #[cfg(unix)]
    fn update_with(
        manifest: &str,
        signature: &str,
        artifact: &[u8],
        public_key: &str,
    ) -> anyhow::Result<(anyhow::Result<UpdateStatus>, Vec<u8>)> {
        use std::os::unix::fs::PermissionsExt;

        let server = serve_files(vec![
            ("/qiankui-update.json", manifest.into()),
            ("/qiankui-update.json.minisig", signature.into()),
            ("/qiankui", artifact.into()),
        ]);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        let directory = tempfile::tempdir()?;
        let installed = directory.path().join("qiankui");
        fs::write(&installed, OLD_CLIENT)?;
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755))?;

        let result = update_from(
            Release {
                manifest_url: "https://releases.test/qiankui-update.json",
                public_key,
                target: "test-target",
                current: Version::new(0, 1, 0),
            },
            false,
            |url, limit| {
                assert_eq!(url.host_str(), Some("releases.test"));
                let local = Url::parse(&format!("http://{server}{}", url.path()))?;
                fetch_bytes(&agent, &local, limit)
            },
            || Ok(installed.clone()),
        );
        assert_eq!(entries(directory.path()), ["qiankui"], "a file was left");
        Ok((result, fs::read(&installed)?))
    }

    /// Changes one character of the given line of a signature file.
    fn alter_line(signature: &str, line: usize) -> String {
        let mut lines: Vec<String> = signature.lines().map(str::to_owned).collect();
        // Inside the signature bytes, past the algorithm and key identifier.
        let replacement = if &lines[line][40..41] == "A" {
            "B"
        } else {
            "A"
        };
        lines[line].replace_range(40..41, replacement);
        lines.join("\n") + "\n"
    }

    #[cfg(unix)]
    #[test]
    fn a_correctly_signed_release_is_installed() -> anyhow::Result<()> {
        let (result, installed) =
            update_with(MANIFEST, MANIFEST_SIGNATURE, ARTIFACT, SIGNER_PUBLIC_KEY)?;
        assert_eq!(
            result?,
            UpdateStatus::Updated {
                previous: Version::new(0, 1, 0),
                current: Version::new(999, 0, 0),
            }
        );
        assert_eq!(installed, ARTIFACT);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn anything_but_the_signed_release_is_rejected() -> anyhow::Result<()> {
        // A real signature of the manifest, only in the old form.
        PublicKey::decode(SIGNER_PUBLIC_KEY)?.verify(
            MANIFEST.as_bytes(),
            &Signature::decode(LEGACY_SIGNATURE)?,
            true,
        )?;
        let retimed = MANIFEST_SIGNATURE.replace("timestamp:1700000000", "timestamp:1700000001");
        assert_ne!(retimed, MANIFEST_SIGNATURE);
        let corrupt = alter_line(MANIFEST_SIGNATURE, 1);
        // The same size, so that only the hash can tell.
        let mut other_artifact = ARTIFACT.to_vec();
        let digit = other_artifact
            .iter()
            .rposition(|byte| *byte == b'0')
            .unwrap();
        other_artifact[digit] = b'1';

        let good = (MANIFEST, MANIFEST_SIGNATURE, ARTIFACT, SIGNER_PUBLIC_KEY);
        for (case, (manifest, signature, artifact, public_key), reason) in [
            (
                "corrupt signature",
                (good.0, corrupt.as_str(), good.2, good.3),
                "signature verification failed",
            ),
            (
                "truncated signature",
                (good.0, &good.1[..80], good.2, good.3),
                "signature is malformed",
            ),
            (
                "wrong public key",
                (good.0, good.1, good.2, OTHER_PUBLIC_KEY),
                "signature verification failed",
            ),
            (
                "tampered trusted comment",
                (good.0, retimed.as_str(), good.2, good.3),
                "signature verification failed",
            ),
            (
                "legacy signature",
                (good.0, LEGACY_SIGNATURE, good.2, good.3),
                "signature verification failed",
            ),
            (
                "signature of another manifest",
                (MANIFEST_LONG, good.1, good.2, good.3),
                "signature verification failed",
            ),
            (
                "one byte more than signed",
                (MANIFEST_SHORT, SHORT_SIGNATURE, good.2, good.3),
                // Cut off while downloading.
                "larger than request limit",
            ),
            (
                "one byte less than signed",
                (MANIFEST_LONG, LONG_SIGNATURE, good.2, good.3),
                "size differs",
            ),
            (
                "other contents",
                (good.0, good.1, other_artifact.as_slice(), good.3),
                "SHA-256 differs",
            ),
        ] {
            let (result, installed) = update_with(manifest, signature, artifact, public_key)?;
            let error = format!("{:#}", result.expect_err(case));
            assert!(error.contains(reason), "{case}: {error}");
            assert_eq!(installed, OLD_CLIENT, "{case}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_installation_leaves_the_target_and_no_temporary_file() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let version = Version::new(999, 0, 0);
        let temporary = tempfile::tempdir()?;
        let installed = temporary.path().join("qiankui");
        fs::write(&installed, OLD_CLIENT)?;
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755))?;
        // The right version, then a failure.
        let failing = [ARTIFACT, b"exit 3\n"].concat();
        let error = install_candidate(&installed, &failing, &version).unwrap_err();
        assert!(error.to_string().contains("version check"), "{error:#}");
        assert_eq!(fs::read(&installed)?, OLD_CLIENT);
        assert_eq!(entries(temporary.path()), ["qiankui"]);

        // A directory cannot be replaced by a file.
        fs::remove_file(&installed)?;
        fs::create_dir(&installed)?;
        fs::write(installed.join("keep"), b"kept")?;
        let error = install_candidate(&installed, ARTIFACT, &version).unwrap_err();
        assert!(error.to_string().contains("could not replace"), "{error:#}");
        assert_eq!(fs::read(installed.join("keep"))?, b"kept");
        assert_eq!(entries(temporary.path()), ["qiankui"]);
        Ok(())
    }

    /// An installed old client in its own directory.
    #[cfg(unix)]
    fn installed_client() -> anyhow::Result<(tempfile::TempDir, PathBuf)> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let installed = directory.path().join("qiankui");
        fs::write(&installed, OLD_CLIENT)?;
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755))?;
        Ok((directory, installed))
    }

    #[cfg(unix)]
    fn io_kind(error: &anyhow::Error) -> Option<io::ErrorKind> {
        error.downcast_ref::<io::Error>().map(io::Error::kind)
    }

    // Linux refuses to execute a file that is open for writing (`ETXTBSY`), which a
    // concurrent `fork` can cause for a moment by inheriting the staging descriptor.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_candidate_that_is_briefly_busy_is_installed() -> anyhow::Result<()> {
        let (directory, installed) = installed_client()?;
        let writer = std::cell::RefCell::new(None);
        let (mut runs, mut waits) = (0, 0);

        install_candidate_with(
            &installed,
            ARTIFACT,
            &Version::new(999, 0, 0),
            |candidate| {
                runs += 1;
                if runs == 1 {
                    *writer.borrow_mut() = Some(File::options().write(true).open(candidate)?);
                }
                let result = version_check(candidate);
                if runs == 1 {
                    let kind = result.as_ref().map_err(io::Error::kind).err();
                    assert_eq!(kind, Some(io::ErrorKind::ExecutableFileBusy));
                }
                result
            },
            |delay| {
                waits += 1;
                if waits == 3 {
                    writer.borrow_mut().take();
                }
                thread::sleep(delay);
            },
        )?;

        assert!(waits >= 3, "installed after {waits} waits");
        assert_eq!(fs::read(&installed)?, ARTIFACT);
        assert_eq!(entries(directory.path()), ["qiankui"]);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_candidate_that_stays_busy_is_given_up_without_leftovers() -> anyhow::Result<()> {
        let (directory, installed) = installed_client()?;
        let mut writer = None;
        let (mut runs, mut waits) = (0, Vec::new());

        let error = install_candidate_with(
            &installed,
            ARTIFACT,
            &Version::new(999, 0, 0),
            |candidate| {
                runs += 1;
                if writer.is_none() {
                    writer = Some(File::options().write(true).open(candidate)?);
                }
                version_check(candidate)
            },
            |delay| {
                waits.push(delay);
                thread::sleep(delay);
            },
        )
        .unwrap_err();

        assert_eq!(io_kind(&error), Some(io::ErrorKind::ExecutableFileBusy));
        assert_eq!(runs, 20);
        assert_eq!(waits, [Duration::from_millis(10); 19]);
        assert_eq!(fs::read(&installed)?, OLD_CLIENT);
        assert_eq!(entries(directory.path()), ["qiankui"]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn only_a_busy_candidate_is_run_again() -> anyhow::Result<()> {
        for (kind, expected_runs) in [
            (io::ErrorKind::ExecutableFileBusy, 20),
            (io::ErrorKind::NotFound, 1),
            (io::ErrorKind::PermissionDenied, 1),
            (io::ErrorKind::Interrupted, 1),
        ] {
            let (directory, installed) = installed_client()?;
            let (mut runs, mut waits) = (0, 0);
            let error = install_candidate_with(
                &installed,
                ARTIFACT,
                &Version::new(999, 0, 0),
                |_| {
                    runs += 1;
                    Err(kind.into())
                },
                |_| waits += 1,
            )
            .unwrap_err();
            assert_eq!(io_kind(&error), Some(kind));
            assert_eq!(
                (runs, waits),
                (expected_runs, expected_runs - 1),
                "{kind:?}"
            );
            assert_eq!(fs::read(&installed)?, OLD_CLIENT);
            assert_eq!(entries(directory.path()), ["qiankui"]);
        }
        Ok(())
    }

    #[test]
    fn a_release_that_is_not_newer_is_neither_downloaded_nor_installed() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let installed = directory.path().join("qiankui");
        fs::write(&installed, OLD_CLIENT)?;
        let modified = fs::metadata(&installed)?.modified()?;

        for current in [Version::new(999, 0, 0), Version::new(1000, 0, 0)] {
            for check_only in [false, true] {
                let fetched = std::cell::RefCell::new(Vec::new());
                let status = update_from(
                    Release {
                        manifest_url: "https://releases.test/qiankui-update.json",
                        public_key: SIGNER_PUBLIC_KEY,
                        target: "test-target",
                        current: current.clone(),
                    },
                    check_only,
                    |url, _| {
                        fetched.borrow_mut().push(url.path().to_owned());
                        Ok(match url.path() {
                            "/qiankui-update.json" => MANIFEST.into(),
                            "/qiankui-update.json.minisig" => MANIFEST_SIGNATURE.into(),
                            _ => ARTIFACT.to_vec(),
                        })
                    },
                    || Ok(installed.clone()),
                )?;

                assert_eq!(
                    status,
                    UpdateStatus::UpToDate {
                        current: current.clone(),
                        latest: Version::new(999, 0, 0),
                    }
                );
                assert_eq!(
                    fetched.into_inner(),
                    ["/qiankui-update.json", "/qiankui-update.json.minisig"]
                );
                assert_eq!(fs::read(&installed)?, OLD_CLIENT);
                assert_eq!(fs::metadata(&installed)?.modified()?, modified);
                assert_eq!(entries(directory.path()), ["qiankui"]);
            }
        }
        Ok(())
    }
}
