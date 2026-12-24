# Release Process

**English** | [简体中文](zh-CN/RELEASE.md)

The `qiankui` client is published through immutable GitHub Releases with Minisign-signed update manifests and distributed via a Homebrew tap. The `qiankui-relay` server binary is deployed separately through the Azure pipeline (or built from source on Linux) and is never bundled into client packages.

## Release Artifacts

Each `vX.Y.Z` tag publishes:

- `qiankui-aarch64-apple-darwin`: standalone binary for the built-in updater.
- `qiankui-vX.Y.Z-aarch64-apple-darwin.tar.gz`: archive consumed by Homebrew.
- `qiankui-update.json`: stable channel manifest containing target, download URL, byte size, and SHA-256 digest.
- `qiankui-update.json.minisig`: Minisign signature for `qiankui-update.json`.
- `qiankui-router-x86_64-unknown-linux-musl` and `qiankui-router-aarch64-unknown-linux-musl`: lean static Linux binaries for routers and other small devices (see [Linux Router Binaries](#linux-router-binaries)).
- `SHA256SUMS`: checksum list for manual verification, including the router binaries.
- `SHA256SUMS.minisig`: Minisign signature for `SHA256SUMS`, with the trusted comment `qiankui checksums vX.Y.Z`.

The self-updating client targets `aarch64-apple-darwin` (Apple Silicon macOS). The public verification key is committed at `packaging/qiankui-release.pub`; the private signing key must never be committed.

## Linux Router Binaries

Alongside the macOS artifacts, each release ships the client for Linux routers as statically linked musl binaries:

- `qiankui-router-x86_64-unknown-linux-musl`, built on `ubuntu-latest`.
- `qiankui-router-aarch64-unknown-linux-musl`, built on `ubuntu-24.04-arm`.

Both are built with:

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui --target <target>
```

Router builds differ from the macOS client in three ways: they are statically linked against musl, `qiankui update` is not compiled in (there is no self-update), and `--insecure` is rejected.

The router binaries are listed in `SHA256SUMS` but are **not** part of the signed `qiankui-update.json`. That manifest stays at `schema_version: 1` and contains only the `aarch64-apple-darwin` artifact, so self-update on existing macOS installations keeps working unchanged. To update a router, download the new binary, `SHA256SUMS`, and `SHA256SUMS.minisig` from the release. First verify the signature of the list, then the binary against the list:

```sh
minisign -Vm SHA256SUMS -P RWRzr/9EReiccvli65/LnLty+pMB1iZoogAsPjkjIYhbKK6yOltUL+F+ &&
  sha256sum -c SHA256SUMS --ignore-missing
```

The key is the one in `packaging/qiankui-release.pub`. Check that the trusted comment printed by `minisign` names the version you downloaded: `qiankui checksums vX.Y.Z`. Without the signature, the checksums only show that the download is intact, not who published it. Releases without a `SHA256SUMS.minisig` predate this signature.

If the router has no `minisign`, verify the files on a computer and then copy the binary to the router. Install it with `qiankui-merlin.sh upgrade` as described in the [router guide](ROUTER.md#5-lifecycle-hot-reload--safe-ab-upgrades), or replace the old binary.

### Pipeline

- A `linux-router` matrix job (one entry per target) runs `cargo test --no-default-features --features router --locked`, builds the binary, checks that it is statically linked and reports the tag version, and uploads it as a workflow artifact.
- The `macos-arm64` job `needs` the `linux-router` job. On the first run it downloads the router binaries into `dist/` before it generates and signs `SHA256SUMS`. It verifies both signatures, their trusted comments, and all checksums, and then publishes everything in one immutable release.
- CI additionally runs clippy and tests with the `router` feature, plus static x86_64 and ARM64 musl builds that must each stay under 10 MiB. Its `macos` job runs the tests and the release build of the client on `macos-15`.

## GitHub Environment Setup

Configure a `release` Environment restricted to `v*.*.*` tags with four Environment Secrets:

```text
MINISIGN_SECRET_KEY
MINISIGN_PASSWORD
HOMEBREW_TAP_DEPLOY_KEY
HOMEBREW_TAP_KEY_PASSWORD
```

The first two sign the update manifest and `SHA256SUMS`. The latter two are a deploy key scoped strictly to `ProgrammerAsahi/homebrew-qiankui`. Back up the encrypted Minisign private key offline and store its password in a password manager. Never swap `packaging/qiankui-release.pub` directly if a key rotation is needed—ship a transition release signed by the old key that trusts the new key first.

## Cutting a Release

Set `version` in `Cargo.toml` to the version of the tag, and commit `Cargo.lock` with it: every release build uses `--locked` and fails if the lock file still has the old version. `cargo update --workspace` changes only the entry of `qiankui`. Once `CI` is green on `main`, push an annotated tag:

```sh
git tag -a vX.Y.Z -m "qiankui vX.Y.Z"
git push origin vX.Y.Z
```

The `Release Client` workflow verifies the tag matches `Cargo.toml`, runs tests, builds the client on a GitHub `macos-15` arm64 runner (after the `linux-router` job has produced the router binaries), signs the update manifest and `SHA256SUMS`, verifies both signatures, uploads all assets to a draft release, publishes it as an immutable release, waits for GitHub release attestation verification, and updates `Formula/qiankui.rb` in the Homebrew tap. If a downstream step fails after publication, re-running the workflow downloads and verifies existing assets rather than overwriting them.

## Client Updates

Clients installed directly from GitHub Releases can check and apply updates via:

```sh
qiankui update --check
qiankui update
```

The updater verifies the Minisign signature, checks the downloaded binary size, SHA-256 digest, and `--version` output, and atomically replaces the executable in place.

Homebrew installations remain managed by Homebrew:

```sh
brew upgrade ProgrammerAsahi/qiankui/qiankui
```
