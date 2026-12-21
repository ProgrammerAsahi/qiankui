# Release Process

**English** | [简体中文](zh-CN/RELEASE.md)

The `qiankui` client is published through immutable GitHub Releases with Minisign-signed update manifests and distributed via a Homebrew tap. The `qiankui-relay` server binary is deployed separately through the Azure pipeline (or built from source on Linux) and is never bundled into client packages.

## Release Artifacts

Each `vX.Y.Z` tag publishes:

- `qiankui-aarch64-apple-darwin`: standalone binary for the built-in updater.
- `qiankui-vX.Y.Z-aarch64-apple-darwin.tar.gz`: archive consumed by Homebrew.
- `qiankui-update.json`: stable channel manifest containing target, download URL, byte size, and SHA-256 digest.
- `qiankui-update.json.minisig`: Minisign signature for `qiankui-update.json`.
- `SHA256SUMS`: checksum list for manual verification.

Current releases target `aarch64-apple-darwin` (Apple Silicon macOS). The public verification key is committed at `packaging/qiankui-release.pub`; the private signing key must never be committed.

## GitHub Environment Setup

Configure a `release` Environment restricted to `v*.*.*` tags with four Environment Secrets:

```text
MINISIGN_SECRET_KEY
MINISIGN_PASSWORD
HOMEBREW_TAP_DEPLOY_KEY
HOMEBREW_TAP_KEY_PASSWORD
```

The first two sign the update manifest. The latter two are a deploy key scoped strictly to `ProgrammerAsahi/homebrew-qiankui`. Back up the encrypted Minisign private key offline and store its password in a password manager. Never swap `packaging/qiankui-release.pub` directly if a key rotation is needed—ship a transition release signed by the old key that trusts the new key first.

## Cutting a Release

Ensure the version in `Cargo.toml` matches the target tag and that `CI` is green on `main`, then push an annotated tag:

```sh
git tag -a v0.1.0 -m "qiankui v0.1.0"
git push origin v0.1.0
```

The `Release Client` workflow verifies the tag matches `Cargo.toml`, runs tests, builds on a GitHub `macos-14` arm64 runner, signs the update manifest, uploads all assets to a draft release, publishes it as an immutable release, waits for GitHub release attestation verification, and updates `Formula/qiankui.rb` in the Homebrew tap. If a downstream step fails after publication, re-running the workflow downloads and verifies existing assets rather than overwriting them.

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
