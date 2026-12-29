# Qiankui (潜逵)

**English** | [简体中文](README.zh-CN.md)

> Hidden ways converge; different paths reach the same destination.

Qiankui is a small, modular, self-hosted private networking relay written in Rust. It supports both desktop SOCKS5 usage and Linux transparent router gateway deployment (`REDIRECT` / `TPROXY`), multiplexing TCP streams and encrypted DNS queries (`cmd=DNS`) over HTTP/2 (`h2-stream`) or legacy HTTP/1.1 `CONNECT` with standard TLS 1.3 and replaceable transports.

Highlights:
- **Pluggable transports without custom cryptography**: `h2-stream` multiplexed full-duplex carrier (designed for a real Caddy HTTPS front door on port `443` or standalone TLS) plus legacy `h1-connect`.
- **Multi-relay groups & circuit-breaker failover**: per-group health tracking, session-epoch fault deduplication, and strict isolation for fixed-region exits.
- **Router gateway ready**: lean static `musl` router builds (`< 10 MiB`), compact CIDR/domain split routing, TLS SNI / HTTP Host sniffing, strict non-leaking split-horizon DNS, `SIGHUP` hot reload, and kernel-enforced fail-open scripts for Asuswrt-Merlin ([Router guide](docs/ROUTER.md)).
- **Hardened security boundaries**: multi-credential constant-time authentication, zero-RTT disabled, layered concurrency limits, and default SSRF/private-address egress protection.

## Architecture

```text
Applications or LAN devices
  | SOCKS5, or transparent interception on a Linux router
  v
qiankui                         runs on your computer or router
  | TLS 1.3: h2-stream (multiplexed HTTP/2) or h1-connect (HTTP/1.1 CONNECT)
  v
qiankui-relay                   Azure Container Apps or your own server
  | TCP
  v
Destination service
```

Only `qiankui` belongs on the client computer or router. Only `qiankui-relay` belongs on the server. Neither binary needs Cargo or a Rust toolchain at runtime.

The client works in two ways:

- **Desktop SOCKS5 proxy**: configure individual applications to use `127.0.0.1:1080`. Applications that do not use this endpoint keep their normal network path.
- **Transparent gateway on a Linux router**: TCP connections and DNS queries of LAN devices are intercepted and split by address and domain, so that domestic destinations stay direct and the rest goes through the relays. See the [router guide](docs/ROUTER.md).

Split routing by address and domain is also available to SOCKS5 listeners.

## Install

On Apple Silicon Macs, install the packaged client with Homebrew:

```sh
brew install ProgrammerAsahi/qiankui/qiankui
```

[GitHub Releases](https://github.com/ProgrammerAsahi/qiankui/releases) contain these prebuilt clients:

| File | Platform |
| --- | --- |
| `qiankui-aarch64-apple-darwin` | macOS on Apple Silicon |
| `qiankui-router-x86_64-unknown-linux-musl` | Linux routers and hosts, x86_64, static |
| `qiankui-router-aarch64-unknown-linux-musl` | Linux routers and hosts, ARM64, static |

[Verify the router binaries](docs/RELEASE.md#linux-router-binaries) after downloading them; they do not update themselves. Server binaries are not part of the releases.

Check for updates:

```sh
qiankui update --check
```

Clients installed directly from GitHub can update themselves:

```sh
qiankui update
```

Homebrew installations remain managed by Homebrew. When a newer release exists, the client directs you to:

```sh
brew upgrade ProgrammerAsahi/qiankui/qiankui
```

Update manifests are signed with Minisign. The client verifies the manifest signature, artifact size, SHA-256 digest, and reported binary version before atomically replacing an executable. See [Release process](docs/RELEASE.md) for the complete publishing model.

## Quick Start

### Included Azure deployment

If you deployed Qiankui with the included Azure infrastructure and your Azure account can read its Key Vault, the repository helper performs the client setup in one command:

```sh
az login
deploy/azure/configure-client.sh --region japaneast
```

The helper discovers the regional Container App endpoint, downloads the private CA certificate and relay token from Key Vault, and writes the client configuration to `~/.config/qiankui/config.toml`. It never prints the token. The current helper installs the client from the checked-out source, so this path requires Git and the pinned Rust toolchain.

Start the proxy:

```sh
qiankui
```

Test it from another terminal:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

Use `socks5h://` when possible so destination DNS resolution happens through the relay.

### Any self-hosted relay

Initialize the client once. When `--token` is omitted, Qiankui reads `--token-stdin` if given, otherwise `QIANKUI_TOKEN`, and prompts without echoing if neither is set (`--token` and `--token-stdin` cannot be used together):

```sh
qiankui config init \
  --relay https://relay.example.com:8443
```

For a relay certificate issued by a private CA:

```sh
qiankui config init \
  --relay https://relay.example.com:8443 \
  --ca ~/.config/qiankui/relay-ca.pem
```

After initialization, daily use is simply:

```sh
qiankui
```

Inspect the effective stored configuration without revealing the token:

```sh
qiankui config show
qiankui config path
```

Validate the configuration and every file it names, and optionally test the relays:

```sh
qiankui check
qiankui check --probe-relays
```

The check also reports misspelled fields, which a normal start ignores. It exits with a non-zero status if anything is wrong, never prints tokens, and has a `--json` output for scripts.

The default configuration file is `~/.config/qiankui/config.toml`. Qiankui creates the directory with mode `0700` and the file with mode `0600`. `--config` or `QIANKUI_CONFIG` selects another file. Command-line options and `QIANKUI_TOKEN` can temporarily override stored values without rewriting the file.

## Client Options

```text
run                    Start the configured listeners; also the default command
config init            Create the local configuration
  --token-stdin        Read the token from standard input (cannot be combined with --token)
  --force              Replace an existing configuration
config show            Show configuration with the token redacted
config path            Print the configuration path
check                  Validate the configuration and its rule files
  --probe-relays       Also connect to every relay and verify the token
  --timeout-secs <n>   Time limit for each probe (used with --probe-relays),
                       clamped to 1 to 60; default 5
  --json               Print the report as JSON
status                 Show the status of a running client from its status file
                       (fails if unconfigured, missing, or unreadable)
update                 Verify and install a newer signed client release
update --check         Check for an update without installing it
-c, --config <toml>    Use a different configuration file; or QIANKUI_CONFIG
--status-file <path>   Status file that run writes and status reads;
                       or QIANKUI_STATUS_FILE; none by default
--listen <host:port>   SOCKS5 listener; default 127.0.0.1:1080
--relay <https-url>    Relay endpoint
--token <secret>       Bearer token; prefer the config file or QIANKUI_TOKEN
--ca <pem>             Private CA certificate or self-signed certificate
--insecure             Disable TLS verification for local testing only;
                       rejected by router builds
--connect-timeout <ms> Connection timeout; default 10000
--group <name>         Serve a single SOCKS5 listener for this relay group
```

## Local End-to-End Test

Create a temporary development certificate:

```sh
make dev-cert
```

Start a local relay:

```sh
export QIANKUI_TOKEN='change-this-token-at-least-16-bytes'
cargo run --bin qiankui-relay -- \
  --listen 127.0.0.1:8443 \
  --cert var/dev-cert.pem \
  --key var/dev-key.pem \
  --ports 80,443
```

In another terminal, start the client:

```sh
export QIANKUI_TOKEN='change-this-token-at-least-16-bytes'
cargo run --bin qiankui -- \
  --listen 127.0.0.1:1080 \
  --relay https://127.0.0.1:8443 \
  --ca var/dev-cert.pem
```

Then test the complete path:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

`--insecure` exists only for short-lived local debugging. Do not use it for normal operation.

## Deployment

Qiankui does not depend on a specific cloud provider. The repository contains two ways to deploy the relay:

- A conventional Linux host with Caddy front-door (`--h2c`) or standalone systemd TLS: [Deployment guide](docs/DEPLOYMENT.md)
- Multi-region Azure Container Apps with shared ACR, Key Vault, managed identities, and GitHub OIDC: [Azure guide](docs/AZURE.md)

Two ways to run the client as a gateway for a LAN:

- Linux / Asuswrt-Merlin transparent router gateway with split DNS and kernel fail-open: [Router guide](docs/ROUTER.md)
- Always-on Mac as a LAN gateway with multi-region SOCKS5 and split DNS: [macOS gateway guide](docs/MACOS-GATEWAY.md)

And reference material:

- Commented client configurations for a router, a Mac gateway, and a desktop: [`deploy/examples`](deploy/examples)
- Wire protocol specification (`v2` `h2-stream`, `cmd=TCP/DNS/PING`): [Protocol specification](docs/PROTOCOL.md)

The Azure layout builds the relay image once, then deploys it to every configured region. Shared resources live in `qiankui-shared`; regional resources use `qiankui-<region>` and `qiankui-infra-<region>` naming.

Relay options:

```text
--listen <host:port>   Listener; default 0.0.0.0:8443
--cert <pem>           TLS certificate; required without --h2c
--key <pem>            TLS private key; required without --h2c
--h2c                  Plaintext HTTP/2 for a local TLS reverse proxy such as Caddy;
                       cannot be combined with --cert and --key
--h2-only              Refuse HTTP/1.1, and with it h1-connect clients
--path <path>          Request path of h2-stream clients; default /qiankui/v2;
                       cannot be combined with --path-file
--path-file <path>     File with a secret request path; or QIANKUI_RELAY_PATH
--auth-header <name>   Header with the token of h2-stream clients;
                       default authorization
--token <secret>       Single bearer token; or QIANKUI_TOKEN
--credentials-file <toml>
                       Any number of named tokens, instead of --token
--dns-upstream <ip:port>
                       Resolver for DNS queries of the clients; default 1.1.1.1:53
--ports <list>         Allowed destination ports; default 80,443
--allow-private        Permit private, loopback, and reserved destinations
--connect-timeout <ms> Outbound connection timeout, 1 to 300000 ms; default 10000
```

For the optional VLESS over WebSocket listener (`--compat-ws-*`) and offline `export-vless` subcommand, see [section 4.4 of the deployment guide](docs/DEPLOYMENT.md#44-third-party-clients-vless-over-websocket).

## Security Boundaries

The relay always authenticates a token. By default it allows only destination ports 80 and 443 and rejects private, loopback, link-local, and reserved addresses. This prevents an accidentally exposed relay from becoming an unauthenticated open proxy or an internal-network probe.

Qiankui does not log destination hostnames. Operational logs cover startup, shutdown, and failures needed to run the service.

Run relays only on systems and networks you own or are explicitly authorized to use. Do not expose anonymous relays, and review the laws and provider terms that apply to your deployment.

## Build and Test

Qiankui requires Rust 1.97.0 for development:

```sh
make check
make test
make release
```

Release binaries are written to:

```text
target/release/qiankui
target/release/qiankui-relay
```

Build server binaries on the target operating system and architecture. A macOS binary cannot run on a Linux server.

## Name

The name **Qiankui (潜逵)** comes from Guo Pu's *Rhapsody on the Yangtze* (《江赋》), “潜逵傍通” — describing hidden passages that branch and connect through to their destination.

## Roadmap

- **Completed (`v0.2` / `v0.3` core)**:
  - Layered concurrency limits, strongly-typed targets, multi-credential rotation, structured errors, independent bootstrap DNS, and per-group circuit-breaker failover.
  - HTTP/2 multiplexed `h2-stream` carrier, dedicated encrypted `cmd=DNS` & `cmd=PING` streams, Caddy `h2c` front-door templates, `SIGHUP` certificate & rule hot reload, `qiankui status` observability, and `x86_64`/`aarch64` static `musl` CI & release artifacts.
  - Linux transparent router gateway (`REDIRECT`/`TPROXY`), compact CIDR/domain split routing, TLS SNI / HTTP Host sniffer, strict non-leaking split-horizon DNS, independent OS health thread, and Asuswrt-Merlin fail-open scripts.
- **To-Do (`v0.4+`)**:
  - Native datagram transport (HTTP/3 / MASQUE) and general UDP proxying (for real-time voice, calls, and gaming) without inventing custom cryptography.
  - Optional WebSocket / CDN carrier and stream-start traffic padding.
  - Graphical desktop clients and richer multi-node orchestration.

## License

Licensed under the [Apache License 2.0](LICENSE).
