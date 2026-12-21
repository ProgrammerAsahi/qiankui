# Deployment Guide

**English** | [简体中文](zh-CN/DEPLOYMENT.md)

This guide covers deploying `qiankui-relay` on a standard Linux server with systemd and connecting a local `qiankui` client. For multi-region Azure Container Apps deployment, see the [Azure Deployment Guide](AZURE.md).

## 1. Component Boundaries

| Host | Binary | Responsibility | Long-lived Listening Port |
|---|---|---|---|
| Local machine | `qiankui` | Accepts local SOCKS5 requests and forwards TCP streams to the relay | `127.0.0.1:1080` by default |
| Remote server | `qiankui-relay` | Terminates TLS, authenticates the bearer token, and dials allowed targets | Public TCP `443` recommended |
| Dev machine / CI | Cargo & source | Build and test | None |

On Azure Container Apps, the external TCP port is `8443` because Azure disallows `80` and `443` on external TCP ingress. The relay still terminates TLS inside the container.

Once deployed, the server does not need source code or a Rust toolchain if you upload a prebuilt Linux binary.

## 2. Server Prerequisites

- A Linux host you own or are authorized to operate.
- A domain name pointing to the host (for example, `relay.example.com`).
- A TLS certificate and private key matching that domain, issued by a trusted CA.
- Firewall or cloud security group rules permitting inbound TCP traffic on your chosen port.
- A high-entropy bearer token (at least 16 bytes; 32 random hex bytes recommended).

After renewing TLS certificates, restart `qiankui-relay` so it reloads the updated files. You can wire `systemctl restart qiankui-relay` into your ACME client's deploy hook.

## 3. Build the Relay Binary

macOS binaries cannot run on Linux. Build `qiankui-relay` on a Linux machine (or CI runner) matching your server's CPU architecture:

```sh
git clone https://github.com/ProgrammerAsahi/qiankui.git
cd qiankui
cargo build --release --locked --no-default-features --bin qiankui-relay
```

Install the binary:

```sh
sudo install -m 0755 target/release/qiankui-relay /usr/local/bin/qiankui-relay
```

If you build in CI, upload only `qiankui-relay` and verify its SHA-256 digest before installing.

## 4. Create the Service Account and Secrets

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin qiankui
sudo install -d -m 0750 -o root -g qiankui /etc/qiankui
```

Place the TLS certificate chain and private key at:

```text
/etc/qiankui/cert.pem
/etc/qiankui/key.pem
```

Restrict key permissions so only `root` and the `qiankui` group can read them:

```sh
sudo chown root:qiankui /etc/qiankui/cert.pem /etc/qiankui/key.pem
sudo chmod 0640 /etc/qiankui/cert.pem /etc/qiankui/key.pem
```

Generate a random bearer token:

```sh
openssl rand -hex 32
```

Write `/etc/qiankui/qiankui.env`:

```text
QIANKUI_TOKEN=<your-generated-token>
```

Lock down the environment file:

```sh
sudo chown root:qiankui /etc/qiankui/qiankui.env
sudo chmod 0640 /etc/qiankui/qiankui.env
```

## 5. Enable the systemd Service

Install the bundled unit file [`deploy/qiankui-relay.service`](../deploy/qiankui-relay.service):

```sh
sudo install -m 0644 deploy/qiankui-relay.service /etc/systemd/system/qiankui-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now qiankui-relay
sudo systemctl status qiankui-relay
```

Inspect logs with:

```sh
sudo journalctl -u qiankui-relay
```

The sample unit listens on TCP `443` and permits destination ports `80` and `443`. If you listen on `8443` instead, you can remove both `CAP_NET_BIND_SERVICE` lines from the unit file.

## 6. Run the Local Client

Build `qiankui` on your local machine (or install a release build):

```sh
cargo build --release --locked --bin qiankui
```

Run directly with an environment variable:

```sh
export QIANKUI_TOKEN='<same-token-as-server>'
./target/release/qiankui \
  --listen 127.0.0.1:1080 \
  --relay https://relay.example.com
```

Point applications to SOCKS5 proxy `127.0.0.1:1080`. For CLI tests, prefer `socks5h://` so DNS resolution runs on the relay:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

Alternatively, save the client configuration once and launch with `qiankui`:

```sh
qiankui config init --relay https://relay.example.com
qiankui config show
qiankui
```

## 7. Production Checklist

- `--allow-private` is **not** enabled on the relay.
- The bearer token is at least 16 bytes (ideally 32 random bytes) and never stored in Git, shell history, or CLI arguments.
- The local SOCKS5 listener binds only to loopback (`127.0.0.1`).
- The relay certificate matches its domain and the client does not use `--insecure`.
- The relay enforces authentication and keeps `--ports` minimal.
- Cloud security groups and host firewalls expose only the required listening port.
- Certificate renewal triggers a clean `qiankui-relay` restart.
- Deployment complies with applicable laws, provider terms, and network authorization policies.
