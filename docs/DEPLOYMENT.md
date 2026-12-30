# Deployment Guide

**English** | [简体中文](zh-CN/DEPLOYMENT.md)

This guide covers deploying `qiankui-relay` on a standard Linux server with systemd and connecting a local `qiankui` client. The recommended setup puts Caddy in front of the relay as the public HTTPS endpoint (section 4). The relay can also terminate TLS itself (section 7). For multi-region Azure Container Apps deployment, see the [Azure Deployment Guide](AZURE.md).

## 1. Component Boundaries

| Host | Binary | Responsibility | Long-lived Listening Port |
|---|---|---|---|
| Local machine | `qiankui` | Accepts local SOCKS5 requests and forwards TCP streams to the relay | `127.0.0.1:1080` by default |
| Remote server | Caddy + `qiankui-relay --h2c` (recommended) | Caddy terminates public TLS and serves a normal website; the relay authenticates the bearer token and dials allowed targets | Caddy on public TCP `443`; relay on loopback `127.0.0.1:8443` |
| Remote server | `qiankui-relay` with `--cert`/`--key` | Terminates TLS itself, authenticates the bearer token, and dials allowed targets | Public TCP `443` |
| Dev machine / CI | Cargo & source | Build and test | None |

On Azure Container Apps, the external TCP port is `8443` because Azure disallows `80` and `443` on external TCP ingress. The relay still terminates TLS inside the container.

Once deployed, the server does not need source code or a Rust toolchain if you upload a prebuilt Linux binary.

## 2. Server Prerequisites

- A Linux host you own or are authorized to operate.
- A domain name pointing to the host (for example, `relay.example.com`).
- Caddy installed from your distribution or the official Caddy repository (recommended path), or a TLS certificate and private key matching the domain, issued by a trusted CA (standalone TLS mode).
- Firewall or cloud security group rules permitting inbound TCP traffic on your chosen port. With Caddy, also allow TCP `80` so it can complete certificate issuance and redirect HTTP to HTTPS.
- A high-entropy bearer token (at least 16 bytes; 32 random hex bytes recommended).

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

## 4. Recommended: Caddy Front Door with `qiankui-relay --h2c`

In this layout Caddy listens on public `:443`, obtains and renews certificates automatically, and serves an ordinary static website. Only `POST` requests with an `Authorization` header for one exact, secret path are reverse-proxied to the relay, as unbuffered HTTP/2 cleartext (h2c) on loopback. Every other request, including a `GET` of the secret path and `/<secret-path>/anything`, receives the static site, so probing the secret path without a credential looks like probing any path that does not exist. If the relay rejects a credential, Caddy replaces its answer with that same 404. Caddy also strips `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `Via` headers so the relay never sees client identity or proxy details, and removes `Server` and `Via` from every response so visitors see no sign of a proxy.

The files used here are:

- [`deploy/caddy/Caddyfile.example`](../deploy/caddy/Caddyfile.example), installed as `/etc/caddy/Caddyfile`.
- [`deploy/caddy/qiankui-relay-h2c.service`](../deploy/caddy/qiankui-relay-h2c.service), installed as `/etc/systemd/system/qiankui-relay.service`.

### 4.1 Create the service account and credentials

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin qiankui
sudo install -d -m 0750 -o root -g qiankui /etc/qiankui
```

Generate a bearer token and write the credentials file (see [section 6](#6-credentials-and-rotation) for the format and for rotation):

```sh
TOKEN="$(openssl rand -hex 32)"
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/credentials.toml
sudo tee /etc/qiankui/credentials.toml >/dev/null <<EOT
[[credentials]]
id = "main"
token = "$TOKEN"
EOT
```

### 4.2 Generate the secret path

```sh
RELAY_PATH="/$(openssl rand -hex 16)"
echo "$RELAY_PATH"
sudo install -m 0600 -o root -g root /dev/null /etc/qiankui/relay.env
echo "QIANKUI_RELAY_PATH=$RELAY_PATH" | sudo tee /etc/qiankui/relay.env >/dev/null
```

The unit reads `QIANKUI_RELAY_PATH` from `/etc/qiankui/relay.env`. Use the same value in the `path` line of the `@tunnel` matcher in `/etc/caddy/Caddyfile`. Do not pass a secret path with `--path`: every local user can read the command line of a process. `--path-file` reads it from a file instead. The relay never logs the path, only where it came from. Clients put it in the `path` field of their relay entry (see [section 8](#8-run-the-local-client)). Treat it as a secret, like the token.

### 4.3 Install the Caddyfile, website, and unit

```sh
sudo install -d /var/www/qiankui-site
# Put a real static website in /var/www/qiankui-site (at least an index.html).

sudo install -m 0640 -o root -g caddy deploy/caddy/Caddyfile.example /etc/caddy/Caddyfile
sudo install -m 0644 deploy/caddy/qiankui-relay-h2c.service /etc/systemd/system/qiankui-relay.service
```

Keep `/etc/caddy/Caddyfile` readable only by `root` and Caddy's service group (adjust `-g caddy` if your package uses another account), because it contains the secret path. On a multi-user host, also note that Caddy's default local admin API (`localhost:2019`) serves `/config/` without authentication; move `admin` to a permission-restricted Unix socket instead of disabling it (`admin off` breaks `systemctl reload caddy`). Edit `/etc/caddy/Caddyfile`: replace `relay.example.com` with your domain and `/replace-with-random-path` with your generated path. If the relay runs with `--auth-header`, use that header in the `@tunnel` matcher instead of `Authorization`. The unit file needs no changes. The Caddyfile proxies to `127.0.0.1:8443` with `flush_interval -1` and `transport http { versions h2c 2 }`, so tunnel bytes are forwarded immediately and spoken over h2c.

Then start both services:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now qiankui-relay caddy
sudo systemctl status qiankui-relay caddy
```

Inspect logs with `sudo journalctl -u qiankui-relay` and `sudo journalctl -u caddy`.

Notes:

- `--h2c` carries credentials in cleartext HTTP/2, so it **must stay bound to loopback**. The relay prints a warning at startup if you bind it elsewhere.
- The relay listens on the unprivileged port `8443`, so the unit needs no `CAP_NET_BIND_SERVICE`; its capability set is empty.
- The unit sets resource protections: `MemoryHigh=256M`, `MemoryMax=512M`, `TasksMax=256`, and restart rate limiting with `StartLimitIntervalSec=60` and `StartLimitBurst=5`.
- `--ports 80,443` limits the destination ports the relay will dial. Keep the list minimal.
- `--dns-upstream` sets the resolver for the clients' DNS queries; see [DNS queries of the clients](#dns-queries-of-the-clients).
- With Caddy in front, certificate renewal is handled by Caddy. There is nothing for the relay to reload.

### 4.4 Third-party clients (VLESS over WebSocket)

Optionally, the relay can also serve phone and desktop apps that speak VLESS over WebSocket, on a second listener behind the same Caddy and domain. It is off unless `--compat-ws-listen` is given. The listener speaks plaintext HTTP/1.1, so the relay accepts only a loopback address for it.

A local TCP smoke test with Xray-core v26.12.22 used fields from `export-vless` and passed over both loopback WebSocket and WSS through Caddy v2.11.9. Test link import and everyday use in your chosen app before relying on it.

It needs a secret path and a client UUID. Both are read from a file or from an environment variable, never from the command line:

| Secret | File | Environment variable |
|---|---|---|
| Request path | `--compat-ws-path-file` | `QIANKUI_COMPAT_WS_PATH` |
| Client UUID | `--compat-ws-uuid-file` | `QIANKUI_COMPAT_WS_UUID` |

A file takes precedence over the variable. The path must start with `/`, may contain only letters, digits, `/`, `_`, `.`, `~` and `-`, and must differ from the native path.

```sh
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/compat-path
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/compat-uuid
printf '/%s\n' "$(openssl rand -hex 16)" | sudo tee /etc/qiankui/compat-path >/dev/null
cat /proc/sys/kernel/random/uuid | sudo tee /etc/qiankui/compat-uuid >/dev/null
```

The variable holds one UUID, for a client named `default`. The UUID file holds either one UUID, or one entry per device so that each can be revoked on its own:

```toml
[[clients]]
id = "phone"
uuid = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

[[clients]]
id = "tablet"
uuid = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
```

Add the listener with `sudo systemctl edit qiankui-relay`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/qiankui-relay --h2c --listen 127.0.0.1:8443 --credentials-file /etc/qiankui/credentials.toml --ports 80,443,587,993,5223,5228 --compat-ws-listen 127.0.0.1:8444 --compat-ws-path-file /etc/qiankui/compat-path --compat-ws-uuid-file /etc/qiankui/compat-uuid
```

Then uncomment both the `@compat` matcher and the `handle @compat` block in `/etc/caddy/Caddyfile` (which includes `stream_close_delay 5m` so a Caddy reload does not drop active WebSocket sessions immediately), replace `/replace-with-compat-path` with the content of `/etc/qiankui/compat-path`, then restart the relay and reload Caddy:

```sh
sudo systemctl daemon-reload
sudo systemctl restart qiankui-relay
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
```

The relay logs `Compat listener on 127.0.0.1:8444`, where the secrets came from, and the client ids, but never a path or a UUID. These secrets are read at startup only and SIGHUP does not reload them, so restart the relay after changing them.

**Destination ports.** `--ports` applies to both listeners. Its default, `80,443`, suits browsing, but an app that sends all of a phone's traffic through the relay usually needs more, for example `587` and `993` for mail and `5223` and `5228` for push notifications. A stream that carries no data for 300 seconds is closed, and WebSocket Pings do not reset that timer, so a long-lived push channel whose heartbeats are more than 5 minutes apart reconnects periodically.

**Import a client.** `export-vless` prints one `vless://` URI per client. It works offline and needs the public domain name of the relay (not an IP address):

```sh
sudo qiankui-relay export-vless --host relay.example.com \
  --compat-ws-path-file /etc/qiankui/compat-path \
  --compat-ws-uuid-file /etc/qiankui/compat-uuid
```

`--id <client-id>` selects one client, `--port` changes the port (default 443), and `--fingerprint none` leaves the TLS fingerprint to the app (default `chrome`). **The URI contains both secrets.** To scan it with a phone, pipe one URI into `qrencode -t ansiutf8` instead of pasting it into a chat or a web page.

In the app, leave multiplexing (Mux), XTLS flow and WebSocket early data (`?ed=`) off; the relay accepts none of them. TCP and DNS (UDP port 53, answered by the `--dns-upstream` resolver) work; other UDP, including QUIC, is refused. The [protocol specification](PROTOCOL.md#6-compatibility-listener-vless-over-websocket) describes the exact behavior.

## 5. Enable BBR on the VPS

BBR congestion control usually improves throughput and latency for long-distance tunnels. Enable it with `fq` queueing on the relay host:

```sh
sudo tee /etc/sysctl.d/90-qiankui-bbr.conf >/dev/null <<'EOT'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOT
sudo sysctl --system
```

Verify:

```sh
sysctl net.ipv4.tcp_congestion_control
```

The output should be `net.ipv4.tcp_congestion_control = bbr`. If it is not, check that your kernel supports BBR (`sysctl net.ipv4.tcp_available_congestion_control`; run `sudo modprobe tcp_bbr` if it is not listed). Some container-based VPS plans do not allow changing these settings.

## 6. Credentials and Rotation

`qiankui-relay` accepts bearer tokens in one of two ways:

- `--token` (or `QIANKUI_TOKEN`) defines a single credential named `default`. It conflicts with `--credentials-file`; when `--credentials-file` is set, `QIANKUI_TOKEN` is ignored with a warning.
- `--credentials-file /etc/qiankui/credentials.toml` loads any number of named credentials:

```toml
[[credentials]]
id = "main"
token = "replace-with-a-long-random-token"

[[credentials]]
id = "laptop"
token = "replace-with-another-long-random-token"
```

Each `id` is 1 to 64 bytes of letters, digits, `.`, `_` or `-`, and ids and tokens must be unique. The file must be readable by the service user only: set mode `0600` and make the `qiankui` user its owner (`chown qiankui:qiankui`). The relay prints a warning if the file is accessible by group or other users. Tokens are never logged; the relay logs only the loaded credential ids.

Credentials are read at startup. They are **not** reloaded on SIGHUP (only TLS certificates are, see section 7), so every credential change requires a restart. To rotate a token without breaking clients:

1. Append a new `[[credentials]]` entry with a new `id` and a freshly generated token.
2. `sudo systemctl restart qiankui-relay`. Both the old and new tokens are now accepted.
3. Update each client to the new token and restart it.
4. After all clients have moved, remove the old entry from the file.
5. `sudo systemctl restart qiankui-relay` again. Only the new token works.

Restarting drops active tunnels; clients reconnect automatically on their next request.

## 7. Standalone TLS Mode and Certificate Hot Reload

If you do not want Caddy, `qiankui-relay` can terminate TLS itself using the bundled unit [`deploy/qiankui-relay.service`](../deploy/qiankui-relay.service). It listens on TCP `443` (hence `CAP_NET_BIND_SERVICE`) with `--cert` and `--key`, and reads a single token from `/etc/qiankui/qiankui.env`. You can replace `EnvironmentFile` and the token with `--credentials-file` as described in section 6.

Create the service account and `/etc/qiankui` as in section 4.1, then place the TLS certificate chain and private key at:

```text
/etc/qiankui/cert.pem
/etc/qiankui/key.pem
```

Restrict key permissions so only `root` and the `qiankui` group can read them:

```sh
sudo chown root:qiankui /etc/qiankui/cert.pem /etc/qiankui/key.pem
sudo chmod 0640 /etc/qiankui/cert.pem /etc/qiankui/key.pem
```

Generate a random bearer token and write `/etc/qiankui/qiankui.env`:

```sh
openssl rand -hex 32
```

```text
QIANKUI_TOKEN=<your-generated-token>
```

```sh
sudo chown root:qiankui /etc/qiankui/qiankui.env
sudo chmod 0640 /etc/qiankui/qiankui.env
```

Install and start the unit:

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

### DNS queries of the clients

Clients with a `[dns]` section, such as routers, send their DNS queries through the tunnel as authenticated DNS streams. The relay forwards them to one resolver, `1.1.1.1:53` by default. That resolver sees the names together with the address of the relay, but not the address of the client. To use another one, add `--dns-upstream` with an IP address and port to `ExecStart`, in this unit or in the one of section 4, and restart the relay:

```text
--dns-upstream 9.9.9.9:53
```

The option does not affect TCP connections: the relay resolves the destination names of those with the system resolver of its host.

### Reducing what probes can see

A standalone relay answers HTTP/1.1 requests for the legacy `h1-connect` transport, with status codes such as `400` and `401`. Two changes to the unit give an active probe less to work with:

- Add `--h2-only` to `ExecStart` when every client uses `transport = "h2-stream"`. The relay then offers only `h2` in the TLS handshake and closes connections that did not negotiate it, without an answer. Clients that use `h1-connect` can no longer connect, and this includes the ones configured with `--relay` or `config init`.
- Add `QIANKUI_RELAY_PATH=/<random path>` to `/etc/qiankui/qiankui.env` instead of using the public default `/qiankui/v2`, and set the same `path` in the clients.

The Caddy setup of section 4 needs neither: Caddy answers the probes, and `--h2c` never speaks HTTP/1.1.

### Reloading certificates without downtime

After your ACME client renews the certificate, reload it in place:

```sh
sudo systemctl reload qiankui-relay
```

The unit's `ExecReload` sends `SIGHUP`. The relay re-reads the `--cert` and `--key` paths, builds a new TLS 1.3 configuration (ALPN `h2` and `http/1.1`, or only `h2` with `--h2-only`; 0-RTT disabled), and swaps it in atomically. New handshakes use the new certificate, while existing connections and tunnels continue uninterrupted.

If the files are missing, half-written, or the key does not match the certificate, the relay logs an error to stderr and keeps serving the previous certificate. To avoid partially written files, write the renewed certificate and key to temporary files in the same directory and `mv` them into place before reloading. For example, in a certbot or acme.sh deploy hook:

```sh
install -m 0640 -o root -g qiankui "$NEW_CERT" /etc/qiankui/cert.pem.new
install -m 0640 -o root -g qiankui "$NEW_KEY" /etc/qiankui/key.pem.new
mv /etc/qiankui/key.pem.new /etc/qiankui/key.pem
mv /etc/qiankui/cert.pem.new /etc/qiankui/cert.pem
systemctl reload qiankui-relay
```

In `--h2c` mode there is no certificate to reload because Caddy manages certificates. `SIGHUP` is logged and ignored.

## 8. Run the Local Client

Build `qiankui` on your local machine (or install a release build):

```sh
cargo build --release --locked --bin qiankui
```

For a quick test against a standalone TLS relay, run directly with an environment variable:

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

### Multi-relay configuration

For the Caddy setup, or to use several relays with failover, write a structured `config.toml` with `[[relays]]`, `[[groups]]` and `[[inbounds]]`:

```toml
schema_version = 1

[[relays]]
name = "tokyo"
region = "jp"
transport = "h2-stream"
endpoint = "https://tokyo.example.com"
path = "/replace-with-random-path"
token = "replace-with-a-long-random-token"

[[relays]]
name = "singapore"
region = "sg"
transport = "h2-stream"
endpoint = "https://singapore.example.com"
path = "/replace-with-another-random-path"
token = "replace-with-a-long-random-token"

[[groups]]
name = "asia"
members = ["tokyo", "singapore"]   # priority order
on_failure = "reject"

[[inbounds]]
name = "local"
kind = "socks5"
listen = "127.0.0.1:1080"
group = "asia"
```

Notes on the fields:

- `transport = "h2-stream"` selects the v2 multiplexed transport; the default `h1-connect` is the legacy transport. `path` is the secret path from section 4.2 and defaults to `/qiankui/v2`. It is valid only with `h2-stream`, as are `auth_header`, `max_connections` (default 2), `max_concurrent_streams` (default 32), `initial_stream_window`, and `initial_connection_window`.
- `max_connections` × `max_concurrent_streams` is the number of connections one relay entry can carry. When that is used up, new connections go to the next member of the group; the full relay is not treated as failed. A connection is refused only if every member is full.
- `initial_stream_window` (65535 bytes to 16 MiB) is how much the client buffers for one stream whose reader is slow, and limits the speed of a single download to about one window per round trip. `initial_connection_window` is the same for a whole HTTP/2 connection and must be at least `max_concurrent_streams` × `initial_stream_window`; if you leave it out, it is raised to that value when needed. The defaults are 256 KiB and 8 MiB, or 64 KiB and 2 MiB in router builds.
- `[limits] max_inbound_connections` (default 256, at most 16384) limits the open connections of each inbound. Connections above the limit are closed, and the event log reports how many, at most once a minute.
- `schema_version` is `1`. A version newer than the client supports is an error.
- Use `token_file = "/path/to/token"` instead of an inline `token` to keep secrets out of the config. Each relay needs a `name`, an `endpoint`, and exactly one of `token` or `token_file`.
- `members` lists relays in priority order; failed members are skipped by a circuit breaker. `on_failure = "reject"` fails the request when no member is usable (the default).
- If `[[groups]]` is omitted, all relays form one default group. If `[[inbounds]]` is omitted and there is a single group, a default SOCKS5 inbound is created from the top-level `listen` (default `127.0.0.1:1080`); `[[inbounds]]` are required when more than one group exists.
- A `[[relays]]` config cannot be combined with the top-level `relay`, `token`, `ca`, `insecure` or `connect_timeout_ms` keys; set them inside each `[[relays]]` entry instead.

## 9. Client Observability

The client can publish a status snapshot for monitoring and for diagnosing a router that has no shell history:

```sh
qiankui --status-file /tmp/qiankui-status.toml run
```

Setting the environment variable `QIANKUI_STATUS_FILE` has the same effect. While running, the client rewrites the TOML file every 5 seconds, atomically (temporary file plus rename). On routers, keep the file in `/tmp` to avoid flash wear. It contains:

- process id, version, and uptime;
- the number of active connections;
- per-group member health state and circuit-breaker opening counts;
- configured inbounds;
- the last 128 events.

Tokens and destination hostnames are never recorded. On clean shutdown a final snapshot marks the client as stopped. If no status file is configured, nothing is written.

Print a human-readable summary with:

```sh
qiankui status --status-file /tmp/qiankui-status.toml
```

or set `QIANKUI_STATUS_FILE` and run `qiankui status`.

## 10. Production Checklist

- `--allow-private` is **not** enabled on the relay.
- Bearer tokens are at least 16 bytes (ideally 32 random bytes) and never stored in Git, shell history, or CLI arguments.
- The credentials file is mode `0600`, owned by the service user, and old credentials are removed after rotation.
- With Caddy, `--h2c` is bound to loopback only, and the secret path is identical in the Caddyfile and `/etc/qiankui/relay.env`.
- If third-party clients are enabled: the compatibility path and UUID files are mode `0600`, and no exported `vless://` URI is kept in chats, tickets or shell history.
- Standalone TLS mode: `--h2-only` is set if no client uses `h1-connect`.
- The local SOCKS5 listener binds only to loopback (`127.0.0.1`), or on a gateway can be reached only from the LAN. It has no authentication.
- The relay certificate matches its domain and the client does not use `--insecure`.
- The relay enforces authentication and keeps `--ports` minimal.
- Cloud security groups and host firewalls expose only the required listening ports.
- Standalone TLS mode: certificate renewal triggers `systemctl reload qiankui-relay`, and the renewed files are moved into place atomically.
- BBR is enabled on the relay host.
- Deployment complies with applicable laws, provider terms, and network authorization policies.
