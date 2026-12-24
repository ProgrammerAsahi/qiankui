# Linux Router & Asuswrt-Merlin Gateway Guide

**English** | [简体中文](zh-CN/ROUTER.md)

This guide explains how to run `qiankui` as a single-binary transparent TCP + split-DNS gateway on Linux routers (such as Asuswrt-Merlin) or a dedicated Linux side-router host. Transparent interception needs Linux; for an always-on Mac that serves SOCKS5 and split DNS instead, see the [macOS gateway guide](MACOS-GATEWAY.md).

## 1. Fail-Open Architecture

Unattended home gateways must never break LAN management or domestic connectivity when a relay or local daemon fails. Qiankui enforces this in the kernel rather than relying solely on a user-space watchdog:

1. **Kernel-first direct paths**: LAN, private/reserved CIDRs, relay server IPs, and domestic CIDR ranges (`ipset` `qiankui_cn`) always `RETURN` directly in `iptables` and never enter the `qiankui` user-space process.
2. **15-second `ipset` dead-man's switch**: Both transparent TCP redirection (`QIANKUI_TCP`) and LAN port-53 DNS redirection (`QIANKUI_DNS`) check `qiankui_alive` (`hash:net timeout 15`, populated with `0.0.0.0/1` and `128.0.0.0/1`). An independent OS health thread inside `qiankui` refreshes the set every 5 seconds only when end-to-end probes succeed. If `qiankui` crashes, deadlocks, is killed (`SIGKILL`), or is paused (`SIGSTOP`), the kernel stops redirecting within 15 seconds automatically.
3. **Untouched `dnsmasq` upstream**: Router `dnsmasq` keeps its native ISP upstream. Port-53 traffic is redirected to `qiankui` only while `qiankui_alive` is active; on expiry, DNS falls back natively to `dnsmasq`.
4. **No `OUTPUT` interception**: Only `PREROUTING -i br0` is intercepted, keeping router NTP, DDNS, and remote SSH maintenance unaffected.
5. **UDP/443 handling**: Domestic UDP remains untouched. Non-domestic UDP/443 is rejected with `ICMP port-unreachable` (`REJECT`, never `DROP`) so browsers fall back to TCP/TLS over HTTP/2 immediately without QUIC-over-TCP jitter.

## 2. Step 0 — Hardware Capability Probe (Mandatory Before Rollout)

Before deploying to an embedded router (e.g. Broadcom HND / Linux 4.1 Asuswrt-Merlin), run the read-only probe script directly on the router:

```sh
sh deploy/merlin/probe-m0.sh /tmp/qiankui-router-aarch64-unknown-linux-musl
```

Verify:
- Static binary execution (`aarch64-unknown-linux-musl` vs `armv7` compatibility).
- `iptables` `REDIRECT` / `TPROXY` / `ipset` `timeout` and `swap` support.
- Broadcom Flow Cache / Runner (`fc` / `fcctl`) impact on native WAN throughput.
- Existing `iptables` mark masks (Adaptive QoS, AiProtection, VPN Director).
- Free space on `/jffs` and `/tmp`.

> **Side-router fallback**: If disabling hardware NAT acceleration on an older router causes unacceptable WAN throughput loss, run `qiankui` on a dedicated always-on Linux host or on a Mac ([macOS gateway guide](MACOS-GATEWAY.md), SOCKS5 and split DNS only) on the LAN instead, leaving the router dedicated to Wi-Fi and hardware-accelerated NAT.

## 3. Lean Router Build

Build without the desktop self-updater (which also compiles out `--insecure` and blocks `on_failure = "direct"`):

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui
```

Prebuilt static binaries (`qiankui-router-x86_64-unknown-linux-musl` and `qiankui-router-aarch64-unknown-linux-musl`) are published with each GitHub Release.

## 4. Example Router Configuration

Everything persistent lives in `/jffs/addons/qiankui/`; status snapshots and logs stay strictly in RAM (`/tmp/qiankui/`):

| Path in `/jffs/addons/qiankui/` | Purpose |
| --- | --- |
| `qiankui-merlin.sh` | Firewall rules, process management, and upgrades |
| `qiankui.conf` | Optional overrides for the script (`QK_*` shell variables) |
| `config.toml` | Configuration of `qiankui` itself (below) |
| `domestic-cidrs.txt` | Domestic IPv4 networks, used by the script and by `qiankui` |
| `domestic-domains.txt` | Domestic domain names |
| `slot-a/`, `slot-b/`, `current` | Binaries and the name of the active slot, managed by the script |

`qiankui.conf` must at least name the relay addresses. The ports shown here are the defaults, and they have to match the `listen` addresses in `config.toml`:

```sh
QK_RELAY_IPS="203.0.113.10 203.0.113.20"  # IPv4 addresses of every relay
QK_MODE=redirect                          # kind of the transparent inbound
QK_TCP_PORT=7892                          # port of the transparent inbound
QK_DNS_PORT=5354                          # port of [dns] listen
```

`config.toml` (a commented variant is in [`deploy/examples/router-merlin.toml`](../deploy/examples/router-merlin.toml)):

```toml
schema_version = 2

[[relays]]
name = "jp-vps"
region = "jp"
transport = "h2-stream"
endpoint = "https://relay.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/addons/qiankui/jp-vps.token"
bootstrap_dns = ["223.5.5.5:53", "119.29.29.29:53"]
connect_timeout_ms = 10000

[[relays]]
name = "jp-azure"
region = "jp"
transport = "h2-stream"
endpoint = "https://qiankui-relay-japaneast.example.azurecontainerapps.io:8443"
path = "/qiankui/v2"
ca = "/jffs/addons/qiankui/azure-ca.pem"
ca_mode = "custom_only"
token_file = "/jffs/addons/qiankui/jp-azure.token"
bootstrap_dns = ["223.5.5.5:53"]

[[relays]]
name = "us-vps"
region = "us"
transport = "h2-stream"
endpoint = "https://us.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/addons/qiankui/us-vps.token"
bootstrap_dns = ["223.5.5.5:53"]

[[groups]]
name = "auto"
members = ["jp-vps", "jp-azure"]
on_failure = "reject"

[[groups]]
name = "us-exit"
members = ["us-vps"]
on_failure = "reject"

[[inbounds]]
name = "lan-tcp"
kind = "redirect"
listen = "0.0.0.0:7892"
group = "auto"
sniff = true
sniff_timeout_ms = 200

[[inbounds]]
name = "us-socks"
kind = "socks5"
listen = "127.0.0.1:1081"
group = "us-exit"

[routing]
direct_cidr_file = "/jffs/addons/qiankui/domestic-cidrs.txt"
direct_domain_file = "/jffs/addons/qiankui/domestic-domains.txt"

[[routing.rules]]
source_cidr = "192.168.50.200/32"
action = "group:us-exit"

[dns]
listen = "0.0.0.0:5354"
local_upstream = "127.0.0.1:53"
domestic_upstreams = ["223.5.5.5:53", "119.29.29.29:53"]
relay_group = "auto"
filter_aaaa_for_proxy = true
filter_https_rr_for_proxy = true
cache_max_entries = 2048
cache_max_bytes = 1048576

[health]
interval_ms = 5000
probe_timeout_ms = 3000
wan_check_addr = "223.5.5.5:53"
relay_group = "auto"
fail_threshold = 6
recover_threshold = 12
heartbeat_command = ["/jffs/addons/qiankui/qiankui-merlin.sh", "heartbeat"]
```

> **Never listen on `127.0.0.1` for LAN traffic.** `REDIRECT` rewrites the destination to the address of the interface a packet came in on (`br0`), not to loopback, so a loopback listener would never receive a single LAN query. `qiankui` therefore refuses to start when `[dns] listen` is a loopback address (which includes the default, `127.0.0.1:5354`) and any inbound is `redirect` or `tproxy`. Use `0.0.0.0:5354` or the LAN address of the router, such as `192.168.50.1:5354`. With `0.0.0.0`, make sure that the firewall drops unsolicited WAN connections, as Asuswrt-Merlin does by default.

### Check the configuration first

Run `qiankui check` after every change of `config.toml`, before you apply firewall rules or restart the client:

```sh
/tmp/qiankui-router-aarch64-unknown-linux-musl check \
  --config /jffs/addons/qiankui/config.toml --probe-relays
# The same with the installed binary:
/jffs/addons/qiankui/qiankui-merlin.sh check --probe-relays
```

It loads everything that a start loads, including token, CA, and rule files, and reports the size of the routing table in memory. It opens no listener, writes no file, and runs no `heartbeat_command`. The exit status is 0 only if there are no errors and every probe succeeded.

- **Errors** include fields that `qiankui` does not know. A normal start ignores them, so a misspelled option would otherwise go unnoticed.
- **Warnings** do not change the exit status: for example, a `direct_cidr_file` that does not contain well-known domestic resolvers or that contains foreign ones, or an `outbound_mark` that the current user may not set.
- **`--probe-relays`** connects to every relay, for at most 5 seconds each (`--timeout-secs`, 1 to 60), and reports the round-trip time. `h2-ping` means that an `h2-stream` relay echoed an authenticated `PING`. `h1-auth` means that an `h1-connect` relay completed the TLS handshake and did not reject the token; no tunnel is opened.
- **`--json`** prints the same report for scripts. Tokens never appear in any output.

### What has to work before traffic is redirected

The health thread only sends a heartbeat after a round in which all of these succeeded:

- every `redirect` and `tproxy` inbound accepts a TCP connection;
- the DNS server accepts a TCP connection and answers a UDP query for `health.qiankui.internal`. It answers this name by itself, so the check does not depend on any upstream resolver;
- the WAN check and an end-to-end probe of the relay group succeed.

In addition, `qiankui-merlin.sh heartbeat` turns the interception on only if the kernel shows listeners beyond loopback on both `QK_TCP_PORT` and `QK_DNS_PORT`. If the ports in `qiankui.conf` and `config.toml` differ, traffic therefore stays direct, and `qiankui-merlin.sh status` names the missing listener.

### IPv6 on the LAN

All rules are IPv4-only. If LAN devices have global IPv6 addresses, their IPv6 connections and DNS queries **bypass the gateway silently**. `qiankui-merlin.sh apply` therefore refuses to run while the LAN interface has a global-scope IPv6 address (unique local `fd00::/8` addresses count as well), and `probe-m0.sh` reports a warning. Either:

- disable IPv6 for the LAN in the router's web interface (recommended), or
- set `QK_ALLOW_IPV6=1` in `qiankui.conf` to accept that IPv6 traffic is never proxied.

A refused `apply` changes nothing, so rules from an earlier `apply` stay in place; run `qiankui-merlin.sh remove` to delete them.

## 5. Lifecycle, Hot Reload & Safe A/B Upgrades

1. **Firewall hooks**: Call `/jffs/addons/qiankui/qiankui-merlin.sh apply` from `/jffs/scripts/nat-start`, `/jffs/scripts/firewall-start`, and `/jffs/scripts/wan-event`. Repeated invocations are safe: under a lock, the script flushes and rebuilds only its own dedicated chains (`QIANKUI_*`) and the jumps that lead to them. The firmware's chains and rules are never flushed or modified, and traffic is direct for the moment the rebuild takes.
2. **Install and start**: The first `upgrade` installs the binary and starts it. Call `start` from `/jffs/scripts/services-start` to start it at boot.
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-router-aarch64-unknown-linux-musl
   /jffs/addons/qiankui/qiankui-merlin.sh start
   ```
3. **Inspect health**:
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh status
   ```
4. **Hot-reload rule files without dropping connections**:
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   Invalid or sentinel-failing rule files are rejected while keeping the previous active routing table intact.
5. **Update the rule lists**: `update-rules.sh` builds `direct-domains.txt` and `direct-cidrs.txt` in `/jffs/addons/qiankui/rules` from dnsmasq or plain domain lists and from APNIC or plain IPv4 lists. A failed download, an invalid line, or a list that is too short leaves the current files in place.
   ```sh
   /jffs/addons/qiankui/update-rules.sh \
     --domains-url https://lists.example.com/domestic-domains.conf \
     --cidrs-url https://ftp.apnic.net/stats/apnic/delegated-apnic-latest &&
     /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   The firewall and `qiankui` have to use the same files: set `QK_CN_FILE=/jffs/addons/qiankui/rules/direct-cidrs.txt` in `qiankui.conf`, and point `direct_cidr_file` and `direct_domain_file` in `config.toml` to the new files. `reload` updates both; the option `--pid-file` only notifies `qiankui`. Add `--dry-run` to check the sources first. For regular updates, add the command with `cru a` in `/jffs/scripts/services-start`.
6. **A/B binary upgrade with confirmed commit**:
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-new
   # Verify connectivity, then confirm within the rollback window:
   /jffs/addons/qiankui/qiankui-merlin.sh commit
   # Or revert immediately:
   /jffs/addons/qiankui/qiankui-merlin.sh rollback
   ```

## 6. Virtual Router Fault-Injection Testbed

Before physical rollout, test firewall idempotency and dead-man's-switch expiration in an isolated Linux network namespace:

```sh
sudo sh deploy/merlin/test-netns.sh
```
