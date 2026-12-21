# Linux Router & Asuswrt-Merlin Gateway Guide

**English** | [简体中文](zh-CN/ROUTER.md)

This guide explains how to run `qiankui` as a single-binary transparent TCP + split-DNS gateway on Linux routers (such as Asuswrt-Merlin) or a dedicated side-router host (Linux / macOS).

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

> **Side-router fallback**: If disabling hardware NAT acceleration on an older router causes unacceptable WAN throughput loss, run `qiankui` on a dedicated always-on Linux host or macOS mini gateway on the LAN instead, leaving the router dedicated to Wi-Fi and hardware-accelerated NAT.

## 3. Lean Router Build

Build without the desktop self-updater (which also compiles out `--insecure` and blocks `on_failure = "direct"`):

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui
```

Prebuilt static binaries (`qiankui-router-x86_64-unknown-linux-musl` and `qiankui-router-aarch64-unknown-linux-musl`) are published with each GitHub Release.

## 4. Example Router Configuration

Store configuration and rule files on persistent storage (`/jffs/qiankui/` or USB), and keep status snapshots and logs strictly in RAM (`/tmp/`):

```toml
schema_version = 2

[[relays]]
name = "jp-vps"
region = "jp"
transport = "h2-stream"
endpoint = "https://relay.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/qiankui/jp-vps.token"
bootstrap_dns = ["223.5.5.5:53", "119.29.29.29:53"]
connect_timeout_ms = 10000

[[relays]]
name = "jp-azure"
region = "jp"
transport = "h2-stream"
endpoint = "https://qiankui-relay-japaneast.example.azurecontainerapps.io:8443"
path = "/qiankui/v2"
ca = "/jffs/qiankui/azure-ca.pem"
ca_mode = "custom_only"
token_file = "/jffs/qiankui/jp-azure.token"
bootstrap_dns = ["223.5.5.5:53"]

[[relays]]
name = "us-vps"
region = "us"
transport = "h2-stream"
endpoint = "https://us.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/qiankui/us-vps.token"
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
listen = "0.0.0.0:12345"
group = "auto"
sniff = true
sniff_timeout_ms = 200

[[inbounds]]
name = "us-socks"
kind = "socks5"
listen = "127.0.0.1:1081"
group = "us-exit"

[routing]
direct_cidr_file = "/jffs/qiankui/cn-cidrs.txt"
direct_domain_file = "/jffs/qiankui/cn-domains.txt"

[[routing.rules]]
source_cidr = "192.168.50.200/32"
action = "group:us-exit"

[dns]
listen = "127.0.0.1:5354"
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
heartbeat_command = ["/jffs/qiankui/qiankui-merlin.sh", "heartbeat"]
```

## 5. Lifecycle, Hot Reload & Safe A/B Upgrades

1. **Firewall hooks**: Call `/jffs/qiankui/qiankui-merlin.sh apply` from `/jffs/scripts/nat-start`, `/jffs/scripts/firewall-start`, and `/jffs/scripts/wan-event`. The script uses a lockfile and `-C || -I` checks so repeated invocations never create duplicate rules.
2. **Start daemon**:
   ```sh
   /jffs/qiankui/current/qiankui --config /jffs/qiankui/config.toml --status-file /tmp/qiankui-status.toml
   ```
3. **Inspect health**:
   ```sh
   /jffs/qiankui/current/qiankui status --status-file /tmp/qiankui-status.toml
   /jffs/qiankui/qiankui-merlin.sh status
   ```
4. **Hot-reload rule files without dropping connections**:
   ```sh
   kill -HUP "$(pidof qiankui)"
   ```
   Invalid or sentinel-failing rule files are rejected while keeping the previous active routing table intact.
5. **A/B binary upgrade with confirmed commit**:
   ```sh
   /jffs/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-new
   # Verify connectivity, then confirm within the rollback window:
   /jffs/qiankui/qiankui-merlin.sh commit
   # Or revert immediately:
   /jffs/qiankui/qiankui-merlin.sh rollback
   ```

## 6. Virtual Router Fault-Injection Testbed

Before physical rollout, test firewall idempotency and dead-man's-switch expiration in an isolated Linux network namespace:

```sh
sudo sh deploy/merlin/test-netns.sh
```
