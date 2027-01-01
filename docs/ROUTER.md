# Linux Router & Asuswrt-Merlin Gateway Guide

**English** | [简体中文](zh-CN/ROUTER.md)

This guide explains how to run `qiankui` as a single-binary transparent TCP + split-DNS gateway on Linux routers (such as Asuswrt-Merlin) or a dedicated Linux side-router host. Transparent interception needs Linux; for an always-on Mac that serves SOCKS5 and split DNS instead, see the [macOS gateway guide](MACOS-GATEWAY.md).

## 1. Fail-Open Architecture

Unattended home gateways must never break LAN management or domestic connectivity when a relay or local daemon fails. Qiankui enforces this in the kernel rather than relying solely on a user-space watchdog:

1. **Kernel-first direct paths**: LAN, private/reserved CIDRs, relay server IPs, and domestic CIDR ranges (`ipset` `qiankui_cn`) always `RETURN` directly in `iptables` and never enter the `qiankui` user-space process.
2. **15-second `ipset` dead-man's switch**: Both transparent TCP redirection (`QIANKUI_TCP`) and LAN port-53 DNS redirection (`QIANKUI_DNS`) check `qiankui_alive` (`hash:net timeout 15`, populated with `0.0.0.0/1` and `128.0.0.0/1`). An independent OS health thread inside `qiankui` refreshes the set every 5 seconds only when end-to-end probes succeed. If `qiankui` crashes, deadlocks, is killed (`SIGKILL`), or is paused (`SIGSTOP`), the kernel stops redirecting within 15 seconds automatically. See [how long fail-open takes](#how-long-fail-open-takes).
3. **Untouched `dnsmasq` upstream**: Router `dnsmasq` keeps its native ISP upstream. Port-53 traffic is redirected to `qiankui` only while `qiankui_alive` is active; on expiry, DNS falls back natively to `dnsmasq`.
4. **No `OUTPUT` interception**: Only `PREROUTING -i br0` is intercepted, keeping router NTP, DDNS, and remote SSH maintenance unaffected.
5. **UDP/443 handling**: Domestic UDP remains untouched. Non-domestic UDP/443 is rejected with `ICMP port-unreachable` (`REJECT`, never `DROP`) so browsers fall back to TCP/TLS over HTTP/2 immediately without QUIC-over-TCP jitter.

## 2. Step 0 — Hardware Capability Probe (Mandatory Before Rollout)

Before deploying to an embedded router (e.g. Broadcom HND / Linux 4.1 Asuswrt-Merlin), run the capability probe script directly on the router (`--active` creates and deletes a temporary `ipset` to verify timeout renewal):

```sh
sh deploy/merlin/probe-m0.sh --active /tmp/qiankui-router-aarch64-unknown-linux-musl
```

Verify:
- Static binary execution (`aarch64-unknown-linux-musl` runs on 64-bit kernels even with a 32-bit userland; routers with a 32-bit kernel require building `armv7` from source, as Releases do not ship `armv7` binaries).
- `iptables` `REDIRECT` / `TPROXY` / `multiport` (required when `QK_TCP_DPORTS` lists ports, including the default `80,443`; only omitted when `QK_TCP_DPORTS=""` intercepts all TCP ports) / `ipset` `timeout` and `swap` support.
- With `--active`, which creates and deletes a temporary set: `ipset -exist add ... timeout` renews the timeout of an existing entry. The heartbeat depends on it.
- `awk` handles 32-bit integers correctly; `update-rules.sh` depends on it.
- Broadcom Flow Cache / Runner (`fc` / `fcctl`) impact on native WAN throughput.
- Existing `iptables` mark masks (Adaptive QoS, AiProtection, VPN Director).
- Free space on `/jffs` and `/tmp`.

> **Side-router fallback**: If disabling hardware NAT acceleration on an older router causes unacceptable WAN throughput loss, run `qiankui` on a dedicated always-on Linux host or on a Mac ([macOS gateway guide](MACOS-GATEWAY.md), SOCKS5 and split DNS only) on the LAN instead, leaving the router dedicated to Wi-Fi and hardware-accelerated NAT.

## 3. Lean Router Build

Build without the desktop self-updater. Builds with the `router` feature also refuse to start with `--insecure`, `insecure = true`, or `on_failure = "direct"`:

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui
```

Prebuilt static binaries (`qiankui-router-x86_64-unknown-linux-musl` and `qiankui-router-aarch64-unknown-linux-musl`) are published with each GitHub Release. [Verify the signed checksums](RELEASE.md#linux-router-binaries) before you install one.

## 4. Example Router Configuration

Everything persistent lives in `/jffs/addons/qiankui/`; status snapshots and logs stay strictly in RAM (`/tmp/qiankui/`):

| Path in `/jffs/addons/qiankui/` | Purpose |
| --- | --- |
| `qiankui-merlin.sh` | Firewall rules, process management, and upgrades |
| `qiankui.conf` | Optional overrides for the script (`QK_*` shell variables) |
| `config.toml` | Configuration of `qiankui` itself (below) |
| `*.token` | Token of each relay (`token_file`), readable only by its owner (mode `0600`) |
| `azure-ca.pem` | Private CA of a relay (`ca`), if it has one |
| `update-rules.sh` | Builds the two rule files below from public or local lists |
| `rules/direct-cidrs.txt` | Domestic IPv4 networks, used by the script and by `qiankui` |
| `rules/direct-domains.txt` | Domestic domain names |
| `slot-a/`, `slot-b/`, `current` | Binaries and the name of the active slot, managed by the script |

`qiankui.conf` must at least name the relay addresses and the file with the domestic networks. The other values shown here are the defaults. `QK_TCP_PORT` and `QK_DNS_PORT` have to match the `listen` addresses in `config.toml`:

```sh
QK_RELAY_IPS="203.0.113.10 203.0.113.20"  # IPv4 addresses of every relay
QK_CN_FILE=/jffs/addons/qiankui/rules/direct-cidrs.txt  # same as direct_cidr_file
QK_MODE=redirect                          # kind of the transparent inbound
QK_TCP_PORT=7892                          # port of the transparent inbound
QK_DNS_PORT=5354                          # port of [dns] listen
QK_TCP_DPORTS=80,443                      # destination ports sent to the relays
QK_STRICT_SRC=""                          # devices without direct foreign traffic
QK_COMMIT_SECS=300                        # seconds to confirm an upgrade
```

Create the token and CA files and build the rule files with [`update-rules.sh`](#5-lifecycle-hot-reload--safe-ab-upgrades) before the first `apply` and the first start: both fail without them.

`config.toml` (a commented variant is in [`deploy/examples/router-merlin.toml`](../deploy/examples/router-merlin.toml)):

```toml
schema_version = 1

[limits]
max_inbound_connections = 256

[[relays]]
name = "jp-vps"
region = "jp"
transport = "h2-stream"
endpoint = "https://relay.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/addons/qiankui/jp-vps.token"
bootstrap_dns = ["223.5.5.5:53", "119.29.29.29:53"]
connect_timeout_ms = 10000
max_connections = 4
max_concurrent_streams = 64

[[relays]]
name = "jp-azure"
region = "jp"
transport = "h2-stream"
endpoint = "https://relay-japaneast.example.azurecontainerapps.io:8443"
path = "/qiankui/v2"
ca = "/jffs/addons/qiankui/azure-ca.pem"
ca_mode = "custom_only"
token_file = "/jffs/addons/qiankui/jp-azure.token"
bootstrap_dns = ["223.5.5.5:53"]
max_connections = 4
max_concurrent_streams = 64

[[relays]]
name = "us-vps"
region = "us"
transport = "h2-stream"
endpoint = "https://us.example.com:443"
path = "/replace-with-random-path"
token_file = "/jffs/addons/qiankui/us-vps.token"
bootstrap_dns = ["223.5.5.5:53"]
max_connections = 4
max_concurrent_streams = 64

[[groups]]
name = "auto"
members = ["jp-vps", "jp-azure"]
on_failure = "reject"

[[groups]]
name = "us"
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
listen = "192.168.50.1:1081"
group = "us"

[routing]
direct_cidr_file = "/jffs/addons/qiankui/rules/direct-cidrs.txt"
direct_domain_file = "/jffs/addons/qiankui/rules/direct-domains.txt"

[[routing.rules]]
source_cidr = "192.168.50.200/32"
action = "group:us"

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

### Which relays resolve a name

Names that match no direct rule are resolved through the encrypted tunnel, by the resolver of a relay. A name with a `domain` rule for a group, such as `action = "group:us"`, is resolved through **that group**, so its answer fits the region of the connection and does not depend on any other group. If the group is down, the name fails to resolve; it never moves to another group or resolver.

Names without an explicit group use `[dns] relay_group`. A `source_cidr` rule selects a group for the device's connections only. With `[dns]` enabled, a group with `on_failure = "reject"` named by a domain rule must have at least one `h2-stream` member. If an explicitly named group has no DNS resolver slot, the query returns `SERVFAIL`. For configurations that allow `on_failure = "direct"`, `qiankui check` warns when a domain rule names such a group without an `h2-stream` member.

> **Never listen on `127.0.0.1` for LAN traffic.** `REDIRECT` rewrites the destination to the address of the interface a packet came in on (`br0`), not to loopback, so a loopback listener would never receive a single LAN query. `qiankui` therefore refuses to start when `[dns] listen` is a loopback address (which includes the default, `127.0.0.1:5354`) and any inbound is `redirect` or `tproxy`. Use `0.0.0.0:5354` or the LAN address of the router, such as `192.168.50.1:5354`. With `0.0.0.0`, make sure that the firewall drops unsolicited WAN connections, as Asuswrt-Merlin does by default.

> **Bind the SOCKS5 inbound to the LAN address, never to `0.0.0.0`.** It has no authentication, so anybody who can reach the port can use the relays. The address `192.168.50.1` stands for the LAN address of the router; use `127.0.0.1` if no LAN device needs the port.

### Intercepted ports have to be allowed on the relays

`QK_TCP_DPORTS` lists the TCP destination ports that are sent to the relays, `80,443` by default. It **must be a subset of the `--ports` of every relay**, whose default is also `80,443`. A relay refuses any other port, and the connection then fails instead of going direct.

Connections to all other ports, such as SSH, IMAPS, or push notifications, go direct; for [strict devices](#devices-that-must-never-connect-directly) they are refused. To send more ports through the relays, first extend `--ports` on **every** relay, then set `QK_TCP_DPORTS` (comma-separated, ranges as `8000:8100`) and run `apply`. `iptables` accepts at most 15 ports, and a range counts as two. A longer or malformed list is refused before any rule changes. An explicitly empty `QK_TCP_DPORTS=""` intercepts every port and needs relays that allow all of them.

### Connection limits and memory

- `[limits] max_inbound_connections` limits the open connections of each inbound (default 256). Connections above the limit are closed, and the log says how many, at most once a minute.
- `max_connections` × `max_concurrent_streams` of a relay is the number of connections it can carry. Keep it at or above `max_inbound_connections`, as 4 × 64 = 256 above. If the pool of one relay is full, new connections use the next member of the group; the full relay is not treated as failed.
- Router builds buffer at most 64 KiB per stream by default. In the worst case, when 256 connections stop reading at the same time, this is 16 MiB, plus up to 8 MiB of copy buffers. Lower `max_inbound_connections` on routers with little memory. `initial_stream_window` and `initial_connection_window` change the buffers per relay; see the [deployment guide](DEPLOYMENT.md#8-run-the-local-client).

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

### How long fail-open takes

| Event | LAN traffic is direct again after |
| --- | --- |
| `qiankui` crashes, is killed, or hangs | up to about 15 seconds: the timeout of `qiankui_alive` |
| `qiankui-merlin.sh stop` or `remove` | immediately |
| Every relay of the `[health]` group is unreachable | about 45 seconds: 6 failed probes, 5 seconds apart (`fail_threshold` × `interval_ms`), and then the 15-second timeout |

Until then, new connections to intercepted destinations fail. The delay after an outage is deliberate: it keeps a short disturbance from switching the exit of the whole LAN back and forth. Going back to the relays takes `recover_threshold` successful rounds, about one minute with the values above.

### Devices that must never connect directly

Fail-open means that a device with a fixed region, such as `192.168.50.200` with its rule for `us`, reaches foreign sites **directly from your ISP address** whenever interception is off, and at any time on ports that are not intercepted. If that must not happen, list the device in `qiankui.conf` and run `apply`:

```sh
QK_STRICT_SRC="192.168.50.200"   # IPv4 addresses or CIDRs, separated by spaces
```

The router then refuses **all** forwarded traffic from these sources to addresses that are not domestic, private, or relay addresses, **at all times**, whether `qiankui_alive` is armed or not. Intercepted connections end at the local proxy and are never forwarded, so the proxy is the only way for these devices to reach foreign destinations. Once installed, the guard also holds during later runs of `apply` and when one of them fails. All other devices still fail open. Note the consequences and limits:

- TCP ports outside `QK_TCP_DPORTS` and all foreign UDP, including voice calls, games, and NTP, do not work on these devices. Port forwards from the internet to them do not work either, because the replies to foreign addresses are refused.
- The switch follows the relay group in `[health]`, not the group of the device. An outage of that group therefore also cuts off strict devices from foreign sites although their own relay still works. While only their own group is down, `on_failure = "reject"` makes their connections fail.
- DNS queries of these devices to the router still fall back to `dnsmasq` and its ISP upstream.
- The guard does not exist before the first successful `apply` after boot, between a firewall restart by the firmware and the `apply` in `firewall-start`, or after `remove`. IPv6 is not covered.
- Give the device a fixed DHCP lease; the rules match its address.

### IPv6 on the LAN

All rules are IPv4-only. If LAN devices have global IPv6 addresses, their IPv6 connections and DNS queries **bypass the gateway silently**. `qiankui-merlin.sh apply` therefore refuses to run while the LAN interface has a global-scope IPv6 address (unique local `fd00::/8` addresses count as well), and `probe-m0.sh` reports a warning. Either:

- disable IPv6 for the LAN in the router's web interface (recommended), or
- set `QK_ALLOW_IPV6=1` in `qiankui.conf` to accept that IPv6 traffic is never proxied.

If a global IPv6 address appears after `apply`, IPv6 traffic can bypass interception and the strict-device guard immediately. The next `apply` reports the address and refuses to change the existing IPv4 rules unless `QK_ALLOW_IPV6=1` is set.

In `tproxy` mode, `apply` also refuses to proceed if `net.ipv4.conf.all.src_valid_mark` or the LAN interface's `src_valid_mark` is `1`. Reverse-path lookups can use TPROXY routing table 251 and drop intercepted TCP connections. Use `QK_MODE=redirect` or disable `src_valid_mark` at both scopes.

When `QK_STRICT_SRC` is configured, `apply` installs the IPv4 guard before loading the interception sets. If the domestic list is missing or invalid, or `QK_RELAY_IPS` is invalid, `apply` exits with an error and adds no interception rules. On first apply, ordinary devices stay direct and strict devices are refused direct foreign IPv4 connections. The guard keeps existing sets, or starts with reserved, LAN, router, and valid relay addresses bypassed and an empty domestic set when those sets are missing. If the firmware flushed `FORWARD`, a refused apply for global LAN IPv6 or a TPROXY `src_valid_mark` conflict also restores the guard. Run `qiankui-merlin.sh remove` to delete rules.

## 5. Lifecycle, Hot Reload & Safe A/B Upgrades

1. **Permissions and firewall hooks**: Copying files via USB can drop execute bits, and the client's heartbeat executes `qiankui-merlin.sh` directly. Ensure `/jffs/addons/qiankui/*.sh`, the binary, and all `/jffs/scripts/*` hooks have `chmod 755`, and start every hook script with `#!/bin/sh`. Call `/jffs/addons/qiankui/qiankui-merlin.sh apply` from `/jffs/scripts/nat-start`, `/jffs/scripts/firewall-start`, and `/jffs/scripts/wan-event`. Repeated invocations are safe: under a lock, the script flushes and rebuilds only its own dedicated chains (`QIANKUI_*`) and the jumps that lead to them. The firmware's chains and rules are never flushed or modified, and traffic is direct for the moment the rebuild takes, except that foreign traffic of `QK_STRICT_SRC` stays refused.
2. **Install and start**: The first `upgrade` installs the binary and starts it. Call `start` from `/jffs/scripts/services-start` to start it at boot, and add the watchdog there as well:
   ```sh
   chmod 755 /jffs/addons/qiankui/qiankui-merlin.sh /jffs/addons/qiankui/update-rules.sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-router-aarch64-unknown-linux-musl
   /jffs/addons/qiankui/qiankui-merlin.sh start
   ```
   ```sh
   #!/bin/sh
   # /jffs/scripts/services-start (chmod 755)
   /jffs/addons/qiankui/qiankui-merlin.sh start
   cru a qiankui_wd "* * * * * /jffs/addons/qiankui/qiankui-merlin.sh watchdog"
   ```
   The watchdog runs every minute. If the process is gone, for example after a crash or because memory ran out, it writes a line to the system log and starts it again. It also reconciles any timed-out rule reload (committing a late confirmation or restoring the previous kernel set on a late rejection) even while the client is running. Otherwise it stays silent while the client runs and after an intentional `stop`: `stop` leaves the marker `/tmp/qiankui/stopped`, which `start`, `upgrade`, `rollback`, and a reboot clear. It does not restart a process that hangs; the 15-second switch makes the traffic direct in that case.
3. **Inspect health**:
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh status
   ```
4. **Hot-reload rule files without dropping connections**:
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   When the client is running, Merlin first recovers any interrupted paired rule install and runs `qiankui check` if available before changing the kernel set. It requires a rule generation in the status file, preserves the previous kernel set in `qiankui_cn_old`, and waits up to five seconds for that generation to advance after sending `SIGHUP`. If the client rejects the reload, the script immediately swaps `qiankui_cn_old` back into `qiankui_cn` and records a rejection latch so automatic `apply` hooks (`nat-start`/`wan-event`) keep the rolled-back set until a newer generation is accepted or the client restarts. If the client does not confirm within five seconds, `qiankui_cn_old` and `/tmp/qiankui/reload-pending` are preserved so the next `watchdog` tick or `reload` commits or rolls back once the client reports its result. Use `status` to see the generation, any reload error, or pending/rejected reconciliation state. With the client stopped, `reload` updates only the kernel set.
5. **Update the rule lists**: `update-rules.sh` builds `direct-domains.txt` and `direct-cidrs.txt` in `/jffs/addons/qiankui/rules` from dnsmasq or plain domain lists and from APNIC or plain IPv4 lists. It serializes concurrent update runs, enforces streaming size limits (32 MiB source, 8 MiB / 500,000 parsed entries before sorting, 4 MiB final list) before writing unbounded files to `/tmp`, skips flash writes when content is unchanged, and shares the `/tmp/qiankui/lock` install lock with `qiankui-merlin.sh` using paired-commit rollback and crash recovery (recovered automatically by the next `update-rules.sh`, `start`, or `reload`). A failed download, an invalid line, or a list that is too short leaves the current files in place.
   ```sh
   /jffs/addons/qiankui/update-rules.sh \
     --domains-url https://lists.example.com/domestic-domains.conf \
     --cidrs-url https://ftp.apnic.net/stats/apnic/delegated-apnic-latest &&
     /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   The firewall and `qiankui` have to use the same address list, so `QK_CN_FILE` in `qiankui.conf` and `direct_cidr_file` in `config.toml` must name the same file, as in the examples above. Before the first installation, run the command without `reload`. `reload` updates both; the option `--pid-file` only notifies `qiankui`. Add `--dry-run` to check the sources first. For regular updates, add the command with `cru a` in `/jffs/scripts/services-start`.
6. **A/B binary upgrade with confirmed commit**:

   Before switching slots, `upgrade` validates the configuration and rule files with the staged binary's offline `check`. For older binaries without `check`, it falls back to `config show`, which only validates the configuration.
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-new
   # Verify connectivity, then confirm within the rollback window:
   /jffs/addons/qiankui/qiankui-merlin.sh commit
   # Or revert immediately:
   /jffs/addons/qiankui/qiankui-merlin.sh rollback
   ```
   Without a `commit` within `QK_COMMIT_SECS` (300 seconds by default), the previous binary returns automatically.

## 6. Virtual Router Fault-Injection Testbed

Before physical rollout, test firewall idempotency and dead-man's-switch expiration in an isolated Linux network namespace:

```sh
sudo sh deploy/merlin/test-netns.sh
```

`test-gateway.sh` checks the port list, the strict guard, the watchdog, and the stop marker with stand-ins for the system commands. It needs neither root nor `iptables`:

```sh
sh deploy/merlin/test-gateway.sh
```
