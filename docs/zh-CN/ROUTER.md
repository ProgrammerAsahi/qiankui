# Linux 路由器与梅林（Asuswrt-Merlin）透明网关指南

[English](../ROUTER.md) | **简体中文**

本文介绍如何将精简版 `qiankui` 单二进制部署在 Linux 路由器（如华硕 Asuswrt-Merlin 固件）或独立旁路由主机（Linux / macOS）上，提供全屋透明 TCP 代理与防污染分流 DNS。

## 1. 内核级「不失联」架构

无人值守的家用网关绝不能因为远端节点故障或代理进程异常而把局域网管理或国内正常上网拖断。潜逵在内核层而非单靠用户态脚本保障这一点：

1. **国内与局域网永远内核直连**：局域网段、私网/保留地址、中继服务器 IP 与国内 CIDR 集合（`ipset` `qiankui_cn`）在 `iptables` 链首直接 `RETURN`，完全不进入 `qiankui` 用户态进程。
2. **15 秒 `ipset` 死人开关（Dead-man's Switch）**：透明 TCP 分流链（`QIANKUI_TCP`）与局域网 53 端口 DNS 劫持链（`QIANKUI_DNS`）首条规则均依赖带 15 秒超时的 `qiankui_alive` 集合（`hash:net timeout 15`，条目 `0.0.0.0/1` 与 `128.0.0.0/1`）。`qiankui` 内部独立的 OS 健康自检线程每 5 秒在端到端探测通过后为其续期；一旦进程崩溃、死锁、被 `SIGKILL` 或被 `SIGSTOP` 暂停，**15 秒内内核自动放行，恢复原生直连**。
3. **不修改 `dnsmasq` 上游**：路由器原有 `dnsmasq` 始终保留 ISP 上游；仅在 `qiankui_alive` 存活时将 LAN 53 端口重定向至 `qiankui` DNS，心跳过期即自动落回原生 `dnsmasq`。
4. **不拦截 `OUTPUT` 链**：仅拦截 `PREROUTING -i br0`，保障路由器自身 NTP 校时、DDNS 与远程 SSH 维护永不受影响。
5. **UDP/443 策略**：国内 UDP 保持直连；非国内代理目标的 UDP/443 返回 `ICMP port-unreachable`（`REJECT`，不用 `DROP`），促使浏览器毫秒级回退到 TCP/TLS over HTTP/2，彻底规避 QUIC-over-TCP 抖动。

## 2. 第零步：上机硬件摸底（部署前必做）

首次部署到嵌入式路由器（如博通 HND / Linux 4.1 梅林固件）前，请先在路由器上运行只读摸底脚本：

```sh
sh deploy/merlin/probe-m0.sh /tmp/qiankui-router-aarch64-unknown-linux-musl
```

重点核对以下能力矩阵：
- 静态二进制执行情况（`aarch64-unknown-linux-musl` 与用户态 ABI 兼容）。
- `iptables` `REDIRECT` / `TPROXY` 及 `ipset` `timeout`、`swap` 支持情况。
- 博通 Flow Cache / Runner（`fc` / `fcctl`）硬件加速对原生宽带吞吐的影响。
- 固件既有 `iptables` mark 位占用（Adaptive QoS、AiProtection、VPN Director 等）。
- `/jffs` 与 `/tmp` 剩余空间。

> **旁路由退路**：若实测关闭硬件加速后宽带掉速不可接受，可将 `qiankui` 改跑在局域网内常开的独立 Linux 或 macOS 旁路由主机上，让路由器专心负责 Wi-Fi 与硬件 NAT 加速。

## 3. 构建精简路由器二进制

构建时关闭桌面自更新模块，并启用 `router` 特性（该特性会在编译与校验期硬禁用 `--insecure` 和 `on_failure = "direct"`）：

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui
```

每个 GitHub Release 也会自动附带静态链接的 `qiankui-router-x86_64-unknown-linux-musl` 与 `qiankui-router-aarch64-unknown-linux-musl` 成品包。

## 4. 路由器完整配置示例

配置文件与规则表放在持久存储（`/jffs/qiankui/` 或 U 盘），状态快照与日志只写内存盘 `/tmp/`，避免磨损闪存：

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

## 5. 运维、规则热重载与 A/B 双槽安全升级

1. **挂载梅林防火墙钩子**：在 `/jffs/scripts/nat-start`、`/jffs/scripts/firewall-start` 与 `/jffs/scripts/wan-event` 中调用 `/jffs/qiankui/qiankui-merlin.sh apply`。脚本带文件锁与 `-C || -I` 幂等检查，多次重刷不会产生重复规则。
2. **启动常驻服务**：
   ```sh
   /jffs/qiankui/current/qiankui --config /jffs/qiankui/config.toml --status-file /tmp/qiankui-status.toml
   ```
3. **查看运行健康与节点状态**：
   ```sh
   /jffs/qiankui/current/qiankui status --status-file /tmp/qiankui-status.toml
   /jffs/qiankui/qiankui-merlin.sh status
   ```
4. **零断流热重载分流规则**：
   ```sh
   kill -HUP "$(pidof qiankui)"
   ```
   新规则若格式损坏或未通过哨兵校验会被自动拒绝，继续沿用旧规则表。
5. **A/B 双槽升级与确认式提交**：
   ```sh
   /jffs/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-new
   # 验证连通后在回滚倒计时内确认：
   /jffs/qiankui/qiankui-merlin.sh commit
   # 若异常可立即手动回退（未确认也会在倒计时结束后自动回滚）：
   /jffs/qiankui/qiankui-merlin.sh rollback
   ```

## 6. 虚拟路由器故障注入演练

上真机前，可在任意 Linux 环境通过网络命名空间验证规则幂等性与 15 秒死人开关自动恢复：

```sh
sudo sh deploy/merlin/test-netns.sh
```
