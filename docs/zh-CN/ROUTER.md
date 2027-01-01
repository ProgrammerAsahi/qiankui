# Linux 路由器与梅林（Asuswrt-Merlin）透明网关指南

[English](../ROUTER.md) | **简体中文**

本文介绍如何将精简版 `qiankui` 单二进制部署在 Linux 路由器（如华硕 Asuswrt-Merlin 固件）或独立的 Linux 旁路由主机上，提供全屋透明 TCP 代理与防污染分流 DNS。透明拦截仅限 Linux；若想用常开的 Mac 提供 SOCKS5 与分流 DNS，请看 [macOS 网关指南](MACOS-GATEWAY.md)。

## 1. 内核级「不失联」架构

无人值守的家用网关绝不能因为远端节点故障或代理进程异常而把局域网管理或国内正常上网拖断。潜逵在内核层而非单靠用户态脚本保障这一点：

1. **国内与局域网永远内核直连**：局域网段、私网/保留地址、中继服务器 IP 与国内 CIDR 集合（`ipset` `qiankui_cn`）在 `iptables` 链首直接 `RETURN`，完全不进入 `qiankui` 用户态进程。
2. **15 秒 `ipset` 死人开关（Dead-man's Switch）**：透明 TCP 分流链（`QIANKUI_TCP`）与局域网 53 端口 DNS 劫持链（`QIANKUI_DNS`）首条规则均依赖带 15 秒超时的 `qiankui_alive` 集合（`hash:net timeout 15`，条目 `0.0.0.0/1` 与 `128.0.0.0/1`）。`qiankui` 内部独立的 OS 健康自检线程每 5 秒在端到端探测通过后为其续期；一旦进程崩溃、死锁、被 `SIGKILL` 或被 `SIGSTOP` 暂停，**15 秒内内核自动放行，恢复原生直连**。详见[恢复直连需要多久](#恢复直连需要多久)。
3. **不修改 `dnsmasq` 上游**：路由器原有 `dnsmasq` 始终保留 ISP 上游；仅在 `qiankui_alive` 存活时将 LAN 53 端口重定向至 `qiankui` DNS，心跳过期即自动落回原生 `dnsmasq`。
4. **不拦截 `OUTPUT` 链**：仅拦截 `PREROUTING -i br0`，保障路由器自身 NTP 校时、DDNS 与远程 SSH 维护永不受影响。
5. **UDP/443 策略**：国内 UDP 保持直连；非国内代理目标的 UDP/443 返回 `ICMP port-unreachable`（`REJECT`，不用 `DROP`），促使浏览器毫秒级回退到 TCP/TLS over HTTP/2，彻底规避 QUIC-over-TCP 抖动。

## 2. 第零步：上机硬件摸底（部署前必做）

首次部署到嵌入式路由器（如博通 HND / Linux 4.1 梅林固件）前，请先在路由器上运行硬件摸底脚本（`--active` 会创建并立即删除临时 `ipset`，用于实测超时续期）：

```sh
sh deploy/merlin/probe-m0.sh --active /tmp/qiankui-router-aarch64-unknown-linux-musl
```

重点核对以下能力矩阵：
- 静态二进制能否执行（`aarch64-unknown-linux-musl` 适用于 64 位内核机型，即使固件用户态为 32 位也可运行；32 位内核的机型需自行源码编译 `armv7`，GitHub Release 不包含 `armv7` 二进制）。
- `iptables` `REDIRECT` / `TPROXY` / `multiport`（只要 `QK_TCP_DPORTS` 配置了端口列表即必需，含默认的 `80,443`；仅在显式设为 `QK_TCP_DPORTS=""` 拦截全部 TCP 端口时无需）及 `ipset` `timeout`、`swap` 支持情况。
- 加上 `--active` 时（会创建并删除一个临时集合）：`ipset -exist add ... timeout` 能否为已有条目续期。心跳依赖这一点。
- `awk` 能否正确处理 32 位整数，`update-rules.sh` 依赖这一点。
- 博通 Flow Cache / Runner（`fc` / `fcctl`）硬件加速对原生宽带吞吐的影响。
- 固件既有 `iptables` mark 位占用（Adaptive QoS、AiProtection、VPN Director 等）。
- `/jffs` 与 `/tmp` 剩余空间。

> **旁路由退路**：若实测关闭硬件加速后宽带掉速不可接受，可将 `qiankui` 改跑在局域网内常开的独立 Linux 主机或 Mac 上（见 [macOS 网关指南](MACOS-GATEWAY.md)，仅提供 SOCKS5 与分流 DNS），让路由器专心负责 Wi-Fi 与硬件 NAT 加速。

## 3. 构建精简路由器二进制

构建时关闭桌面自更新模块，并启用 `router` 特性。启用该特性的构建在启动时会拒绝 `--insecure`、`insecure = true` 与 `on_failure = "direct"`：

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui
```

每个 GitHub Release 也会自动附带静态链接的 `qiankui-router-x86_64-unknown-linux-musl` 与 `qiankui-router-aarch64-unknown-linux-musl` 二进制。安装前请先[验证带签名的哈希列表](RELEASE.md#linux-路由器二进制)。

## 4. 路由器完整配置示例

需要持久保存的文件都放在 `/jffs/addons/qiankui/`；状态快照与日志只写内存盘 `/tmp/qiankui/`，避免磨损闪存：

| `/jffs/addons/qiankui/` 下的路径 | 用途 |
| --- | --- |
| `qiankui-merlin.sh` | 防火墙规则、进程管理与升级 |
| `qiankui.conf` | 可选，覆盖脚本默认值（`QK_*` shell 变量） |
| `config.toml` | `qiankui` 自身的配置（见下） |
| `*.token` | 各中继的 Token（`token_file`），只允许所有者读取（权限 `0600`） |
| `azure-ca.pem` | 中继的私有 CA（`ca`），没有则不需要 |
| `update-rules.sh` | 用公开或本地列表生成下面两个规则文件 |
| `rules/direct-cidrs.txt` | 国内 IPv4 网段，脚本与 `qiankui` 共用 |
| `rules/direct-domains.txt` | 国内域名 |
| `slot-a/`、`slot-b/`、`current` | 二进制与当前槽位名，由脚本维护 |

`qiankui.conf` 至少要写明中继地址与国内网段文件。下面其他各项的值就是默认值，其中 `QK_TCP_PORT` 与 `QK_DNS_PORT` 必须与 `config.toml` 里的 `listen` 一致：

```sh
QK_RELAY_IPS="203.0.113.10 203.0.113.20"  # 所有中继的 IPv4 地址
QK_CN_FILE=/jffs/addons/qiankui/rules/direct-cidrs.txt  # 与 direct_cidr_file 相同
QK_MODE=redirect                          # 透明入站的 kind
QK_TCP_PORT=7892                          # 透明入站的端口
QK_DNS_PORT=5354                          # [dns] listen 的端口
QK_TCP_DPORTS=80,443                      # 送往中继的目标端口
QK_STRICT_SRC=""                          # 绝不允许直连境外的设备
QK_COMMIT_SECS=300                        # 确认升级的时限（秒）
```

首次 `apply` 和首次启动之前，请先创建 Token 与 CA 文件，并用 [`update-rules.sh`](#5-运维规则热重载与-ab-双槽安全升级) 生成规则文件；缺少它们时两者都会失败。

`config.toml`（带注释的版本见 [`deploy/examples/router-merlin.toml`](../../deploy/examples/router-merlin.toml)）：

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

### 域名由哪些中继解析

没有命中直连规则的域名，会经加密隧道由中继一侧的解析器解析。如果某个域名有指向中继组的 `domain` 规则，例如 `action = "group:us"`，它就通过**该组**解析，因此解析结果与连接的出口区域一致，也不依赖其他组。该组故障时，这个域名会解析失败，绝不会改用其他组或其他解析器。

未明确指定中继组的域名通过 `[dns] relay_group` 解析。`source_cidr` 规则只为设备的连接选择中继组。启用 `[dns]` 后，域名规则指向的 `on_failure = "reject"` 组必须至少包含一个 `h2-stream` 中继。如果明确指定的组没有可用的 DNS 解析通道，查询将返回 `SERVFAIL`。在允许 `on_failure = "direct"` 的配置中，如果域名规则指向的此类组没有 `h2-stream` 中继，`qiankui check` 会给出警告。

> **接收局域网流量时绝不能监听 `127.0.0.1`。** `REDIRECT` 会把目的地址改写成数据包进入的接口（`br0`）的地址，而不是回环地址，因此只监听回环的服务收不到任何局域网查询。只要存在 `redirect` 或 `tproxy` 入站，而 `[dns] listen` 是回环地址（包括默认值 `127.0.0.1:5354`），`qiankui` 就会拒绝启动。请改用 `0.0.0.0:5354`，或路由器的局域网地址，例如 `192.168.50.1:5354`。使用 `0.0.0.0` 时，请确认防火墙会丢弃来自 WAN 的主动连接（梅林固件默认如此）。

> **SOCKS5 入站请绑定局域网地址，绝不要绑定 `0.0.0.0`。** 它没有认证，任何能访问该端口的人都能使用你的中继。`192.168.50.1` 代表路由器的局域网地址；如果没有局域网设备需要它，请改用 `127.0.0.1`。

### 拦截的端口必须是中继允许的端口

`QK_TCP_DPORTS` 列出送往中继的 TCP 目标端口，默认为 `80,443`。它**必须是每个中继 `--ports` 的子集**，后者默认同样是 `80,443`。中继会拒绝其他端口，这样的连接会直接失败，而不会改走直连。

其他端口（如 SSH、IMAPS、推送通知）的连接一律直连；对[严格设备](#绝不允许直连境外的设备)则一律拒绝。若要让更多端口走中继，请先在**每个**中继上扩充 `--ports`，再设置 `QK_TCP_DPORTS`（用逗号分隔，范围写作 `8000:8100`），然后执行 `apply`。`iptables` 最多接受 15 个端口，一个范围算两个；列表过长或格式错误时，脚本会在改动任何规则之前拒绝。显式设为空（`QK_TCP_DPORTS=""`）会拦截所有端口，要求中继放行全部端口。

### 连接数上限与内存

- `[limits] max_inbound_connections` 限制每个入站同时打开的连接数（默认 256）。超出的连接会被关闭，日志会记录关闭了多少，最多每分钟一条。
- 一个中继能承载的连接数是 `max_connections` × `max_concurrent_streams`，应不小于 `max_inbound_connections`，如上例的 4 × 64 = 256。某个中继的连接池用满后，新连接会改走组内下一个成员，用满的中继不会被当作故障。
- 路由器版默认每条流最多缓冲 64 KiB。最坏情况下（256 个连接同时停止读取）约占 16 MiB，另有最多 8 MiB 的复制缓冲区。内存较小的路由器请调低 `max_inbound_connections`。可用 `initial_stream_window` 与 `initial_connection_window` 按中继调整缓冲，见[部署指南](DEPLOYMENT.md#8-运行本地客户端)。

### 先检查配置

每次修改 `config.toml` 后，在应用防火墙规则或重启客户端之前，先运行 `qiankui check`：

```sh
/tmp/qiankui-router-aarch64-unknown-linux-musl check \
  --config /jffs/addons/qiankui/config.toml --probe-relays
# 使用已安装的二进制执行同样的检查：
/jffs/addons/qiankui/qiankui-merlin.sh check --probe-relays
```

它会加载启动时需要的全部内容，包括 Token、CA 与规则文件，并报告路由表占用的内存。它不打开监听端口，不写任何文件，也不执行 `heartbeat_command`。只有没有错误且所有探测都成功时，退出状态才为 0。

- **错误**包括 `qiankui` 不认识的字段。正常启动时会忽略这些字段，拼错的选项因此很难被发现。
- **警告**不影响退出状态，例如 `direct_cidr_file` 没有包含知名的国内解析器或包含了境外解析器，或当前用户无权设置 `outbound_mark`。
- **`--probe-relays`** 会连接每个中继，每个最多等待 5 秒（可用 `--timeout-secs` 设为 1 到 60），并报告往返时间。`h2-ping` 表示 `h2-stream` 中继应答了带认证的 `PING`；`h1-auth` 表示 `h1-connect` 中继完成了 TLS 握手且没有拒绝 Token，过程中不会建立隧道。
- **`--json`** 为脚本输出同样的报告。任何输出都不会包含 Token。

### 开始重定向之前必须就绪的条件

健康线程只有在一轮检查中以下各项全部通过后，才会发出心跳：

- 每个 `redirect` 与 `tproxy` 入站都能接受 TCP 连接；
- DNS 服务能接受 TCP 连接，并能应答对 `health.qiankui.internal` 的 UDP 查询。该名称由 DNS 服务自己应答，因此这项检查不依赖任何上游解析器；
- WAN 检查与中继组的端到端探测均成功。

此外，`qiankui-merlin.sh heartbeat` 在开启拦截前，会先确认内核中 `QK_TCP_PORT` 与 `QK_DNS_PORT` 都有非回环的监听。若 `qiankui.conf` 与 `config.toml` 的端口不一致，流量会保持直连，`qiankui-merlin.sh status` 会指出缺少哪个监听。

### 恢复直连需要多久

| 事件 | 局域网流量恢复直连的时间 |
| --- | --- |
| `qiankui` 崩溃、被杀死或卡死 | 最多约 15 秒，即 `qiankui_alive` 的超时 |
| 执行 `qiankui-merlin.sh stop` 或 `remove` | 立即 |
| `[health]` 所指组的中继全部不可达 | 约 45 秒：先是 6 次失败的探测，每次间隔 5 秒（`fail_threshold` × `interval_ms`），再加 15 秒超时 |

在此之前，访问需要代理的目标时，新连接会失败。中继故障后的延迟是有意为之，避免短暂抖动让全屋出口来回切换。恢复走中继需要连续 `recover_threshold` 轮成功，按上面的值约为一分钟。

### 绝不允许直连境外的设备

回落直连意味着，固定区域的设备（例如上文规则中走 `us` 的 `192.168.50.200`）在拦截关闭期间会**用你的宽带 IP 直接访问**境外网站；未拦截的端口则任何时候都是如此。如果不能接受，请在 `qiankui.conf` 中列出该设备，然后执行 `apply`：

```sh
QK_STRICT_SRC="192.168.50.200"   # IPv4 地址或 CIDR，用空格分隔
```

此后，除国内、私网与中继地址外，路由器会拒绝转发这些来源的**一切**流量，而且**任何时候都如此**，无论 `qiankui_alive` 是否生效。被拦截的连接在本地代理终结，不经过转发，因此这些设备只能通过本地代理访问境外目标。防护装好之后，再次执行 `apply` 期间以及 `apply` 失败时也同样有效。其他设备照常回落直连。请注意它的影响与边界：

- 在这些设备上，`QK_TCP_DPORTS` 以外的 TCP 端口和所有境外 UDP 都无法使用，包括语音通话、游戏与 NTP。从公网到这些设备的端口转发也无法使用，因为发往境外地址的应答会被拒绝。
- 开关跟随 `[health]` 所指的中继组，而不是设备自己的组。因此该组故障时，即使设备自己的中继正常，它也无法访问境外网站。只有设备自己的组故障时，则由 `on_failure = "reject"` 让连接失败。
- 这些设备发给路由器的 DNS 查询仍会回落到 `dnsmasq` 及其 ISP 上游。
- 开机后首次成功 `apply` 之前、固件重启防火墙到 `firewall-start` 中的 `apply` 执行之前，以及 `remove` 之后，这道防护都不存在。它也不覆盖 IPv6。
- 规则按地址匹配，请为设备分配固定的 DHCP 地址。

### 局域网 IPv6

所有规则都只针对 IPv4。如果局域网设备拥有全局 IPv6 地址，它们的 IPv6 连接与 DNS 查询会**悄悄绕过网关**。因此，只要局域网接口上有 global 作用域的 IPv6 地址（`fd00::/8` 唯一本地地址也算），`qiankui-merlin.sh apply` 就会拒绝执行，`probe-m0.sh` 也会给出警告。请二选一：

- 在路由器管理页面关闭局域网 IPv6（推荐）；
- 在 `qiankui.conf` 中设置 `QK_ALLOW_IPV6=1`，表示接受 IPv6 流量永远不经过代理。

如果全局 IPv6 地址在 `apply` 之后才出现，IPv6 流量会立即绕过透明代理和指定设备的防直连规则。下次 `apply` 会报告该地址并保留现有 IPv4 规则，除非已设置 `QK_ALLOW_IPV6=1`。

在 `tproxy` 模式下，如果 `net.ipv4.conf.all.src_valid_mark` 或局域网接口的 `src_valid_mark` 为 `1`，`apply` 也会拒绝执行。反向路径查找可能使用 TPROXY 路由表 251，导致被拦截的 TCP 连接丢包。请使用 `QK_MODE=redirect`，或在两个作用域都禁用 `src_valid_mark`。

配置 `QK_STRICT_SRC` 后，`apply` 会先安装 IPv4 防直连规则，再加载拦截所用的地址集合。若国内地址列表缺失或无效，或 `QK_RELAY_IPS` 无效，`apply` 会报错退出，并且不添加拦截规则。首次应用时，普通设备保持直连，严格设备直连境外 IPv4 的请求会被拒绝。防直连规则保留已有地址集合。缺少集合时，则建立仅包含保留地址、局域网网段、路由器自身地址和有效中继地址的直连集合，并建立空的国内地址集合。如果固件已清空 `FORWARD`，即使因局域网存在全局 IPv6 地址或 TPROXY 的 `src_valid_mark` 冲突而拒绝应用，脚本也会恢复防直连规则。要删除规则，请运行 `qiankui-merlin.sh remove`。

## 5. 运维、规则热重载与 A/B 双槽安全升级

1. **脚本权限与梅林防火墙钩子**：经 U 盘复制文件常会丢失可执行位，而客户端心跳会直接执行 `qiankui-merlin.sh`。请确保 `/jffs/addons/qiankui/*.sh`、二进制及全部 `/jffs/scripts/*` 钩子均已 `chmod 755`，且每个钩子脚本首行写明 `#!/bin/sh`。在 `/jffs/scripts/nat-start`、`/jffs/scripts/firewall-start` 与 `/jffs/scripts/wan-event` 中调用 `/jffs/addons/qiankui/qiankui-merlin.sh apply`。重复执行是安全的：脚本先加锁，然后只清空并重建自己的专用链（`QIANKUI_*`）以及指向它们的跳转规则；固件自带的链与规则不会被清空或修改，重建的瞬间流量保持直连，但 `QK_STRICT_SRC` 的境外流量始终被拒绝。
2. **安装并启动**：首次执行 `upgrade` 会安装二进制并启动服务。在 `/jffs/scripts/services-start` 中调用 `start` 即可开机自启，并请在同一处加上看门狗：
   ```sh
   chmod 755 /jffs/addons/qiankui/qiankui-merlin.sh /jffs/addons/qiankui/update-rules.sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-router-aarch64-unknown-linux-musl
   /jffs/addons/qiankui/qiankui-merlin.sh start
   ```
   ```sh
   #!/bin/sh
   # /jffs/scripts/services-start（需 chmod 755）
   /jffs/addons/qiankui/qiankui-merlin.sh start
   cru a qiankui_wd "* * * * * /jffs/addons/qiankui/qiankui-merlin.sh watchdog"
   ```
   看门狗每分钟运行一次。如果进程已经不在（例如崩溃或内存耗尽），它会写一条系统日志并重新启动进程；即使客户端正常运行，它也会自动对账超时的规则重载（客户端迟到确认则清理快照，迟到拒绝则换回旧内核集合）。其余情况下在客户端运行时及主动 `stop` 后都保持安静：`stop` 会留下标记 `/tmp/qiankui/stopped`，执行 `start`、`upgrade`、`rollback` 或重启路由器后清除。它不会重启卡死的进程；那种情况由 15 秒开关恢复直连。
3. **查看运行健康与节点状态**：
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh status
   ```
4. **零断流热重载分流规则**：
   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   客户端运行时，Merlin 会先恢复可能因断电中断的双规则文件提交，并在更新内核集合前执行可用的 `qiankui check`，同时要求状态文件中有规则版本号。切换内核集合时旧集保留在 `qiankui_cn_old`，发送 `SIGHUP` 后最多等待五秒确认版本号递增。若客户端拒绝重载，脚本会立即将 `qiankui_cn_old` 换回 `qiankui_cn` 并写入拒绝锁存标记，防止后续 `nat-start`/`wan-event` 自动 `apply` 把被拒文件重新载入内核，直至更新版本确认成功或客户端重启。若五秒内尚未确认，脚本会保留 `qiankui_cn_old` 与 `/tmp/qiankui/reload-pending`，由下一分钟的 `watchdog` 或再次 `reload` 依据客户端最终结果自动提交或回滚。可用 `status` 查看规则版本号、重载错误以及待对账/已拒绝状态。客户端停止时，`reload` 仅更新内核集合。
5. **更新规则列表**：`update-rules.sh` 可从 dnsmasq 格式或纯文本的域名列表，以及 APNIC 格式或纯文本的 IPv4 列表，在 `/jffs/addons/qiankui/rules` 中生成 `direct-domains.txt` 与 `direct-cidrs.txt`。脚本串行化并发更新，在写入 `/tmp` 与排序前即实施流式上限拦截（源 32 MiB、解析中间结果 8 MiB / 50 万行、最终列表 4 MiB），内容无变化时跳过闪存重写，并与 `qiankui-merlin.sh` 共用 `/tmp/qiankui/lock` 安装锁及双文件成对提交回滚与崩溃恢复（下次运行 `update-rules.sh`、`start` 或 `reload` 自动恢复）。下载失败、存在无效行或条目过少时，现有文件保持不变。
   ```sh
   /jffs/addons/qiankui/update-rules.sh \
     --domains-url https://lists.example.com/domestic-domains.conf \
     --cidrs-url https://ftp.apnic.net/stats/apnic/delegated-apnic-latest &&
     /jffs/addons/qiankui/qiankui-merlin.sh reload
   ```
   防火墙与 `qiankui` 必须使用同一份网段列表，因此 `qiankui.conf` 中的 `QK_CN_FILE` 与 `config.toml` 中的 `direct_cidr_file` 必须指向同一个文件，如上文示例。首次安装之前，请单独运行该命令，不带 `reload`。`reload` 会同时更新两者；`--pid-file` 选项只通知 `qiankui`。加上 `--dry-run` 可先检查来源。如需定期更新，请在 `/jffs/scripts/services-start` 中用 `cru a` 添加该命令。
6. **A/B 双槽升级与确认式提交**：

   切换槽位前，`upgrade` 会用暂存的二进制执行离线 `check`，校验配置和规则文件。如果旧版二进制缺少 `check`，则用 `config show` 仅校验配置。

   ```sh
   /jffs/addons/qiankui/qiankui-merlin.sh upgrade /tmp/qiankui-new
   # 验证连通后在回滚倒计时内确认：
   /jffs/addons/qiankui/qiankui-merlin.sh commit
   # 若异常可立即手动回退：
   /jffs/addons/qiankui/qiankui-merlin.sh rollback
   ```
   如果没有在 `QK_COMMIT_SECS`（默认 300 秒）内执行 `commit`，会自动恢复之前的二进制。

## 6. 虚拟路由器故障注入演练

上真机前，可在任意 Linux 环境通过网络命名空间验证规则幂等性与 15 秒死人开关自动恢复：

```sh
sudo sh deploy/merlin/test-netns.sh
```

`test-gateway.sh` 用替身代替系统命令，检查端口列表、严格防护、看门狗与停止标记，不需要 root，也不需要 `iptables`：

```sh
sh deploy/merlin/test-gateway.sh
```
