# macOS 局域网网关指南

[English](../MACOS-GATEWAY.md) | **简体中文**

一台常开的 Mac（例如 Mac mini）可以把中继提供给整个局域网使用。路由器继续负责 NAT 与 Wi-Fi，硬件加速不受影响，路由器上也无需任何改动。如果按[路由器指南](ROUTER.md)部署后宽带掉速过多，可以改用这个方案。

## 1. 能做什么

```text
局域网设备 --SOCKS5--> Mac :1080  -> auto 组（多中继自动故障转移）
局域网设备 --SOCKS5--> Mac :1081  -> us 组（固定地区，绝不换区）
局域网设备 --DNS-----> Mac        -> 国内解析器；其余域名走中继
局域网设备 ----------> 路由器     -> 互联网（所有未配置代理的流量）
```

| | Linux 路由器 | macOS |
| --- | --- | --- |
| 多地区 SOCKS5 端口 | 支持 | 支持 |
| 分流 DNS | 支持 | 支持 |
| 透明拦截（`redirect`、`tproxy`） | 支持 | **不支持** |
| 故障时自动恢复直连 | 支持，由内核保证 | **不支持** |

实际使用中有两点需要注意：

- **透明拦截仅限 Linux。** 在 macOS 上，只要配置了 `redirect` 或 `tproxy` 入站，`qiankui` 就会拒绝启动。把设备的默认网关改成这台 Mac，也不会让流量走代理。每台设备或每个应用都要单独设置 SOCKS5。
- **没有死人开关。** Mac 关机期间，使用其 SOCKS5 端口的应用无法联网，使用其 DNS 的设备无法解析域名。其他设备不受影响。

`qiankui` 只代理 TCP。QUIC、语音通话、游戏等 UDP 流量不会经过它。

## 2. 准备 Mac

1. 在路由器上为 Mac 设置 DHCP 地址保留，使其地址固定。本文以 `192.168.50.2` 表示 Mac，以 `192.168.50.1` 表示路由器。
2. 禁止睡眠，并在断电恢复后自动开机：
   ```sh
   sudo pmset -a sleep 0 autorestart 1
   ```
   启用了 FileVault 时，要等有人解锁磁盘后服务才会启动。
3. 如果开启了 macOS 防火墙，请在装好二进制（第 3 节）后允许传入连接：
   ```sh
   sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/qiankui
   sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /usr/local/bin/qiankui
   ```

> **端口只能留在局域网内。** SOCKS5 没有认证，凡是能连到这台 Mac 的设备都能使用中继。切勿在路由器上转发这些端口。如果局域网有 IPv6，请注意 `0.0.0.0` 只监听 IPv4。

## 3. 安装

服务使用以下路径：

| 路径 | 用途 |
| --- | --- |
| `/usr/local/bin/qiankui` | 二进制 |
| `/usr/local/etc/qiankui/config.toml` | 配置文件，Token 与 CA 文件放在同一目录 |
| `/usr/local/etc/qiankui/rules/` | 直连域名与网段列表 |
| `/usr/local/var/log/qiankui/` | 标准输出与错误日志 |
| `/usr/local/var/run/qiankui/status.toml` | 状态快照 |
| `/Library/LaunchDaemons/com.qiankui.client.plist` | LaunchDaemon |

1. 将 [`deploy/examples/mac-gateway.toml`](../../deploy/examples/mac-gateway.toml) 复制为 `config.toml`，填入自己的中继与路由器地址。
2. 创建配置目录，并放入 `config.toml` 中引用的 Token 与 CA 文件：
   ```sh
   sudo install -d -m 700 /usr/local/etc/qiankui
   sudo install -m 600 jp-vps.token jp-azure.token us-vps.token azure-ca.pem /usr/local/etc/qiankui/
   ```
3. 生成规则文件。`update-rules.sh` 接受 dnsmasq 格式或纯文本的域名列表，以及 APNIC 格式或纯文本的 IPv4 列表：
   ```sh
   sudo sh deploy/merlin/update-rules.sh \
     --rules-dir /usr/local/etc/qiankui/rules \
     --domains-url https://lists.example.com/domestic-domains.conf \
     --cidrs-url https://ftp.apnic.net/stats/apnic/delegated-apnic-latest
   ```
   如果不需要分流，可改为删除 `[routing]` 一节。此时两个 SOCKS5 端口的流量全部走中继，DNS 也只有本地域名不走中继。
4. 安装并启动服务：
   ```sh
   sudo deploy/macos/qiankui-macos.sh install --binary "$(command -v qiankui)" --config config.toml
   ```

`install` 会复制一份二进制，因此用 Homebrew 或 `qiankui update` 更新后需要再执行一次。它会先检查二进制与整份配置，通过后才加载服务；已有的 `config.toml` 若内容不同，绝不会被覆盖。

服务以 root 身份运行，因此也可以使用 53 端口（见第 5 节）。

## 4. 设备通过 SOCKS5 接入

用端口选择出口：`192.168.50.2:1080` 为自动故障转移，`192.168.50.2:1081` 为固定地区。可在另一台电脑上测试：

```sh
curl --proxy socks5h://192.168.50.2:1080 https://example.com
```

- **电脑**：在系统设置或单个应用中设置 SOCKS5 代理。尽量选择由代理解析域名的方式（`socks5h`，或“使用 SOCKS v5 时代理 DNS 查询”）。
- **手机与平板**：Wi-Fi 设置里通常只能填 HTTP 代理，而 `qiankui` 不提供 HTTP 代理。请使用支持 SOCKS5 服务器的应用。
- **电视与游戏机**：大多无法使用 SOCKS5，需要在 Linux 主机上部署透明网关。

配置了 `[routing]` 后，**两个**端口（包括固定地区端口）访问列表内的国内目标时，都会由 Mac 直接连接。

## 5. 分流 DNS

DNS 服务把国内列表中的域名发给 `domestic_upstreams`，把本地域名发给 `local_upstream`，其余全部经加密隧道解析。所用的隧道属于 `[dns] relay_group`；如果有 `domain` 规则把域名指向另一个含 `h2-stream` 中继的组，则使用该组的隧道。中继不可用时，这部分域名会解析失败，绝不会泄露给其他解析器。

DNS 只负责解析，不承载流量：设备若只用这台 Mac 做 DNS 而没有设置 SOCKS5，连接仍然是直连。使用 `socks5h` 的应用则完全不需要这个 DNS 服务。

设备总是向 53 端口查询，DHCP 与设备设置都无法指定其他端口。请二选一：

- **让 Mac 监听 53 端口（推荐）。** 修改 `config.toml`，然后执行 `sudo deploy/macos/qiankui-macos.sh restart`：
  ```toml
  [dns]
  listen = "192.168.50.2:53"
  ```
  在单台设备上把 DNS 服务器填为 `192.168.50.2`，或在路由器的 DHCP 设置中对所有设备生效。53 端口必须空闲，因此请关闭“互联网共享”。
- **保留 `0.0.0.0:5354`**，由支持自定义端口的解析器转发过来，例如在 dnsmasq 中设置 `server=192.168.50.2#5354`。该解析器不能再有其他上游，否则域名会泄露；它还必须自行应答本地域名：如果它同时是 `local_upstream`，未知的本地域名会来回循环。

直接测试：

```sh
dig @192.168.50.2 -p 5354 example.com   # 或 -p 53
```

> 让所有设备都用这台 Mac 做 DNS，意味着整个局域网都依赖它。备用 DNS 并不是可靠的退路：许多设备会随时混用两个服务器，导致域名泄露。建议先从单台设备开始。

## 6. 日常运维

```sh
sudo deploy/macos/qiankui-macos.sh check --probe-relays  # 校验 config.toml 并实测中继
sudo deploy/macos/qiankui-macos.sh status     # launchd 任务、中继状态与近期事件
sudo deploy/macos/qiankui-macos.sh reload     # 加载更新后的规则文件，不断开连接
sudo deploy/macos/qiankui-macos.sh restart    # 使 config.toml 的改动生效
sudo deploy/macos/qiankui-macos.sh stop       # 停止，直到下次 start 或重启 Mac
sudo deploy/macos/qiankui-macos.sh uninstall  # 保留二进制、配置与日志
```

- `restart` 会在停止现有客户端之前离线检查 `config.toml` 及其规则文件。拼写错误的字段会被判为错误，导致 `install`、`start` 与 `restart` 直接拒绝配置；可单独执行 `check` 查看警告与完整校验详情。[路由器指南](ROUTER.md#先检查配置)
- 需要更新列表时，按第 3 节运行 `update-rules.sh`，再执行 `reload`。文件损坏或条目减少超过一半时会被拒绝，客户端继续使用当前规则；结果可在 `status` 中查看。
- 客户端崩溃或启动失败后，launchd 会在 10 秒后重新启动它，例如开机时局域网地址尚未就绪的情况。
- 如果客户端无法持续运行，请查看 `/usr/local/var/log/qiankui/stderr.log`。
