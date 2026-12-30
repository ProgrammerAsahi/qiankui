# 部署指南

[English](../DEPLOYMENT.md) | **简体中文**

本文说明如何在常规 Linux 服务器上通过 systemd 部署 `qiankui-relay`，并配置本地 `qiankui` 客户端连接。推荐方案是在中继前放置 Caddy 作为公网 HTTPS 入口（第 4 节）；中继也可以自行终止 TLS（第 7 节）。如果使用 Azure Container Apps 多区域容器部署，请见 [Azure 部署指南](AZURE.md)。

## 1. 职责分工

| 所在环境 | 二进制 | 职责 | 长期监听端口 |
|---|---|---|---|
| 本地设备 | `qiankui` | 监听本地 SOCKS5，将 TCP 连接转发至中继 | 默认仅 `127.0.0.1:1080` |
| 远端服务器 | Caddy + `qiankui-relay --h2c`（推荐） | Caddy 终止公网 TLS 并提供普通网站；中继校验 Bearer Token、连接允许的目标地址 | Caddy 监听公网 TCP `443`；中继监听回环 `127.0.0.1:8443` |
| 远端服务器 | 使用 `--cert`/`--key` 的 `qiankui-relay` | 自行终止 TLS、校验 Bearer Token、连接允许的目标地址 | 公网 TCP `443` |
| 开发机 / CI | Cargo 与源码 | 构建、测试 | 无 |

使用 Azure Container Apps 时，由于平台限制外部 TCP ingress 不能使用 `80`/`443`，公网入口固定为 TCP `8443`，TLS 仍由容器内的 `qiankui-relay` 自行终止。

如果上传的是已构建好的 Linux 二进制，服务器上无需保留源码或 Rust 工具链。

## 2. 服务器前置条件

- 一台你拥有或获准运维的 Linux 主机。
- 一个解析到该服务器的域名（例如 `relay.example.com`）。
- 推荐方案：从发行版或 Caddy 官方仓库安装 Caddy；独立 TLS 模式：与域名匹配、由公信 CA 签发的 TLS 证书和私钥。
- 主机防火墙与云安全组已放行所选 TCP 入站端口。使用 Caddy 时还需放行 TCP `80`，以便 Caddy 完成证书签发并将 HTTP 跳转到 HTTPS。
- 一个高熵随机 Bearer Token（至少 16 字节，建议 32 字节随机十六进制串）。

## 3. 构建服务端二进制

macOS 编译出的二进制无法在 Linux 运行。请在与目标服务器同架构的 Linux 主机或 Linux CI 上构建：

```sh
git clone https://github.com/ProgrammerAsahi/qiankui.git
cd qiankui
cargo build --release --locked --no-default-features --bin qiankui-relay
```

安装二进制到系统目录：

```sh
sudo install -m 0755 target/release/qiankui-relay /usr/local/bin/qiankui-relay
```

如果在 CI 构建，仅需上传 `qiankui-relay`，安装前建议核对 SHA-256 摘要。

## 4. 推荐方案：Caddy 前置入口 + `qiankui-relay --h2c`

此方案中，Caddy 监听公网 `:443`，自动申请并续期证书，并提供一个普通的静态网站。只有发往某个精确秘密路径、带有 `Authorization` 头的 `POST` 请求会被反向代理给中继，且以不缓冲的 HTTP/2 明文（h2c）经回环地址转发。其余所有请求（包括对秘密路径的 `GET` 以及 `/<秘密路径>/anything`）都只会得到静态网站，因此不带凭据探测秘密路径，与探测任何不存在的路径看起来一样。如果中继拒绝了凭据，Caddy 也会把它的应答替换为同样的 404。Caddy 还会移除 `X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host` 与 `Via` 头，使中继看不到客户端身份和代理信息；并从所有响应中删去 `Server` 与 `Via` 头，访客看不出经过了代理。

涉及的文件：

- [`deploy/caddy/Caddyfile.example`](../../deploy/caddy/Caddyfile.example)，安装为 `/etc/caddy/Caddyfile`。
- [`deploy/caddy/qiankui-relay-h2c.service`](../../deploy/caddy/qiankui-relay-h2c.service)，安装为 `/etc/systemd/system/qiankui-relay.service`。

### 4.1 创建运行用户与凭据

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin qiankui
sudo install -d -m 0750 -o root -g qiankui /etc/qiankui
```

生成 Bearer Token 并写入凭据文件（格式与轮换见[第 6 节](#6-凭据与轮换)）：

```sh
TOKEN="$(openssl rand -hex 32)"
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/credentials.toml
sudo tee /etc/qiankui/credentials.toml >/dev/null <<EOT
[[credentials]]
id = "main"
token = "$TOKEN"
EOT
```

### 4.2 生成秘密路径

```sh
RELAY_PATH="/$(openssl rand -hex 16)"
echo "$RELAY_PATH"
sudo install -m 0600 -o root -g root /dev/null /etc/qiankui/relay.env
echo "QIANKUI_RELAY_PATH=$RELAY_PATH" | sudo tee /etc/qiankui/relay.env >/dev/null
```

服务单元从 `/etc/qiankui/relay.env` 读取 `QIANKUI_RELAY_PATH`。请在 `/etc/caddy/Caddyfile` 中 `@tunnel` 匹配器的 `path` 行使用同一个值。不要用 `--path` 传入秘密路径，因为本机任何用户都能读到进程的命令行；也可以用 `--path-file` 从文件读取。中继不会把路径写入日志，只记录它的来源。客户端把它填入中继条目的 `path` 字段（见[第 8 节](#8-运行本地客户端)）。请像 Token 一样把它当作秘密对待。

### 4.3 安装 Caddyfile、网站与服务单元

```sh
sudo install -d /var/www/qiankui-site
# 在 /var/www/qiankui-site 中放入真实的静态网站（至少一个 index.html）。

sudo install -m 0640 -o root -g caddy deploy/caddy/Caddyfile.example /etc/caddy/Caddyfile
sudo install -m 0644 deploy/caddy/qiankui-relay-h2c.service /etc/systemd/system/qiankui-relay.service
```

`/etc/caddy/Caddyfile` 写入了秘密路径，请只让 `root` 和 Caddy 的服务所属组可读（如发行版使用其他运行组，请相应调整 `-g caddy`）。在多用户主机上还需注意，Caddy 默认监听 `localhost:2019` 的管理 API 不带认证，本机用户可经 `/config/` 读取配置；可将 `admin` 改到受权限保护的 Unix 套接字（不要直接写 `admin off`，否则 `systemctl reload caddy` 会失效）。编辑 `/etc/caddy/Caddyfile`：将 `relay.example.com` 换成你的域名，将 `/replace-with-random-path` 换成生成的路径。如果中继使用了 `--auth-header`，请在 `@tunnel` 匹配器中用该请求头代替 `Authorization`。单元文件无需修改。Caddyfile 以 `flush_interval -1` 和 `transport http { versions h2c 2 }` 代理到 `127.0.0.1:8443`，因此隧道字节会被立即转发，并通过 h2c 传输。

然后启动两个服务：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now qiankui-relay caddy
sudo systemctl status qiankui-relay caddy
```

查看日志：`sudo journalctl -u qiankui-relay` 与 `sudo journalctl -u caddy`。

说明：

- `--h2c` 以明文 HTTP/2 传输凭据，因此**必须只绑定回环地址**。如果绑定到其他地址，中继启动时会打印警告。
- 中继监听非特权端口 `8443`，单元无需 `CAP_NET_BIND_SERVICE`，能力集为空。
- 单元设置了资源保护：`MemoryHigh=256M`、`MemoryMax=512M`、`TasksMax=256`，并以 `StartLimitIntervalSec=60`、`StartLimitBurst=5` 限制重启频率。
- `--ports 80,443` 限制中继允许连接的目标端口，请保持最小集合。
- `--dns-upstream` 指定为客户端 DNS 查询服务的解析器，见[客户端的 DNS 查询](#客户端的-dns-查询)。
- 前置 Caddy 后，证书续期由 Caddy 负责，中继无需重新加载任何内容。

### 4.4 第三方客户端（VLESS over WebSocket）

中继可以另开一个监听，经同一个 Caddy 和域名，服务使用 VLESS over WebSocket 的手机与桌面应用。不传 `--compat-ws-listen` 时该功能完全关闭。这个监听使用明文 HTTP/1.1，因此中继只接受回环地址。

本机用 Xray-core v26.12.22 和 `export-vless` 导出的参数做了 TCP 冒烟测试：直连回环 WebSocket 和经 Caddy v2.11.9 的 WSS 两条路径均通过。实际使用前，请在自己的应用里验证链接导入和日常连接。

它需要一个秘密路径和一个客户端 UUID。两者只能从文件或环境变量读取，不能从命令行传入：

| 秘密 | 文件 | 环境变量 |
|---|---|---|
| 请求路径 | `--compat-ws-path-file` | `QIANKUI_COMPAT_WS_PATH` |
| 客户端 UUID | `--compat-ws-uuid-file` | `QIANKUI_COMPAT_WS_UUID` |

同时给出时文件优先。路径必须以 `/` 开头，只能包含字母、数字、`/`、`_`、`.`、`~` 和 `-`，并且不能与原生路径相同。

```sh
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/compat-path
sudo install -m 0600 -o qiankui -g qiankui /dev/null /etc/qiankui/compat-uuid
printf '/%s\n' "$(openssl rand -hex 16)" | sudo tee /etc/qiankui/compat-path >/dev/null
cat /proc/sys/kernel/random/uuid | sudo tee /etc/qiankui/compat-uuid >/dev/null
```

环境变量只放一个 UUID，对应名为 `default` 的客户端。UUID 文件可以只放一个 UUID，也可以每台设备一条，便于单独吊销：

```toml
[[clients]]
id = "phone"
uuid = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

[[clients]]
id = "tablet"
uuid = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
```

用 `sudo systemctl edit qiankui-relay` 加上监听：

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/qiankui-relay --h2c --listen 127.0.0.1:8443 --credentials-file /etc/qiankui/credentials.toml --ports 80,443,587,993,5223,5228 --compat-ws-listen 127.0.0.1:8444 --compat-ws-path-file /etc/qiankui/compat-path --compat-ws-uuid-file /etc/qiankui/compat-uuid
```

然后取消 `/etc/caddy/Caddyfile` 中 `@compat` 匹配器与 `handle @compat` 段的注释（其中 `stream_close_delay 5m` 为重载时的平滑关闭延迟，避免重载 Caddy 立即切断活动 WebSocket 连接），把 `/replace-with-compat-path` 换成 `/etc/qiankui/compat-path` 的内容，再让两个服务生效：

```sh
sudo systemctl daemon-reload
sudo systemctl restart qiankui-relay
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
```

中继日志会记录 `Compat listener on 127.0.0.1:8444`、秘密的来源和客户端 id，但不会记录路径或 UUID。这两项秘密只在启动时读取，SIGHUP 不会重新加载，修改后需重启中继。

**目标端口。** `--ports` 同时作用于两个监听。默认值 `80,443` 够网页浏览用，但让应用代理手机全部流量时通常还要放行其他端口，例如邮件的 `587`、`993`，推送通知的 `5223`、`5228`。流若 300 秒没有任何数据就会被关闭，WebSocket Ping 不会重置这个计时，因此心跳间隔超过 5 分钟的推送长连接会周期性重连。

**导入客户端。** `export-vless` 为每个客户端打印一行 `vless://` URI。它完全离线运行，需要中继的公网域名（不能是 IP 地址）：

```sh
sudo qiankui-relay export-vless --host relay.example.com \
  --compat-ws-path-file /etc/qiankui/compat-path \
  --compat-ws-uuid-file /etc/qiankui/compat-uuid
```

`--id <客户端 id>` 只导出一个客户端，`--port` 修改端口（默认 443），`--fingerprint none` 让应用自行决定 TLS 指纹（默认 `chrome`）。**URI 里包含上述两项秘密。** 要用手机扫码时，把单条 URI 通过管道交给 `qrencode -t ansiutf8`，不要粘贴到聊天软件或网页里。

应用里请关闭多路复用（Mux）、XTLS flow 和 WebSocket 早期数据（`?ed=`），中继都不支持。可用的是 TCP 和 DNS（UDP 53 端口，由 `--dns-upstream` 指定的解析器应答）；其他 UDP（包括 QUIC）会被拒绝。确切行为见[协议规范](PROTOCOL.md#6-兼容监听vless-over-websocket)。

## 5. 在 VPS 上启用 BBR

BBR 拥塞控制通常能改善长距离隧道的吞吐和延迟。在中继主机上配合 `fq` 队列启用：

```sh
sudo tee /etc/sysctl.d/90-qiankui-bbr.conf >/dev/null <<'EOT'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOT
sudo sysctl --system
```

验证：

```sh
sysctl net.ipv4.tcp_congestion_control
```

输出应为 `net.ipv4.tcp_congestion_control = bbr`。否则请确认内核支持 BBR（`sysctl net.ipv4.tcp_available_congestion_control`；未列出时运行 `sudo modprobe tcp_bbr`）。部分基于容器的 VPS 套餐不允许修改这些设置。

## 6. 凭据与轮换

`qiankui-relay` 有两种方式接受 Bearer Token：

- `--token`（或 `QIANKUI_TOKEN`）定义一个名为 `default` 的单一凭据。它与 `--credentials-file` 互斥；设置了 `--credentials-file` 时，`QIANKUI_TOKEN` 会被忽略并给出警告。
- `--credentials-file /etc/qiankui/credentials.toml` 加载任意多个具名凭据：

```toml
[[credentials]]
id = "main"
token = "replace-with-a-long-random-token"

[[credentials]]
id = "laptop"
token = "replace-with-another-long-random-token"
```

每个 `id` 为 1 到 64 字节的字母、数字、`.`、`_` 或 `-`，`id` 与 Token 都不得重复。文件只应由服务用户读取：权限设为 `0600`，并将所有者设为 `qiankui` 用户（`chown qiankui:qiankui`）。如果文件对组或其他用户可访问，中继会打印警告。Token 不会写入日志，中继只记录已加载的凭据 id。

凭据只在启动时读取，**不会**随 SIGHUP 重新加载（只有 TLS 证书会，见第 7 节），因此每次修改凭据都需要重启。要在不中断客户端的情况下轮换 Token：

1. 追加一个新的 `[[credentials]]` 条目，使用新的 `id` 和新生成的 Token。
2. `sudo systemctl restart qiankui-relay`。此时新旧 Token 都被接受。
3. 将各客户端切换到新 Token 并重启。
4. 所有客户端迁移完毕后，从文件中删除旧条目。
5. 再次 `sudo systemctl restart qiankui-relay`。只有新 Token 有效。

重启会中断现有隧道，客户端会在下一次请求时自动重连。

## 7. 独立 TLS 模式与证书热重载

如果不使用 Caddy，`qiankui-relay` 可以通过内置单元 [`deploy/qiankui-relay.service`](../../deploy/qiankui-relay.service) 自行终止 TLS。它使用 `--cert` 与 `--key` 监听 TCP `443`（因此需要 `CAP_NET_BIND_SERVICE`），并从 `/etc/qiankui/qiankui.env` 读取单个 Token。也可以按第 6 节的说明，改用 `--credentials-file` 取代 `EnvironmentFile` 和 Token。

按第 4.1 节创建运行用户和 `/etc/qiankui`，然后将证书链与私钥放置于：

```text
/etc/qiankui/cert.pem
/etc/qiankui/key.pem
```

收紧权限，仅允许 `root` 和 `qiankui` 组读取：

```sh
sudo chown root:qiankui /etc/qiankui/cert.pem /etc/qiankui/key.pem
sudo chmod 0640 /etc/qiankui/cert.pem /etc/qiankui/key.pem
```

生成随机 Token 并创建 `/etc/qiankui/qiankui.env`：

```sh
openssl rand -hex 32
```

```text
QIANKUI_TOKEN=<填入生成的随机Token>
```

```sh
sudo chown root:qiankui /etc/qiankui/qiankui.env
sudo chmod 0640 /etc/qiankui/qiankui.env
```

安装并启动单元：

```sh
sudo install -m 0644 deploy/qiankui-relay.service /etc/systemd/system/qiankui-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now qiankui-relay
sudo systemctl status qiankui-relay
```

查看运行日志：

```sh
sudo journalctl -u qiankui-relay
```

示例单元默认监听 TCP `443`，仅允许目标端口 `80` 和 `443`。若改用 `8443` 等非特权端口，可删去单元文件中两行 `CAP_NET_BIND_SERVICE` 配置。

### 客户端的 DNS 查询

配置了 `[dns]` 的客户端（例如路由器）会通过隧道，以带认证的 DNS 流发送 DNS 查询。中继把它们转发给一个解析器，默认为 `1.1.1.1:53`。该解析器能看到域名和中继的地址，但看不到客户端的地址。要改用其他解析器，请在 `ExecStart` 中加上 `--dns-upstream`，值为 IP 地址加端口，然后重启中继；本节与第 4 节的单元都适用：

```text
--dns-upstream 9.9.9.9:53
```

该选项不影响 TCP 连接：TCP 目标的域名由中继主机的系统解析器解析。

### 减少可被探测的特征

独立 TLS 中继会为旧版 `h1-connect` 传输应答 HTTP/1.1 请求，返回 `400`、`401` 等状态码。对单元做以下两处修改，可以让主动探测得到更少的信息：

- 所有客户端都使用 `transport = "h2-stream"` 时，在 `ExecStart` 中加上 `--h2-only`。中继在 TLS 握手中就只提供 `h2`，未协商 `h2` 的连接会被直接关闭，不作任何应答。使用 `h1-connect` 的客户端将无法连接，包括用 `--relay` 或 `config init` 配置的客户端。
- 在 `/etc/qiankui/qiankui.env` 中加入 `QIANKUI_RELAY_PATH=/<随机路径>`，不使用公开的默认值 `/qiankui/v2`，并在客户端设置相同的 `path`。

第 4 节的 Caddy 方案两者都不需要：探测由 Caddy 应答，而 `--h2c` 从不使用 HTTP/1.1。

### 不停机重新加载证书

ACME 客户端续期证书后，原地重新加载：

```sh
sudo systemctl reload qiankui-relay
```

单元的 `ExecReload` 会发送 `SIGHUP`。中继重新读取 `--cert` 与 `--key` 路径，构建新的 TLS 1.3 配置（ALPN 为 `h2` 与 `http/1.1`，使用 `--h2-only` 时只有 `h2`；禁用 0-RTT），并原子替换。新的握手使用新证书，现有连接和隧道不受影响，继续运行。

如果文件缺失、写入不完整，或私钥与证书不匹配，中继会向 stderr 输出错误，并继续使用之前的证书。为避免读到写了一半的文件，请先把续期后的证书和私钥写到同目录的临时文件，再用 `mv` 移入位置，然后重新加载。例如在 certbot 或 acme.sh 的 deploy hook 中：

```sh
install -m 0640 -o root -g qiankui "$NEW_CERT" /etc/qiankui/cert.pem.new
install -m 0640 -o root -g qiankui "$NEW_KEY" /etc/qiankui/key.pem.new
mv /etc/qiankui/key.pem.new /etc/qiankui/key.pem
mv /etc/qiankui/cert.pem.new /etc/qiankui/cert.pem
systemctl reload qiankui-relay
```

在 `--h2c` 模式下没有需要重新加载的证书，因为证书由 Caddy 管理，`SIGHUP` 只会被记录日志并忽略。

## 8. 运行本地客户端

在本地源码目录构建（或直接安装发布版二进制）：

```sh
cargo build --release --locked --bin qiankui
```

针对独立 TLS 中继快速测试时，可通过环境变量直接启动：

```sh
export QIANKUI_TOKEN='<与服务端一致的Token>'
./target/release/qiankui \
  --listen 127.0.0.1:1080 \
  --relay https://relay.example.com
```

在应用中配置 SOCKS5 代理 `127.0.0.1:1080`。命令行测试推荐使用 `socks5h://`，使域名交由远端中继解析：

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

也可以一次性初始化配置文件，之后直接运行 `qiankui`：

```sh
qiankui config init --relay https://relay.example.com
qiankui config show
qiankui
```

### 多中继配置

对于 Caddy 方案，或需要使用多个中继做故障切换时，请编写包含 `[[relays]]`、`[[groups]]` 和 `[[inbounds]]` 的结构化 `config.toml`：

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
members = ["tokyo", "singapore"]   # 按优先级排列
on_failure = "reject"

[[inbounds]]
name = "local"
kind = "socks5"
listen = "127.0.0.1:1080"
group = "asia"
```

字段说明：

- `transport = "h2-stream"` 选择 v2 多路复用传输；默认的 `h1-connect` 是旧版传输。`path` 即第 4.2 节的秘密路径，默认值为 `/qiankui/v2`。它与 `auth_header`、`max_connections`（默认 2）、`max_concurrent_streams`（默认 32）、`initial_stream_window`、`initial_connection_window` 一样，只能用于 `h2-stream`。
- 一个中继条目能承载的连接数是 `max_connections` × `max_concurrent_streams`。用满后，新连接会改走组内下一个成员，用满的中继不会被当作故障；只有所有成员都满时，连接才会被拒绝。
- `initial_stream_window`（65535 字节到 16 MiB）是读取方较慢时，客户端为单条流缓冲的上限；它也把单个下载的速度限制在每个往返约一个窗口。`initial_connection_window` 是整条 HTTP/2 连接的上限，必须不小于 `max_concurrent_streams` × `initial_stream_window`；省略时会按需自动提高到该值。默认值为 256 KiB 与 8 MiB，路由器版为 64 KiB 与 2 MiB。
- `[limits] max_inbound_connections`（默认 256，最大 16384）限制每个入站同时打开的连接数。超出的连接会被关闭，事件日志会报告关闭了多少，最多每分钟一条。
- `schema_version` 为 `1`。版本高于客户端所支持的配置会报错。
- 可以用 `token_file = "/path/to/token"` 取代内联的 `token`，避免把密钥写进配置。每个中继都需要 `name`、`endpoint`，以及 `token` 与 `token_file` 二选一（且仅选一个）。
- `members` 按优先级顺序列出中继；失败的成员会被熔断器跳过。`on_failure = "reject"` 表示没有可用成员时直接让请求失败（默认值）。
- 省略 `[[groups]]` 时，所有中继组成一个默认分组。省略 `[[inbounds]]` 且只有一个分组时，会按顶层 `listen`（默认 `127.0.0.1:1080`）创建默认的 SOCKS5 入站；存在多个分组时必须配置 `[[inbounds]]`。
- `[[relays]]` 配置不能与顶层的 `relay`、`token`、`ca`、`insecure`、`connect_timeout_ms` 同时出现，请在各 `[[relays]]` 条目内设置它们。

## 9. 客户端可观测性

客户端可以输出状态快照，便于监控，也方便诊断没有 Shell 历史的路由器：

```sh
qiankui --status-file /tmp/qiankui-status.toml run
```

设置环境变量 `QIANKUI_STATUS_FILE` 效果相同。运行期间，客户端每 5 秒原子地（临时文件加重命名）重写一次该 TOML 文件。在路由器上请把文件放在 `/tmp`，以避免闪存磨损。文件内容包括：

- 进程 id、版本号和运行时长；
- 当前活动连接数；
- 各分组成员的健康状态和熔断器打开次数；
- 已配置的入站；
- 最近 128 条事件。

不会记录 Token 和目标主机名。正常退出时，会写入最后一份快照并标记为已停止。未配置状态文件时，不会写入任何内容。

用以下命令打印可读的摘要：

```sh
qiankui status --status-file /tmp/qiankui-status.toml
```

或设置 `QIANKUI_STATUS_FILE` 后直接运行 `qiankui status`。

## 10. 上线前核对清单

- 中继**未**启用 `--allow-private`。
- Token 不少于 16 字节（建议 32 字节随机值），不进入 Git、Shell 历史或进程命令行参数。
- 凭据文件权限为 `0600`、所有者为服务用户，轮换完成后已删除旧凭据。
- 使用 Caddy 时，`--h2c` 只绑定回环地址，且 Caddyfile 与 `/etc/qiankui/relay.env` 中的秘密路径完全一致。
- 如果启用了第三方客户端：兼容路径与 UUID 文件权限为 `0600`，导出的 `vless://` URI 没有留在聊天记录、工单或 Shell 历史里。
- 独立 TLS 模式：如果没有客户端使用 `h1-connect`，已启用 `--h2-only`。
- 本地 SOCKS5 仅监听回环地址（`127.0.0.1`），在网关上则只能从局域网访问；它没有认证。
- 服务端证书与域名匹配，客户端未启用 `--insecure`。
- 中继未开放匿名代理，`--ports` 保持最小白名单集合。
- 云安全组与主机防火墙仅放行必要端口。
- 独立 TLS 模式：证书续期会触发 `systemctl reload qiankui-relay`，且续期后的文件以原子方式移入位置。
- 中继主机已启用 BBR。
- 部署行为符合服务器所在地法律法规、云厂商条款与网络授权要求。
