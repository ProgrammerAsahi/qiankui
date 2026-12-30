# Qiankui (潜逵)

[English](README.md) | **简体中文**

> 潜逵傍通，殊途同归。

潜逵（Qiankui）是一个用 Rust 编写的小型、模块化、自托管私有网络中继与透明网关。既支持桌面端 SOCKS5 使用，也支持在 Linux 路由器上以单二进制运行透明代理（`REDIRECT` / `TPROXY`），基于标准 TLS 1.3 通过 HTTP/2 多路复用（`h2-stream`）或兼容版 HTTP/1.1 `CONNECT` 转发 TCP 流与加密 DNS 查询（`cmd=DNS`）。

核心特性：
- **可插拔传输、绝不自造密码**：`h2-stream` 全双工多路复用承载（推荐前置真实 Caddy HTTPS 门面于 443 端口，也支持独立 TLS 静默回落），同时保留 `h1-connect` 兼容。
- **多节点分组与熔断容灾**：按组隔离的健康状态机、同会话故障去重，以及固定国家出口的严格失败隔离（绝不跨区串流）。
- **路由器透明网关就绪**：精简静态 `musl` 路由器构建（`< 10 MiB`）、低内存 CIDR/域名分流引擎、TLS SNI / HTTP Host 嗅探、严格不泄露防污染分流 DNS、`SIGHUP` 热重载，以及华硕梅林 15 秒死人开关内核级不失联脚本（详见 [路由器指南](docs/zh-CN/ROUTER.md)）。
- **扎实的安全边界**：多具名凭据常量时间校验、强制禁用 TLS 0-RTT、分层并发准入上限，以及默认防私网/SSRF 出口策略。

## 架构

```text
本地应用或局域网设备
  | SOCKS5，或由 Linux 路由器透明拦截
  v
qiankui                         运行在电脑或路由器
  | TLS 1.3：h2-stream（HTTP/2 多路复用）或 h1-connect（HTTP/1.1 CONNECT）
  v
qiankui-relay                   运行在 Azure Container Apps 或自有服务器
  | TCP
  v
目标服务
```

客户端只需 `qiankui`，服务器只需 `qiankui-relay`。两个二进制程序在运行时均不依赖 Cargo 或 Rust 工具链。

客户端有两种用法：

- **桌面 SOCKS5 代理**：为需要走代理的应用配置 `127.0.0.1:1080`，未配置的应用继续走默认网络。
- **Linux 路由器透明网关**：拦截局域网设备的 TCP 连接与 DNS 查询，按地址和域名分流，国内目标保持直连，其余走中继。详见[路由器指南](docs/zh-CN/ROUTER.md)。

SOCKS5 监听同样可以使用按地址和域名分流。

## 安装

Apple Silicon Mac 可用 Homebrew 安装预编译客户端：

```sh
brew install ProgrammerAsahi/qiankui/qiankui
```

[GitHub Releases](https://github.com/ProgrammerAsahi/qiankui/releases) 提供以下预编译客户端：

| 文件 | 平台 |
| --- | --- |
| `qiankui-aarch64-apple-darwin` | Apple Silicon Mac |
| `qiankui-router-x86_64-unknown-linux-musl` | x86_64 Linux 路由器与主机，静态链接 |
| `qiankui-router-aarch64-unknown-linux-musl` | ARM64 Linux 路由器与主机，静态链接 |

路由器二进制没有自更新，下载后请先[校验](docs/zh-CN/RELEASE.md#linux-路由器二进制)。发布产物不包含服务端二进制。

检查更新：

```sh
qiankui update --check
```

直接从 GitHub 下载安装的客户端可以自更新：

```sh
qiankui update
```

通过 Homebrew 安装的版本仍由 Homebrew 管理。检测到新版本时，客户端会提示执行：

```sh
brew upgrade ProgrammerAsahi/qiankui/qiankui
```

更新清单使用 Minisign 签名。客户端会依次校验清单签名、文件大小、SHA-256 摘要以及新二进制自报的版本号，全部通过后才原子替换当前可执行文件。完整发布流程见 [发布指南](docs/zh-CN/RELEASE.md)。

## 快速开始

### 使用内置 Azure 部署

如果已通过仓库自带的 Azure 基础设施完成部署，且当前 Azure 账号具备读取对应 Key Vault 的权限，可以用脚本一步完成本地配置：

```sh
az login
deploy/azure/configure-client.sh --region japaneast
```

脚本会自动发现对应区域的 Container App 地址，从 Key Vault 拉取私有 CA 证书和中继 Token，并写入 `~/.config/qiankui/config.toml`（全程不会在终端打印 Token）。当前脚本会从源码编译安装客户端，因此需要本机具备 Git 和锁定版本的 Rust 工具链。

启动本地代理：

```sh
qiankui
```

在另一个终端测试连通性：

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

尽量使用 `socks5h://`，这样目标域名解析会由远端中继完成，而不是在本地解析。

### 使用任意自建中继

先执行一次初始化配置。如果不传 `--token`，程序会优先读取 `--token-stdin`（如已指定）或环境变量 `QIANKUI_TOKEN`，均未提供时在隐藏输入模式下提示填写（`--token` 不能与 `--token-stdin` 同用）：

```sh
qiankui config init \
  --relay https://relay.example.com:8443
```

如果中继使用的是私有 CA 签发的证书：

```sh
qiankui config init \
  --relay https://relay.example.com:8443 \
  --ca ~/.config/qiankui/relay-ca.pem
```

初始化完成后，日常启动只需运行：

```sh
qiankui
```

查看当前配置（自动隐藏 Token）及配置文件路径：

```sh
qiankui config show
qiankui config path
```

校验配置及其引用的全部文件，并可选择实测各中继：

```sh
qiankui check
qiankui check --probe-relays
```

该命令还会报告拼写错误的字段（正常启动时会被忽略）。发现任何问题时以非零状态退出，绝不输出 Token；脚本可使用 `--json` 输出。

默认配置文件路径为 `~/.config/qiankui/config.toml`，程序会自动将目录权限设为 `0700`、文件权限设为 `0600`。可通过 `--config` 或 `QIANKUI_CONFIG` 指定其他路径；命令行参数和 `QIANKUI_TOKEN` 可临时覆盖配置项，不会改写文件。

## 客户端选项

```text
run                    启动配置中的监听（默认子命令）
config init            创建本地配置文件
  --token-stdin        从标准输入读取 Token（不能与 --token 同用）
  --force              覆盖已有的配置文件
config show            查看配置（自动脱敏 Token）
config path            打印配置文件路径
check                  校验配置及其规则文件
  --probe-relays       同时连接每个中继并验证 Token
  --timeout-secs <n>   每个探测的时限（配合 --probe-relays 生效），
                       自动限制在 1 到 60 秒，默认 5
  --json               以 JSON 输出报告
status                 读取状态文件，显示运行中客户端的状态
                       （未配置、文件不存在或不可读时返回失败）
update                 验证并安装更新的签名客户端版本
update --check         仅检查更新，不下载安装
-c, --config <toml>    指定其他配置文件路径，也可用 QIANKUI_CONFIG
--status-file <path>   run 写入、status 读取的状态文件，
                       也可用 QIANKUI_STATUS_FILE；默认不写
--listen <host:port>   SOCKS5 监听地址，默认 127.0.0.1:1080
--relay <https-url>    中继服务地址
--token <secret>       Bearer Token（优先使用配置文件或 QIANKUI_TOKEN）
--ca <pem>             私有 CA 或自签名证书路径
--insecure             关闭 TLS 证书校验（仅限本地临时调试），
                       路由器版会拒绝该选项
--connect-timeout <ms> 连接超时时间，默认 10000 毫秒
--group <name>         只为该中继组启动一个 SOCKS5 监听
```

## 本地端到端测试

生成临时开发证书：

```sh
make dev-cert
```

启动本地中继：

```sh
export QIANKUI_TOKEN='change-this-token-at-least-16-bytes'
cargo run --bin qiankui-relay -- \
  --listen 127.0.0.1:8443 \
  --cert var/dev-cert.pem \
  --key var/dev-key.pem \
  --ports 80,443
```

在另一个终端启动客户端：

```sh
export QIANKUI_TOKEN='change-this-token-at-least-16-bytes'
cargo run --bin qiankui -- \
  --listen 127.0.0.1:1080 \
  --relay https://127.0.0.1:8443 \
  --ca var/dev-cert.pem
```

验证完整链路：

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

`--insecure` 仅用于短时本地联调，请勿用于常规运行。

## 部署

潜逵不绑定特定云厂商。仓库提供两种中继部署方式：

- 常规 Linux 服务器 + Caddy 门面（`--h2c`）或独立 TLS systemd 服务：[部署指南](docs/zh-CN/DEPLOYMENT.md)
- 多区域 Azure Container Apps（共享 ACR、Key Vault、托管身份与 GitHub OIDC）：[Azure 部署指南](docs/zh-CN/AZURE.md)

两种把客户端用作局域网网关的方式：

- Linux / 华硕梅林路由器透明代理、分流 DNS 与内核不失联方案：[路由器指南](docs/zh-CN/ROUTER.md)
- 用常开的 Mac 作局域网网关，提供多地区 SOCKS5 与分流 DNS：[macOS 网关指南](docs/zh-CN/MACOS-GATEWAY.md)

以及参考资料：

- 带注释的客户端配置示例（路由器、Mac 网关、桌面端）：[`deploy/examples`](deploy/examples)
- `v2` 线上协议规范（`h2-stream`、`cmd=TCP/DNS/PING`）：[协议规范](docs/zh-CN/PROTOCOL.md)

Azure 架构只构建一次中继镜像，再分发至所有已配置区域。共享资源位于 `qiankui-shared`，区域资源按 `qiankui-<region>` 与 `qiankui-infra-<region>` 命名。

服务端选项：

```text
--listen <host:port>   监听地址，默认 0.0.0.0:8443
--cert <pem>           TLS 证书 PEM 路径，未使用 --h2c 时必填
--key <pem>            TLS 私钥 PEM 路径，未使用 --h2c 时必填
--h2c                  明文 HTTP/2，供本机的 TLS 反向代理（如 Caddy）使用，
                       不能与 --cert、--key 同用
--h2-only              拒绝 HTTP/1.1，h1-connect 客户端因此无法连接
--path <path>          h2-stream 客户端的请求路径，默认 /qiankui/v2，
                       不能与 --path-file 同用
--path-file <path>     存放秘密请求路径的文件，也可用 QIANKUI_RELAY_PATH
--auth-header <name>   h2-stream 客户端携带 Token 的请求头，
                       默认 authorization
--token <secret>       单个 Bearer Token，也可用 QIANKUI_TOKEN
--credentials-file <toml>
                       任意多个具名 Token，用来代替 --token
--dns-upstream <ip:port>
                       为客户端 DNS 查询服务的解析器，默认 1.1.1.1:53
--ports <list>         允许访问的目标端口，默认 80,443
--allow-private        允许访问私网、回环和保留地址（默认禁止）
--connect-timeout <ms> 出站连接超时时间，允许范围 1 到 300000 毫秒，默认 10000
```

如需启用可选的 VLESS over WebSocket 兼容监听（`--compat-ws-*`）与离线 `export-vless` 子命令，见[部署指南第 4.4 节](docs/zh-CN/DEPLOYMENT.md#44-第三方客户端vless-over-websocket)。

## 安全边界

中继始终强制校验 Token。默认仅允许访问 `80` 和 `443` 端口，并拒绝所有私网、回环、链路本地及保留地址，避免误暴露的中继沦为匿名开放代理或内网探测跳板。

潜逵不记录目标域名，运行日志仅输出启停状态和运维所需的错误信息。

请仅在你拥有或获得明确授权的系统与网络中部署中继，不要架设匿名开放中继，并遵守所在地法律法规与服务商条款。

## 构建与测试

开发构建需要 Rust 1.97.0：

```sh
make check
make test
make release
```

构建产物位于：

```text
target/release/qiankui
target/release/qiankui-relay
```

服务端二进制需在与目标一致的操作系统和 CPU 架构上构建（或交叉编译）；macOS 产物无法直接运行在 Linux 服务器上。

## 名称由来

项目名 **潜逵（Qiankui）** 出自郭璞《江赋》“潜逵傍通”，意指潜藏于下、四通八达的隐秘通道。

## 路线图

- **已完成（`v0.2` / `v0.3` 核心能力）**：
  - 分层并发上限、强类型目标、多凭据零停机轮换、结构化错误语义、独立 Bootstrap 解析器与按组隔离熔断故障转移。
  - HTTP/2 多路复用承载（`h2-stream`）、专用加密 `cmd=DNS` / `cmd=PING` 流、Caddy `h2c` 门面模板、`SIGHUP` 证书与规则热重载、`qiankui status` 观测，以及 `x86_64`/`aarch64` 静态 `musl` CI 与发布流程。
  - Linux 路由器透明代理（`REDIRECT`/`TPROXY`）、低内存 CIDR/域名分流引擎、TLS SNI / HTTP Host 嗅探、严格不泄露防污染分流 DNS、独立 OS 线程自检心跳与华硕梅林不失联脚本包。
- **待办备选（`v0.4+`）**：
  - 在不自造密码学的前提下，引入原生数据报传输（HTTP/3 / MASQUE）与通用 UDP 代理（用于海外游戏、实时语音/通话等场景）。
  - 可选 WebSocket / CDN 承载与流首流量填充。
  - 桌面图形客户端与更丰富的多节点编排。

## 许可证

采用 [Apache License 2.0](LICENSE) 开源许可。
