# 部署指南

[English](../DEPLOYMENT.md) | **简体中文**

本文说明如何在常规 Linux 服务器上通过 systemd 部署 `qiankui-relay`，并配置本地 `qiankui` 客户端连接。如果使用 Azure Container Apps 多区域容器部署，请见 [Azure 部署指南](AZURE.md)。

## 1. 职责分工

| 所在环境 | 二进制 | 职责 | 长期监听端口 |
|---|---|---|---|
| 本地设备 | `qiankui` | 监听本地 SOCKS5，将 TCP 连接转发至中继 | 默认仅 `127.0.0.1:1080` |
| 远端服务器 | `qiankui-relay` | 终止 TLS、校验 Bearer Token、连接允许的目标地址 | 推荐公网 TCP `443` |
| 开发机 / CI | Cargo 与源码 | 构建、测试 | 无 |

使用 Azure Container Apps 时，由于平台限制外部 TCP ingress 不能使用 `80`/`443`，公网入口固定为 TCP `8443`，TLS 仍由容器内的 `qiankui-relay` 自行终止。

如果上传的是已构建好的 Linux 二进制，服务器上无需保留源码或 Rust 工具链。

## 2. 服务器前置条件

- 一台你拥有或获准运维的 Linux 主机。
- 一个解析到该服务器的域名（例如 `relay.example.com`）。
- 与域名匹配、由公信 CA 签发的 TLS 证书和私钥。
- 主机防火墙与云安全组已放行所选 TCP 入站端口。
- 一个高熵随机 Bearer Token（至少 16 字节，建议 32 字节随机十六进制串）。

证书续期后需要重启 `qiankui-relay` 才会加载新证书，建议将 `systemctl restart qiankui-relay` 接入 ACME 客户端的 deploy hook。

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

## 4. 创建运行用户与凭据文件

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin qiankui
sudo install -d -m 0750 -o root -g qiankui /etc/qiankui
```

将证书与私钥放置于：

```text
/etc/qiankui/cert.pem
/etc/qiankui/key.pem
```

收紧权限，仅允许 `root` 和 `qiankui` 组读取：

```sh
sudo chown root:qiankui /etc/qiankui/cert.pem /etc/qiankui/key.pem
sudo chmod 0640 /etc/qiankui/cert.pem /etc/qiankui/key.pem
```

生成随机 Token：

```sh
openssl rand -hex 32
```

创建 `/etc/qiankui/qiankui.env`：

```text
QIANKUI_TOKEN=<填入生成的随机Token>
```

限制环境文件权限：

```sh
sudo chown root:qiankui /etc/qiankui/qiankui.env
sudo chmod 0640 /etc/qiankui/qiankui.env
```

## 5. 启用 systemd 服务

仓库内置了加固单元文件 [`deploy/qiankui-relay.service`](../../deploy/qiankui-relay.service)：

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

## 6. 运行本地客户端

在本地源码目录构建（或直接安装发布版二进制）：

```sh
cargo build --release --locked --bin qiankui
```

通过环境变量临时启动：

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

## 7. 上线前核对清单

- 中继**未**启用 `--allow-private`。
- Token 不少于 16 字节（建议 32 字节随机值），不进入 Git、Shell 历史或进程命令行参数。
- 本地 SOCKS5 仅监听回环地址（`127.0.0.1`）。
- 服务端证书与域名匹配，客户端未启用 `--insecure`。
- 中继未开放匿名代理，`--ports` 保持最小白名单集合。
- 云安全组与主机防火墙仅放行必要端口。
- 已验证证书自动续期后能触发 `qiankui-relay` 重启。
- 部署行为符合服务器所在地法律法规、云厂商条款与网络授权要求。
