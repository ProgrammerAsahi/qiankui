# Azure 部署指南

[English](../AZURE.md) | **简体中文**

本文介绍如何在 Azure Container Apps 上单区域或多区域部署 `qiankui-relay`。整体架构分为三层：共享资源归入 `qiankui-shared`，区域资源归入 `qiankui-<region>`，平台托管的负载均衡与公网 IP 归入区域独占的 `qiankui-infra-<region>`。中继镜像只构建一次，然后并行发布到全部已配置区域。

服务运行在 `Consumption` 工作负载配置上，对外开放原始 TCP `8443` 入口。镜像存放在 Azure Container Registry（ACR），Token 和 TLS 证书存放在 Key Vault，GitHub Actions 通过短期 OIDC 令牌登录，不创建长期客户端密码。

## 命名规范

以日本东部 `japaneast` 为例：

| 层级 | 资源 | 名称 |
|---|---|---|
| 共享 | Resource Group | `qiankui-shared` |
| 共享 | ACR | `qiankui<订阅哈希>` |
| 共享 | Key Vault | `qiankui-<订阅哈希>` |
| 共享 | 运行身份 | `qiankui-runtime` |
| 共享 | GitHub OIDC 身份 | `qiankui-github` |
| 区域 | Resource Group | `qiankui-japaneast` |
| 区域 | Virtual Network | `qiankui-vnet-japaneast` |
| 区域 | Infrastructure Subnet | `qiankui-snet-aca-japaneast` |
| 区域 | Container Apps Environment | `qiankui-japaneast` |
| 区域 | Container App | `app-japaneast` |
| 平台 | Managed Resource Group | `qiankui-infra-japaneast` |
| 平台 | Load Balancer / Public IP | Azure 自动创建的 `capp-svc-lb*` |

资源组之间不嵌套。`qiankui-infra-<region>` 由对应的 Container Apps Environment 独占管理，请勿手工修改其中资源。`NetworkWatcherRG` 属于 Azure 订阅级诊断资源，不在本项目 IaC 管理范围内。

ACR、Key Vault 与两个用户分配托管身份只创建一次；每个区域各自拥有独立的 VNet、子网、Container Apps Environment、Container App、负载均衡器与公网 IP，不可跨区复用。

### 外部可见的名称

任何解析中继地址或连接中继的人，都能看到 Container App 名称（即 FQDN 的第一段）以及 TLS 证书中的名称。因此默认值都是中性的，并可用 `bootstrap.sh` 的环境变量覆盖：

| 变量 | 默认值 | 用途 |
|---|---|---|
| `QIANKUI_AZURE_APP_PREFIX` | `app` | Container App `<前缀>-<region>` |
| `QIANKUI_AZURE_CA_CN` | `Private Root CA` | 私有 CA 的 CN |
| `QIANKUI_AZURE_LEAF_CN` | `<前缀>-<region>` | 服务端证书的 CN |

```sh
QIANKUI_AZURE_APP_PREFIX=web deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY
```

已有部署不受影响：

- 已经存在的应用（例如旧版本创建的 `qiankui-relay-<region>`），再次运行 `bootstrap.sh` 时会保留名称与 FQDN。若要改名，请先删除该 Container App，设置 `QIANKUI_AZURE_APP_PREFIX` 后运行 `bootstrap.sh`，再运行 `configure-client.sh`，因为 FQDN 会改变。如果设置了该变量，而区域内已有其他名称的应用，脚本会在改动该区域之前停止。
- Key Vault 中已有的 CA 始终会被复用。`QIANKUI_AZURE_CA_CN` 只在新建 CA 时生效，而新 CA 需要安装到每个客户端。
- 服务端证书每次运行都会重新签发，并使用当前的 CN。

其他脚本与部署工作流会在区域资源组中查找应用名称。资源组与其他资源的名称由 `--name` 决定，客户端看不到。

这些中继也会应答 HTTP/1.1，因为 `configure-client.sh` 配置的是旧版 `h1-connect` 传输。当所有客户端都改用 `h2-stream` 后，可在 `app.bicep` 的 `args` 中加入 `'--h2-only'` 并重新运行 `bootstrap.sh`，见[减少可被探测的特征](DEPLOYMENT.md#减少可被探测的特征)。

## 区域清单

所有区域定义在 [`deploy/azure/regions.json`](../../deploy/azure/regions.json) 中，初始配置包含日本东部 `japaneast`：

```json
{
  "schemaVersion": 1,
  "sharedLocation": "japaneast",
  "regions": [
    {
      "slug": "japaneast",
      "location": "japaneast",
      "networkAddressPrefix": "10.42.0.0/24",
      "infrastructureSubnetAddressPrefix": "10.42.0.0/27"
    }
  ]
}
```

首次初始化后请保持 `sharedLocation` 不变，它决定 ACR、Key Vault 与共享身份所在区域。新增区域时只需向 `regions` 追加条目，并分配不重叠的网段：

```json
{
  "slug": "eastus",
  "location": "eastus",
  "networkAddressPrefix": "10.43.0.0/24",
  "infrastructureSubnetAddressPrefix": "10.43.0.0/27"
}
```

例如欧洲区域可顺延使用 `10.44.0.0/24`。即使当前暂不互联，全局不重叠网段也能避免日后做 VNet peering 或私有控制面时冲突。

## 权限与安全边界

- `qiankui-runtime` 仅拥有共享 ACR 的 `AcrPull` 权限。
- `qiankui-runtime` 仅可读取 `relay-token` 以及各区域对应的 `tls-cert-<region>`、`tls-key-<region>`。
- `tls-ca-cert` 与 `tls-ca-key` 存于 Key Vault，CA 私钥不授权给任何 Container App。
- 每个区域均使用针对该区域 Azure FQDN 独立签发的服务端证书，不跨区混用。
- `qiankui-github` 对 ACR 仅有 `AcrPush` 权限，对各区域资源组仅有 `Container Apps Contributor` 权限。
- `qiankui-github` 无法管理 Key Vault、VNet、Managed Environment 或托管身份，也没有 Key Vault 数据面读取权限。
- GitHub `production` 环境只保存三个 Azure 标识型 Secret（Client/Tenant/Subscription ID），无客户端密码。
- 本地 Token 只写入权限为 `0600` 的配置文件，不进入 Git。

## 初始化部署

先登录 Azure 与 GitHub CLI：

```sh
az login
gh auth login
```

在仓库根目录执行初始化脚本：

```sh
deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY
```

脚本会依次创建共享层、构建一次中继镜像，并遍历区域清单完成部署：

1. 创建 `qiankui-shared`、ACR、Key Vault 与两个托管身份。
2. 生成（或复用）256 位随机 Token 与私有根 CA。
3. 为每个区域创建区域资源组、VNet、子网与 Container Apps Environment。
4. 将平台托管资源组固定命名为 `qiankui-infra-<region>`。
5. 按各区域 FQDN 签发独立服务端证书。
6. 部署开放外部 TCP `8443`、保持 1 个最小副本的 Container App。

如果后续只初始化新追加的单个区域：

```sh
deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY \
  --region eastus
```

随后将 OIDC 标识写入 GitHub `production` 环境：

```sh
deploy/azure/configure-github.sh \
  --github-repository OWNER/REPOSITORY
```

## 配置本地客户端

安装本地客户端并绑定到指定区域：

```sh
deploy/azure/configure-client.sh --region japaneast
```

该脚本会将 `qiankui` 安装到 `~/.cargo/bin`，从共享 Key Vault 获取私有 CA 证书与 Token，并将目标区域地址写入 `~/.config/qiankui/config.toml`。之后即可启动并测试：

```sh
qiankui
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

## 自动发布流程

每次向 `main` 分支推送代码后：

1. `CI` 工作流依次运行格式检查、Clippy、测试、release 构建、Shell 语法检查、区域清单校验与 Bicep 编译。
2. 只有 `CI` 通过后才会触发 `Deploy Azure`。
3. GitHub Actions 通过 OIDC 换取短期 Azure 访问凭证。
4. BuildKit 使用完整 Git Commit SHA 作为镜像标签构建一次并推送到共享 ACR。
5. 在串行化的生产发布并发组内，工作流先收敛到已通过全部必选检查的最新 `main` HEAD，构建一次镜像后按 `deploy/azure/regions.json` 顺序逐一更新各区域的 Container App（每次更新前复核 `main` HEAD，确保旧提交不会覆盖新提交）。
6. 所有区域的新 revision 均达到 `Healthy` 且 `Running`（或 `RunningAtMaxScale`）后才视为部署成功。

流水线不使用 `latest` 标签，也不读取中继 Token 或 TLS 私钥。

## TLS 与 Token 轮换

Container Apps 的 TCP ingress 原始透传字节流，由 `qiankui-relay` 自行终止 TLS。由于 Azure 禁止外部 TCP ingress 使用 `80` 和 `443`，公网端口固定为 `8443`。

当前方案由一枚共享私有 CA 为各区域的 Azure FQDN 分别签发证书。轮换全网 Token：

```sh
deploy/azure/rotate-token.sh
deploy/azure/configure-client.sh --region japaneast
```

仅用 Key Vault 中当前的 Token 重新同步并重启单个区域（不会再次轮换全局 Token，例如用于补救中途失败的区域）：

```sh
deploy/azure/rotate-token.sh --region japaneast
```

`deploy/azure/bootstrap.sh` 签发的区域服务端证书有效期为 **365 天**（共享私有 CA 有效期为 10 年）。`Deploy Azure` 只更换容器镜像，不会自动续签证书。在区域证书到期前，请在最新的 `main` 检出目录重跑 `bootstrap.sh`：

```sh
deploy/azure/bootstrap.sh --github-repository OWNER/REPOSITORY --region japaneast
```

重跑 `bootstrap.sh` 会复用现有共享 CA 与中继 Token、重新签发该区域的 365 天服务端证书、按当前本地代码重新构建并部署新中继镜像，同时将 `relay-token` 秘钥引用改回无版本 Key Vault URL（仍指向当前最新 Token，但不再固定为 `rotate-token.sh` 写入的特定版本号）；已信任该共享 CA 的客户端无需重新配置。

## 状态查看

```sh
az containerapp show \
  --resource-group qiankui-japaneast \
  --name app-japaneast \
  --output table

az containerapp revision list \
  --resource-group qiankui-japaneast \
  --name app-japaneast \
  --output table
```

## 成本说明

共享层主要产生 ACR Basic 费用与极少量 Key Vault 操作费；每增加一个区域，主要增加 1 个常驻最小副本、区域公网 IP、负载均衡器与出站流量费用。资源组本身不收费。建议在 Azure Cost Management 中设置预算和告警。
