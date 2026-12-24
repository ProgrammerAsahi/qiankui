# 发布流程

[English](../RELEASE.md) | **简体中文**

`qiankui` 客户端通过不可变 GitHub Releases 发布，附带 Minisign 签名的更新清单，并同步更新 Homebrew Tap。服务端 `qiankui-relay` 由 Azure 流水线独立部署（或在 Linux 服务器上按架构构建），不会混入客户端发布包。

## 发布产物

每个 `vX.Y.Z` 标签会产出以下文件：

- `qiankui-aarch64-apple-darwin`：供内置更新器直接下载的可执行文件。
- `qiankui-vX.Y.Z-aarch64-apple-darwin.tar.gz`：供 Homebrew 安装使用的压缩包。
- `qiankui-update.json`：stable 通道更新清单，包含目标平台、下载地址、文件字节数与 SHA-256。
- `qiankui-update.json.minisig`：上述更新清单的 Minisign 签名。
- `qiankui-router-x86_64-unknown-linux-musl` 与 `qiankui-router-aarch64-unknown-linux-musl`：面向路由器等小型设备的精简静态 Linux 二进制（见 [Linux 路由器二进制](#linux-路由器二进制)）。
- `SHA256SUMS`：供人工校验的哈希列表，包括路由器二进制。
- `SHA256SUMS.minisig`：`SHA256SUMS` 的 Minisign 签名，可信注释为 `qiankui checksums vX.Y.Z`。

具备自更新能力的客户端仅面向 `aarch64-apple-darwin`（Apple Silicon Mac）。验签公钥保存在 `packaging/qiankui-release.pub`，签名私钥严禁入库。

## Linux 路由器二进制

除 macOS 产物外，每次发布还会提供面向 Linux 路由器的客户端，为静态链接的 musl 二进制：

- `qiankui-router-x86_64-unknown-linux-musl`，在 `ubuntu-latest` 上构建。
- `qiankui-router-aarch64-unknown-linux-musl`，在 `ubuntu-24.04-arm` 上构建。

两者均通过以下命令构建：

```sh
cargo build --release --locked --no-default-features --features router --bin qiankui --target <target>
```

路由器构建与 macOS 客户端有三点不同：基于 musl 静态链接；不编译 `qiankui update`（没有自更新）；拒绝 `--insecure`。

路由器二进制会列入 `SHA256SUMS`，但**不会**进入已签名的 `qiankui-update.json`。该清单仍为 `schema_version: 1`，只包含 `aarch64-apple-darwin` 产物，因此现有 macOS 安装的自更新不受影响。更新路由器时，请从 Release 下载新的二进制、`SHA256SUMS` 与 `SHA256SUMS.minisig`。先验证列表的签名，再用列表校验二进制：

```sh
minisign -Vm SHA256SUMS -P RWRzr/9EReiccvli65/LnLty+pMB1iZoogAsPjkjIYhbKK6yOltUL+F+ &&
  sha256sum -c SHA256SUMS --ignore-missing
```

该公钥与 `packaging/qiankui-release.pub` 中的一致。请确认 `minisign` 输出的可信注释写的正是所下载的版本：`qiankui checksums vX.Y.Z`。不验证签名时，哈希只能说明下载完整，不能说明由谁发布。没有 `SHA256SUMS.minisig` 的 Release 早于这项签名。

路由器上没有 `minisign` 时，请先在电脑上校验，再把二进制复制到路由器。随后按[路由器指南](ROUTER.md#5-运维规则热重载与-ab-双槽安全升级)用 `qiankui-merlin.sh upgrade` 安装，或直接替换旧文件。

### 流水线

- `linux-router` 矩阵任务（每个目标一项）运行 `cargo test --no-default-features --features router --locked`，构建二进制，检查其为静态链接且报告的版本与标签一致，并将其作为工作流 artifact 上传。
- `macos-arm64` 任务 `needs` `linux-router` 任务。首次运行时，它会先把路由器二进制下载到 `dist/`，再生成并签署 `SHA256SUMS`；随后验证两份签名及其可信注释和全部哈希，最后将所有产物一次性发布为同一个不可变 Release。
- CI 另外会运行启用 `router` 特性的 clippy 与测试，以及 x86_64 与 ARM64 两种静态 musl 构建，体积都必须保持在 10 MiB 以下。其中的 `macos` 任务在 `macos-15` 上运行测试并构建客户端发布版。

## GitHub 环境配置

在仓库中配置名为 `release` 的 Environment，仅允许 `v*.*.*` 标签访问，并设置四项 Environment Secrets：

```text
MINISIGN_SECRET_KEY
MINISIGN_PASSWORD
HOMEBREW_TAP_DEPLOY_KEY
HOMEBREW_TAP_KEY_PASSWORD
```

前两项用于签署更新清单与 `SHA256SUMS`，后两项是仅对 `ProgrammerAsahi/homebrew-qiankui` 有写权限的部署密钥。签名私钥请离线加密备份，密码另存密码管理器。如需轮换公钥，切勿直接替换 `packaging/qiankui-release.pub`，应先由旧密钥签发过渡版本引入新公钥。

## 发布步骤

先把 `Cargo.toml` 中的 `version` 改为待发标签的版本，并一同提交 `Cargo.lock`：所有发布构建都使用 `--locked`，锁文件仍是旧版本时会失败。`cargo update --workspace` 只会修改 `qiankui` 自己的条目。确认 `main` 分支 `CI` 通过后，再推送带注释的标签：

```sh
git tag -a vX.Y.Z -m "qiankui vX.Y.Z"
git push origin vX.Y.Z
```

`Release Client` 工作流会自动校验版本号、运行测试、在 `macos-15` arm64 runner 上编译客户端（路由器二进制已由 `linux-router` 任务先行产出）、签署更新清单与 `SHA256SUMS` 并验证两份签名、先以草稿上传全部产物再发布为不可变 Release、等待 GitHub 证明校验通过，最后自动更新 Homebrew Tap 中的 `Formula/qiankui.rb`。如果后段步骤失败，重跑工作流时会下载并校验已发布的资产，不会覆盖既有产物。

## 用户更新方式

直接从 GitHub Releases 下载安装的客户端可执行：

```sh
qiankui update --check
qiankui update
```

更新器会先验证 Minisign 签名，再核对下载文件的长度、SHA-256 和 `--version` 输出，全部通过后原地原子替换二进制。

通过 Homebrew 安装的用户请继续由 Homebrew 升级：

```sh
brew upgrade ProgrammerAsahi/qiankui/qiankui
```
