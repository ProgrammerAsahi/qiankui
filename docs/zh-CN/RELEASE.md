# 发布流程

[English](../RELEASE.md) | **简体中文**

`qiankui` 客户端通过不可变 GitHub Releases 发布，附带 Minisign 签名的更新清单，并同步更新 Homebrew Tap。服务端 `qiankui-relay` 由 Azure 流水线独立部署（或在 Linux 服务器上按架构构建），不会混入客户端发布包。

## 发布产物

每个 `vX.Y.Z` 标签会产出以下文件：

- `qiankui-aarch64-apple-darwin`：供内置更新器直接下载的可执行文件。
- `qiankui-vX.Y.Z-aarch64-apple-darwin.tar.gz`：供 Homebrew 安装使用的压缩包。
- `qiankui-update.json`：stable 通道更新清单，包含目标平台、下载地址、文件字节数与 SHA-256。
- `qiankui-update.json.minisig`：上述更新清单的 Minisign 签名。
- `SHA256SUMS`：供人工校验的哈希列表。

当前版本仅发布 `aarch64-apple-darwin`（Apple Silicon Mac）。验签公钥保存在 `packaging/qiankui-release.pub`，签名私钥严禁入库。

## GitHub 环境配置

在仓库中配置名为 `release` 的 Environment，仅允许 `v*.*.*` 标签访问，并设置四项 Environment Secrets：

```text
MINISIGN_SECRET_KEY
MINISIGN_PASSWORD
HOMEBREW_TAP_DEPLOY_KEY
HOMEBREW_TAP_KEY_PASSWORD
```

前两项用于签署更新清单，后两项是仅对 `ProgrammerAsahi/homebrew-qiankui` 有写权限的部署密钥。签名私钥请离线加密备份，密码另存密码管理器。如需轮换公钥，切勿直接替换 `packaging/qiankui-release.pub`，应先由旧密钥签发过渡版本引入新公钥。

## 发布步骤

先确认 `Cargo.toml` 中的版本号与待发标签一致且 `main` 分支 `CI` 已通过，再推送带注释的标签：

```sh
git tag -a v0.1.0 -m "qiankui v0.1.0"
git push origin v0.1.0
```

`Release Client` 工作流会自动校验版本号、运行测试、在 `macos-14` arm64 runner 上编译、签署更新清单、先以草稿上传全部产物再发布为不可变 Release、等待 GitHub 证明校验通过，最后自动更新 Homebrew Tap 中的 `Formula/qiankui.rb`。如果后段步骤失败，重跑工作流时会下载并校验已发布的资产，不会覆盖既有产物。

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
