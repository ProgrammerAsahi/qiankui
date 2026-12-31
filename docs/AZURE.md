# Azure Deployment Guide

**English** | [简体中文](zh-CN/AZURE.md)

This guide describes how to deploy `qiankui-relay` on Azure Container Apps across one or more regions. The infrastructure is organized into three layers: shared resources in `qiankui-shared`, regional resources in `qiankui-<region>`, and platform-managed networking resources in `qiankui-infra-<region>`. The relay image is built once and rolled out to every configured region.

Container Apps run on the `Consumption` workload profile with external raw TCP ingress on port `8443`. Images live in Azure Container Registry (ACR), the bearer token and TLS certificates live in Azure Key Vault, and GitHub Actions authenticates via short-lived OIDC tokens with no stored client secrets.

## Naming Scheme

Using `japaneast` as an example:

| Scope | Resource | Name |
|---|---|---|
| Shared | Resource Group | `qiankui-shared` |
| Shared | ACR | `qiankui<subscription-hash>` |
| Shared | Key Vault | `qiankui-<subscription-hash>` |
| Shared | Runtime Identity | `qiankui-runtime` |
| Shared | GitHub OIDC Identity | `qiankui-github` |
| Regional | Resource Group | `qiankui-japaneast` |
| Regional | Virtual Network | `qiankui-vnet-japaneast` |
| Regional | Infrastructure Subnet | `qiankui-snet-aca-japaneast` |
| Regional | Container Apps Environment | `qiankui-japaneast` |
| Regional | Container App | `app-japaneast` |
| Platform | Managed Resource Group | `qiankui-infra-japaneast` |
| Platform | Load Balancer / Public IP | Azure-managed `capp-svc-lb*` |

Resource groups are not nested. `qiankui-infra-<region>` is owned exclusively by its Container Apps Environment—do not edit resources inside it manually. `NetworkWatcherRG` is a subscription-level Azure diagnostic resource group outside Qiankui's IaC scope.

ACR, Key Vault, and both user-assigned identities are provisioned once. Every region gets its own VNet, subnet, Container Apps Environment, Container App, load balancer, and public IP.

### Names visible from the outside

Anybody who resolves a relay's address or connects to it can see the Container App name, which is the first label of the FQDN, and the names in the TLS certificates. The defaults are therefore neutral, and environment variables of `bootstrap.sh` override them:

| Variable | Default | Used for |
|---|---|---|
| `QIANKUI_AZURE_APP_PREFIX` | `app` | Container App `<prefix>-<region>` |
| `QIANKUI_AZURE_CA_CN` | `Private Root CA` | CN of the private CA |
| `QIANKUI_AZURE_LEAF_CN` | `<prefix>-<region>` | CN of the server certificates |

```sh
QIANKUI_AZURE_APP_PREFIX=web deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY
```

Existing deployments keep working:

- An app that already exists, such as `qiankui-relay-<region>` from earlier versions, keeps its name and FQDN when you run `bootstrap.sh` again. To rename it, delete the Container App, run `bootstrap.sh` with `QIANKUI_AZURE_APP_PREFIX` set, and then run `configure-client.sh`, because the FQDN changes. With the variable set and an app of another name in place, the script stops before it changes that region.
- The CA in Key Vault is always reused. `QIANKUI_AZURE_CA_CN` applies only when a new CA is created, and a new CA has to be installed on every client.
- Server certificates are issued anew on every run and then use the current CN.

The other scripts and the deployment workflow look the app name up in the regional resource group. The names of resource groups and of the other resources come from `--name` and are not visible to clients.

The relays also answer HTTP/1.1, because `configure-client.sh` sets up the legacy `h1-connect` transport. When all your clients use `h2-stream`, add `'--h2-only'` to `args` in `app.bicep` and run `bootstrap.sh` again; see [reducing what probes can see](DEPLOYMENT.md#reducing-what-probes-can-see).

## Region Manifest

Configured regions live in [`deploy/azure/regions.json`](../deploy/azure/regions.json). The initial configuration contains `japaneast`:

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

Keep `sharedLocation` fixed after initial bootstrap—it determines where ACR, Key Vault, and the shared managed identities reside. To add another region, append an entry to `regions` with a non-overlapping CIDR block:

```json
{
  "slug": "eastus",
  "location": "eastus",
  "networkAddressPrefix": "10.43.0.0/24",
  "infrastructureSubnetAddressPrefix": "10.43.0.0/27"
}
```

For example, a European region can use `10.44.0.0/24`. Keeping address spaces globally disjoint avoids conflicts if you later enable VNet peering or private control planes.

## Security Boundaries

- `qiankui-runtime` has `AcrPull` on the shared ACR.
- `qiankui-runtime` can read only `relay-token` and per-region `tls-cert-<region>` / `tls-key-<region>` secrets.
- `tls-ca-cert` and `tls-ca-key` are stored in Key Vault; the CA private key is never granted to Container Apps.
- Each region uses a dedicated leaf certificate signed for that region's Azure FQDN.
- `qiankui-github` has `AcrPush` on ACR and `Container Apps Contributor` on each regional resource group.
- `qiankui-github` cannot manage Key Vault, VNets, Managed Environments, or identities, and has no Key Vault data-plane access.
- The GitHub `production` environment stores only three Azure identifier secrets (client/tenant/subscription IDs)—no client secret.
- Local client tokens are written only to mode-`0600` config files and are never committed to Git.

## Bootstrap

Sign in to Azure and GitHub CLI:

```sh
az login
gh auth login
```

Run the bootstrap script from the repository root:

```sh
deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY
```

The script provisions the shared layer, builds the relay image once, and deploys every entry in `regions.json`:

1. Creates `qiankui-shared`, ACR, Key Vault, and both managed identities.
2. Generates (or reuses) a 256-bit random bearer token and a private root CA.
3. Creates each regional resource group, VNet, subnet, and Container Apps Environment.
4. Pins the platform-managed resource group name to `qiankui-infra-<region>`.
5. Issues a per-region server certificate for that region's FQDN.
6. Deploys the Container App with external TCP `8443` ingress and 1 minimum replica.

To bootstrap only a newly added region:

```sh
deploy/azure/bootstrap.sh \
  --github-repository OWNER/REPOSITORY \
  --region eastus
```

Then register the OIDC identifiers in the GitHub `production` environment:

```sh
deploy/azure/configure-github.sh \
  --github-repository OWNER/REPOSITORY
```

## Client Setup

Install the local client and point it at a deployed region:

```sh
deploy/azure/configure-client.sh --region japaneast
```

This installs `qiankui` into `~/.cargo/bin`, fetches the private CA certificate and relay token from the shared Key Vault, and writes `~/.config/qiankui/config.toml`. Then start and test the client:

```sh
qiankui
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

## Continuous Deployment

On every push to `main`:

1. The `CI` workflow runs formatting, Clippy, tests, release builds, shell syntax checks, region manifest validation, and Bicep compilation.
2. Only a successful `CI` run triggers `Deploy Azure`.
3. GitHub Actions exchanges an OIDC token for short-lived Azure credentials.
4. BuildKit builds the relay image once, tagged with the full Git commit SHA, and pushes it to ACR.
5. Inside a serialized production rollout group, the workflow resolves the latest verified `main` HEAD, builds the image once, and updates every regional Container App from `deploy/azure/regions.json` sequentially (re-checking `main` HEAD before each update so a superseded commit never overwrites a newer one).
6. Every region must report `Healthy` and `Running` (or `RunningAtMaxScale`) for the workflow to succeed.

The pipeline never deploys a mutable `latest` tag and never reads the relay token or TLS private keys.

## TLS and Token Rotation

Container Apps TCP ingress passes raw bytes directly to `qiankui-relay`, which terminates TLS itself. Because Azure blocks ports `80` and `443` on external TCP ingress, the public port is fixed at `8443`.

The initial setup uses a single shared private CA to issue regional certificates for each Azure FQDN. To rotate the bearer token across all regions:

```sh
deploy/azure/rotate-token.sh
deploy/azure/configure-client.sh --region japaneast
```

To re-sync and restart only one region using the current Key Vault token (without rotating the global token, for example to recover a region after a partial rotation):

```sh
deploy/azure/rotate-token.sh --region japaneast
```

Regional server certificates issued by `deploy/azure/bootstrap.sh` are valid for **365 days** (while the shared private CA is valid for 10 years). `Deploy Azure` only replaces the container image and does not renew certificates. Before a regional certificate expires, re-run `bootstrap.sh` from an up-to-date `main` checkout:

```sh
deploy/azure/bootstrap.sh --github-repository OWNER/REPOSITORY --region japaneast
```

Re-running `bootstrap.sh` reuses the existing shared CA and relay token, issues a fresh 365-day certificate for that region, rebuilds and deploys a new relay image from your current checkout, and resets the app's `relay-token` reference back to the unversioned Key Vault secret URL (still resolving to the current active token, rather than the version-pinned reference written by `rotate-token.sh`). Clients that already trust the shared CA need no reconfiguration.

## Inspection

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

## Cost Notes

The shared layer incurs ACR Basic charges and minimal Key Vault operations. Each additional region adds one always-on Container App minimum replica, a regional public IP, load balancer charges, and outbound bandwidth. Resource groups themselves are free. Set budgets and alerts in Azure Cost Management.
