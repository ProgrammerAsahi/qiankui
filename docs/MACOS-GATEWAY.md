# macOS LAN Gateway Guide

**English** | [简体中文](zh-CN/MACOS-GATEWAY.md)

An always-on Mac, such as a Mac mini, can serve the relays to the whole LAN. The router keeps doing NAT and Wi-Fi with hardware acceleration, and nothing on it has to change. This is the fallback for routers that lose too much throughput with the setup in the [Router guide](ROUTER.md).

## 1. What It Does

```text
LAN device --SOCKS5--> Mac :1080  -> group "auto" (failover between relays)
LAN device --SOCKS5--> Mac :1081  -> group "us"   (fixed region, never falls back)
LAN device --DNS-----> Mac        -> domestic resolvers, or the relay for everything else
LAN device ----------> router     -> internet (everything that is not configured)
```

| | Linux router | macOS |
| --- | --- | --- |
| SOCKS5 ports for several regions | yes | yes |
| Split DNS | yes | yes |
| Transparent interception (`redirect`, `tproxy`) | yes | **no** |
| Automatic return to a direct connection | yes, in the kernel | **no** |

Two consequences matter in practice:

- **Transparent interception is Linux-only.** On macOS, `qiankui` refuses to start with a `redirect` or `tproxy` inbound. Making the Mac the default gateway of a device does not proxy its traffic either. Each device or application has to be told to use SOCKS5.
- **There is no dead man's switch.** While the Mac is off, applications that use its SOCKS5 ports have no connection, and devices that use its DNS server cannot resolve names. All other devices are unaffected.

`qiankui` proxies TCP only. UDP traffic such as QUIC, calls, and games does not go through it.

## 2. Prepare the Mac

1. Give the Mac a fixed address with a DHCP reservation on the router. This guide uses `192.168.50.2` for the Mac and `192.168.50.1` for the router.
2. Prevent sleep, and start again after a power failure:
   ```sh
   sudo pmset -a sleep 0 autorestart 1
   ```
   With FileVault, the service only starts after somebody has unlocked the disk.
3. If the macOS firewall is on, allow incoming connections once the binary is installed (section 3):
   ```sh
   sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/qiankui
   sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /usr/local/bin/qiankui
   ```

> **Keep the ports inside the LAN.** SOCKS5 has no authentication, so every device that reaches the Mac can use the relays. Never forward these ports on the router. If the LAN has IPv6, note that `0.0.0.0` listens on IPv4 only.

## 3. Install

The service uses these paths:

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/qiankui` | Binary |
| `/usr/local/etc/qiankui/config.toml` | Configuration, next to token and CA files |
| `/usr/local/etc/qiankui/rules/` | Lists of direct domains and networks |
| `/usr/local/var/log/qiankui/` | Standard output and errors |
| `/usr/local/var/run/qiankui/status.toml` | Status snapshot |
| `/Library/LaunchDaemons/com.qiankui.client.plist` | LaunchDaemon |

1. Copy [`deploy/examples/mac-gateway.toml`](../deploy/examples/mac-gateway.toml) to `config.toml` and set your relays and the address of your router.
2. Create the configuration directory with the token and CA files that `config.toml` names:
   ```sh
   sudo install -d -m 700 /usr/local/etc/qiankui
   sudo install -m 600 jp-vps.token jp-azure.token us-vps.token azure-ca.pem /usr/local/etc/qiankui/
   ```
3. Build the rule files. `update-rules.sh` accepts dnsmasq or plain domain lists, and APNIC or plain IPv4 lists:
   ```sh
   sudo sh deploy/merlin/update-rules.sh \
     --rules-dir /usr/local/etc/qiankui/rules \
     --domains-url https://lists.example.com/domestic-domains.conf \
     --cidrs-url https://ftp.apnic.net/stats/apnic/delegated-apnic-latest
   ```
   To do without split routing, remove the `[routing]` section instead. Both SOCKS5 ports then send everything through the relays, and DNS everything except local names.
4. Install and start the service:
   ```sh
   sudo deploy/macos/qiankui-macos.sh install --binary "$(command -v qiankui)" --config config.toml
   ```

`install` copies the binary, so run it again after an update with Homebrew or `qiankui update`. It checks the binary and the whole configuration before it loads the service, and it never replaces an existing `config.toml` that differs.

The service runs as root, which also lets it use port 53 (section 5).

## 4. Connect Devices with SOCKS5

Pick the exit by port: `192.168.50.2:1080` for automatic failover, `192.168.50.2:1081` for the fixed region. Test from another computer:

```sh
curl --proxy socks5h://192.168.50.2:1080 https://example.com
```

- **Computers**: set a SOCKS5 proxy in the system settings or in single applications. Prefer the mode that resolves names through the proxy (`socks5h`, "proxy DNS when using SOCKS v5").
- **Phones and tablets**: the Wi-Fi settings usually offer only an HTTP proxy, which `qiankui` does not provide. Use an application that supports SOCKS5 servers.
- **TVs and consoles**: most cannot use SOCKS5. They need the transparent setup on a Linux host.

With a `[routing]` section, listed domestic destinations are connected to directly from the Mac on **both** ports, including the fixed-region one.

## 5. Split DNS

The DNS server sends names from the domestic list to `domestic_upstreams`, local names to `local_upstream`, and everything else through the encrypted tunnel. That is the tunnel of `[dns] relay_group`, unless a `domain` rule assigns the name to another group with an `h2-stream` relay. If the relays are down, those other names fail; they never leak to another resolver.

DNS only answers names and does not move any traffic: a device that uses the Mac for DNS but not for SOCKS5 still connects directly. Applications that use `socks5h` do not need this server at all.

Devices always ask port 53, and neither DHCP nor their settings can name another port. Choose one:

- **Serve port 53 on the Mac (recommended).** Change `config.toml`, then run `sudo deploy/macos/qiankui-macos.sh restart`:
  ```toml
  [dns]
  listen = "192.168.50.2:53"
  ```
  Enter `192.168.50.2` as DNS server on single devices, or in the DHCP settings of the router for all of them. Port 53 must be free, so turn off Internet Sharing.
- **Keep `0.0.0.0:5354`** and let a resolver that supports custom ports forward to it, such as dnsmasq with `server=192.168.50.2#5354`. That resolver must have no other upstream, or names leak. It must also answer local names by itself: if it is the `local_upstream`, unknown local names would go in circles.

Test it directly:

```sh
dig @192.168.50.2 -p 5354 example.com   # or -p 53
```

> Using the Mac as DNS server for all devices makes the whole LAN depend on it. A secondary DNS server is not a clean fallback, because many devices use both at any time, which leaks names. Start with single devices.

## 6. Operation

```sh
sudo deploy/macos/qiankui-macos.sh check --probe-relays  # validate config.toml, test the relays
sudo deploy/macos/qiankui-macos.sh status     # launchd job, relays, and recent events
sudo deploy/macos/qiankui-macos.sh reload     # load changed rule files, keep connections
sudo deploy/macos/qiankui-macos.sh restart    # apply changes to config.toml
sudo deploy/macos/qiankui-macos.sh stop       # until the next start or reboot
sudo deploy/macos/qiankui-macos.sh uninstall  # keeps the binary, configuration, and logs
```

- `restart` checks `config.toml` and its rule files offline before it stops the running client. Misspelled fields are treated as errors and cause `install`, `start`, and `restart` to refuse the configuration; run `check` separately to inspect warnings and full details. [Router guide](ROUTER.md#check-the-configuration-first)
- After a change of the lists, run `update-rules.sh` as in section 3 and then `reload`. Files that are broken or shrank by more than half are refused, and the client keeps the rules in use; `status` shows the result.
- launchd starts the client again 10 seconds after a crash or a failed start, for example when the LAN address is not available yet at boot.
- If the client does not stay up, read `/usr/local/var/log/qiankui/stderr.log`.
