# xudao

<img align="right" src="assets/logo.svg" width="96" height="96" alt="xudao logo">

English | [简体中文](README.zh-CN.md)

xudao, means tunnel (隧道 in Chinese), is a transparent proxy for Linux and Android written in Rust. It supports
native TOML and [a subset of mihomo YAML](docs/config.md#5-mihomo-yaml-frontend).

**Early development.** Linux supports HTTP and SOCKS5 listeners, transparent TCP
and UDP, fake-IP DNS, rule-based routing and optional eBPF. Outbounds include
Shadowsocks, Trojan, VLESS, VMess AEAD, Hysteria2 and TUIC v5.

The [Android app](docs/android-app.md) requires **Android 14 (API 34) or later**.
The native Compose client uses `VpnService` without root or an additional
kernel version requirement. CI runs traffic smoke and instrumentation tests
only on the API 34 x86_64 emulator. Broader emulator coverage, physical devices,
arm64 execution, 16 KB page loading, battery use and throughput still need validation.

[Install](INSTALL.md) · [Choose a configuration](#choose-a-configuration) · [Migrate from mihomo](#migrate-from-mihomo-and-enable-ebpf) · [Build and run](docs/cli.md) · [Features and limits](docs/features.md)

## Linux downloads

For Linux 6.18+, download the [latest stable release](https://github.com/sukanka/xudao/releases/latest)
(`vX.Y.Z`). To test changes on `master`, choose a `nightly-` prerelease from
[all releases](https://github.com/sukanka/xudao/releases). Nightly prereleases
are published only after the trusted Linux network-namespace verification job
succeeds.

- [Arch Linux](docs/packaging-linux.md#install-upgrade-roll-back-and-remove) · `.pkg.tar.zst` · `x86_64`, `aarch64`
- [Debian](docs/packaging-linux.md#install-upgrade-and-remove) · `.deb` · `amd64`, `arm64`
- [Fedora](docs/packaging-linux.md#install-upgrade-and-remove-1) · `.rpm` · `x86_64`, `aarch64`
- Tarballs · `xudao-linux-amd64.tar.gz` and `xudao-linux-arm64.tar.gz`

Download `SHA256SUMS` from the same release. Run `sha256sum --check --ignore-missing SHA256SUMS`
in the download directory and confirm your file passes before installing.

## Choose a configuration

| Goal                                   | Start here                                                                                                                                                 |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Try HTTP or SOCKS5 on `127.0.0.1:7890` | [Minimal TOML](examples/minimal.toml) — `DIRECT`, no transparent capture                                                                                   |
| Look up native settings                | [Full annotated TOML](examples/full.toml) · [Configuration reference](docs/config.md)                                                                      |
| Use an existing mihomo profile         | [Minimal YAML](examples/minimal.yaml) · [Supported subset](docs/config.md#5-mihomo-yaml-frontend) · [Include YAML from TOML](#prepare-your-mihomo-profile) |
| Capture Linux traffic                  | [Hybrid TUN](examples/tun.toml) · [Explicit TPROXY](examples/tproxy.toml) · [Requirements](docs/linux-capture.md)                                          |

The full reference also listens only on loopback and routes via `DIRECT`.
Optional sections, including those needing external data, are commented out.
Copy only what you need into a private `.toml` file. From the repository root,
check the reference or replace the path with your edited file:

```sh
xudao check --offline --strict -f examples/full.toml
```

Using a package? [Find the examples and check the service config](INSTALL.md#prepare-the-service-configuration).

## Migrate from mihomo and enable eBPF

### Prepare your mihomo profile

- Back up your mihomo profile and any existing xudao configuration and state.
  Use a verified package with the embedded eBPF object.
- Copy your YAML to `/etc/xudao/mihomo.yaml`. Keep both config files private and
  readable by `xudao`, for example with owner `xudao` and mode `0600`.
- Check that `xudao` can read your providers and that you have a working proxy node.
  For relative paths, the service reads file providers from `/etc/xudao` and caches
  HTTP providers under `/var/lib/xudao`. It cannot read your home directory.
- You can place trusted `GeoIP.dat` and `GeoSite.dat` in `/etc/xudao`. For [automatic downloads](docs/config.md#automatic-acquisition-on-linux),
  set `geodata-mode: true`, `geodata-loader: standard` and `geox-url` in your mihomo YAML file.
  If retries need a proxy in rule mode, put `DOMAIN,geo.example.org,Proxy` before broader rules and `MATCH`.
  Use the actual download host and an existing proxy group that works without Geo data.

The [packaged systemd service](packaging/common/xudao.service) runs `xudao run -d /etc/xudao -f /etc/xudao/config.toml`.
A minimal `/etc/xudao/config.toml` needs just these two lines before any table.

```toml
version = 1
include = "mihomo.yaml"
```

[Explicit TOML settings](docs/config.md#including-one-mihomo-yaml-file) take precedence.
Omit `rules` in TOML: keeping the example's `[[rules]]` would replace **all** YAML
rules with `DIRECT`. Review inherited listeners, `tun` and `ebpf` settings even
if you skip the next step.

### Optional desktop eBPF setup

<a id="transparent-mode-linux"></a>Check for Linux 6.18+ with BTF (`/sys/kernel/btf/vmlinux`) and TCX, nftables
with TPROXY, iproute2 and `/dev/net/tun` for UDP fallback. To request TCP and UDP
socket delivery on `lo`, add these tables to the same TOML file.

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true
interfaces = []
local_tcp = false
require = false
```

`tun.enable` starts [transparent capture](docs/linux-capture.md). On Linux, `ebpf.enable`
defaults to true but attaches no programs by itself. `local_tcp = false` prevents
inheriting the separate TCP DIRECT shortcut. `interfaces = []` skips only forwarded TC.
On a gateway, list only LAN ingress interfaces for TC, excluding WAN, `lo` and TUN.
With `require = false`, TCP can fall back to REDIRECT and UDP to TUN independently.

### Check the configuration and switch over

<a id="run"></a>Run a read-only check as the service account in its working directory.

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

`--offline` fails on missing provider data or required Geo databases. `--strict`
rejects configuration load warnings. Omit `--offline` only if you want `check` to
fetch and cache data. It downloads managed Geo data directly and fails if it is unavailable.

On a cold start, `run` can defer a temporarily unavailable Geo download and retry
through the active routing mode. **Until the data arrives, xudao skips dependent
rules and DNS patterns.** Traffic may reach a later fallback such as `MATCH,DIRECT`.

When ready, resolve port and capture conflicts with mihomo or other proxies.
Use `sudo systemctl start xudao.service` if stopped. If already running, changes
to `tun` or `ebpf` require `sudo systemctl restart xudao.service`.

### Inspect Linux capture

```sh
sudo xudao status
sudo journalctl -u xudao.service -b -n 100 --no-pager
```

A successful `check` cannot confirm attachment. For the desktop example, look for
`eBPF TCP socket datapath started` and `eBPF UDP socket datapath started` or fallback
warnings in the latest startup logs. Without `bpftool`, attachments show as `unknown`.
`status` can exit successfully even when capture is `absent`. Test new TCP and UDP
connections and compare counters. Even `active-looking` cannot confirm delivery.

### Optional process attribution

Local `PROCESS-NAME` and `PROCESS-PATH` rules can use a [per-user observer](docs/linux-process.md).
The packaged `user@.service` drop-in requests its socket when the user manager next starts.
`xudao.service` does not start the socket. The observer runs on demand.

By default, `find-process-mode: strict` only requests a lookup when routing reaches a process or
`UID` condition, so the observer `.service` can stay idle while its `.socket` is active.
For dashboard lookups on each new attributable flow, you can set `find-process-mode: always`.

From your ordinary login shell, run `systemctl is-active "xudao-process@$(id -u).socket"`.
If inactive and needed now, run `sudo systemctl start "xudao-process@$(id -u).socket"`.

## Documentation

- [Configuration](docs/config.md) · <a id="reload"></a>[Reload](docs/cli.md#reload) · [Control API](docs/control-api.md)
- <a id="protocol-interop-tests"></a>[Protocol interop tests](docs/features.md#protocol-interop-tests) · [UDP support](docs/features.md#udp-support) · [Android app](docs/android-app.md) · [Android VPN service](docs/android-service.md)
- [Architecture](docs/architecture.md) · [Engineering](docs/engineering.md) · [Internationalization](docs/i18n.md)

## License

[GPL-3.0-only](LICENSE) · [Licensing and third-party notices](docs/licensing.md)
