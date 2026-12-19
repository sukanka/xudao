# Install xudao on Linux

English | [Simplified Chinese](docs/i18n/zh-CN/install.md)

The packages require Linux 6.18+ and systemd. See also
[Migrate from mihomo and enable eBPF](README.md#migrate-from-mihomo-and-enable-ebpf)
and [Show process names in an existing session](#optional-process-names-for-the-current-login).

## Choose a package

Upgrading? Keep the old package and securely back up `/etc/xudao` and
`/var/lib/xudao` first. Debian and RPM upgrades may restart an active service.
Arch leaves it running until you restart it.

Choose the [latest stable release](https://github.com/sukanka/xudao/releases/latest)
or test a [prerelease](https://github.com/sukanka/xudao/releases) tagged `nightly-…`.
Download the package for your distribution and CPU. Get `SHA256SUMS` from the same release.
Run `sha256sum --check --ignore-missing SHA256SUMS` and confirm your file reports
`OK`. Replace the `0.2.4` example filename with the exact name of your download.

| Distribution                                                               | Install a local package                             | First install                                  |
| -------------------------------------------------------------------------- | --------------------------------------------------- | ---------------------------------------------- |
| [Debian](docs/packaging-linux.md#install-upgrade-and-remove)               | `sudo apt install ./xudao_0.2.4-1_amd64.deb`        | Copies the example if `config.toml` is missing |
| [Fedora](docs/packaging-linux.md#install-upgrade-and-remove-1)             | `sudo dnf install ./xudao-0.2.4-1.x86_64.rpm`       | Copies the example if `config.toml` is missing |
| [Arch Linux](docs/packaging-linux.md#install-upgrade-roll-back-and-remove) | `sudo pacman -U ./xudao-0.2.4-1-x86_64.pkg.tar.zst` | You supply `config.toml`                       |

Fresh installs leave `xudao.service` stopped and disabled. Unpacking the
`.tar.gz` puts `config.full.toml` and `config.full.zh-CN.toml` next to
`minimal.toml` and `xudao`. It creates no service account or systemd units.
See [manual installation](packaging/README.md).

## Prepare the service configuration

The service reads **`/etc/xudao/config.toml`**. Back it up before editing.
Debian, RPM and Arch packages ship these public examples; never put secrets in them.

| Installed file                            | Use                                                               |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `/usr/share/xudao/config.toml.example`    | [Minimal TOML](examples/minimal.toml) to seed a new config        |
| `/usr/share/xudao/config.full.toml`       | [Annotated native TOML reference](examples/full.toml)             |
| `/usr/share/xudao/config.full.zh-CN.toml` | [Same reference in Simplified Chinese](docs/i18n/zh-CN/full.toml) |

**New native config.** Debian and RPM seed the minimal file on first install if
missing. On Arch, [copy it only if absent](docs/packaging-linux.md#install-upgrade-roll-back-and-remove).
The minimal and full examples listen on loopback and route via `DIRECT`.
Optional sections, including those that need external data, are commented out.
Copy only the settings you need, merging keys into existing tables rather than
repeating table headers. Replace placeholders and put specific rules **before**
the final `match`. [Check before starting](#check-and-start-when-ready).

**Existing mihomo YAML.** Keep the original profile. For a fresh migration,
copy it to `/etc/xudao/mihomo.yaml` and use this as the entire `/etc/xudao/config.toml`.

```toml
version = 1
include = "mihomo.yaml"
```

[Explicit TOML settings win](docs/config.md#including-one-mihomo-yaml-file).
Keeping `[[rules]]` from the minimal or full example would replace **all** YAML
rules with `DIRECT`.

- The [service](packaging/common/xudao.service) runs as `xudao:xudao`. Use that
  owner and mode `0600` for the active config and any included YAML.
  `ProtectHome=yes` hides home directories even through symlinks.
- Relative file providers use read-only `/etc/xudao`. Relative HTTP provider
  caches and profile state use writable `/var/lib/xudao`. Check absolute paths
  too. For [proxied downloads](docs/provider-fetch-routing.md), supply trusted
  caches or a working node that does not depend on the missing subscription.
- Check proxy, DNS and controller ports with `ss -lntu`. Resolve conflicts and
  avoid [capturing the same traffic](docs/linux-capture.md#transparent-mode-linux)
  as mihomo or another VPN.

## Prepare geo data if used by routing or DNS

For each database you need, you can provide a trusted local V2Ray file
(`GeoIP.dat` or `GeoSite.dat`) in `/etc/xudao` or configure a download.
Local files take priority over matching caches in `/var/lib/xudao/.xudao-geo/`.
`GEOIP,LAN` and `GEOIP,PRIVATE` are built in.

If you choose [managed downloads](docs/config.md#automatic-acquisition-on-linux),
merge this example into your YAML. Use trusted URLs and an already usable
outbound or group in place of `Proxy`. In rule mode, insert a `DOMAIN` rule
for each source host before broader rules and the fallback.

```yaml
geodata-mode: true
geodata-loader: standard
geox-url:
  geoip: https://data.example.invalid/geoip.dat
  geosite: https://data.example.invalid/geosite.dat
rules:
  - DOMAIN,data.example.invalid,Proxy
  # Keep the remaining rules in their original order.
```

Cold `run` tries each missing configured database directly for up to five
seconds. A transient failure can defer the download until after startup.
Retries follow the active mode even with `geo-auto-update` disabled. The
`DOMAIN` rule applies to those retries. Invalid data, certificate errors or a
required routing database with no file, cache or source still block startup.

> **A final `MATCH,DIRECT` can bypass the proxy.** While a download is pending,
> xudao skips dependent rules and DNS patterns. If direct traffic is unacceptable,
> supply the data and validate offline before starting capture.

## Check and start when ready

Check as the service account in its working directory.

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

`--offline` makes no requests or writes. Missing provider bodies or required
geo data, including DNS-only GeoSite, fail the check. `--strict` rejects load
warnings such as ignored settings or skipped nodes. Without `--offline`,
[check](docs/cli.md) can download and save caches. It never defers failed geo downloads.

- Run now with `sudo systemctl start xudao.service`.
- Start at boot with `sudo systemctl enable xudao.service`.
- Apply binary, listener, TUN or eBPF changes with `sudo systemctl restart xudao.service`.
  This interrupts connections. For rules alone, see [reload](docs/cli.md#reload).

Check `systemctl status xudao.service` and `sudo journalctl -b -u xudao.service -n 50`.
After `[geo-download-deferred]`, look for `geo-retry-failed` or `geo-retry-succeeded`.
Use `sudo xudao status` to inspect transparent capture. Test new direct and
proxied connections to confirm delivery.

## Optional process names for the current login

`xudao.service` does not start a particular user's socket. The packaged
`user@.service.d/xudao-process.conf` pulls in `xudao-process@%i.socket` when
the systemd user manager starts. An existing session may need a one-time start.

From the **ordinary login user's shell**, check the **system unit** without
`--user`. `id -u` selects your UID (`1000` is just an example).

```sh
systemctl is-active "xudao-process@$(id -u).socket"
```

If inactive and you want process names now, start just the socket.

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

No enable step is needed. The socket starts `xudao-process@.service` on demand.
Open a **new local connection** and check Yacd or `metadata.process` and
`metadata.processPath` in [GET /connections](docs/control-api.md). Existing
connections keep their original metadata.

The default `find-process-mode: strict` queries only when rules reach `UID`,
`PROCESS-NAME` or `PROCESS-PATH`. `always` tries every attributable flow.
`off` disables lookup. A [verified socket UID](docs/linux-process.md) can
remain available even when the executable is unknown.
