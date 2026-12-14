# Packaging and installation

For a distribution package, follow the [Linux installation guide](../INSTALL.md).
This page covers manual installation of the Linux daemon with systemd. The
Debian and RPM recipes under [`debian/`](debian/) and [`rpm/`](rpm/) package a
release binary, while the [`arch/`](arch/) recipe builds from source. All three
reuse [`common/xudao.service`](common/xudao.service),
[`common/xudao.sysusers`](common/xudao.sysusers), and
[`common/xudao.tmpfiles`](common/xudao.tmpfiles), plus the paths below; see
[`../docs/packaging-linux.md`](../docs/packaging-linux.md). Android is packaged
separately and is not covered here.

## Requirements

- Linux 6.18 or newer. Lower kernel versions are unsupported; see
  [`../docs/architecture.md`](../docs/architecture.md).
- systemd. The unit uses ambient capabilities and `StateDirectory=`; systemd
  245 or newer is recommended.
- For transparent TPROXY/TUN mode, the `nft` (nftables) and `ip` (iproute2)
  binaries must be installed and available in `PATH`. The datapath executes
  them to create and remove nftables state and policy routing. They are not
  optional for this mode.
- A working `/dev/net/tun` for the hybrid TUN datapath.
- The eBPF fast path needs kernel BTF (`/sys/kernel/btf/vmlinux`), `CAP_BPF`
  and `CAP_NET_ADMIN`. Only forwarded TC requires an explicit LAN interface
  list. The [desktop socket example](../README.md#migrate-from-mihomo-and-enable-ebpf)
  leaves it empty. `tc` from iproute2 is used for qdisc cleanup and startup
  reconciliation.
- For distribution packaging, the exact trusted generic eBPF object
  (`target/ebpf/xudao-ebpf.o` by default, or `--ebpf-object PATH` /
  `XUDAO_EBPF_OBJECT`). Building and verifying it needs nightly cargo/rustc with
  matching `rust-src`, `bpf-linker`, `python3`, and `readelf` or
  `llvm-readelf`.
- For non-transparent SOCKS/HTTP mode, no capabilities and no helper binaries
  are required: an unprivileged user can bind an unprivileged port and serve
  local clients.

## Build

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
cargo build --locked --release -p xudao
```

The Debian and RPM helpers package a prebuilt daemon and require the exact
trusted generic object (`target/ebpf/xudao-ebpf.o`, or `--ebpf-object PATH` /
`XUDAO_EBPF_OBJECT`). They verify the object and its exact embedded bytes
offline without executing the binary and reject featureless or empty-object
builds. The Arch source package builds and verifies the object from clean
source.

The daemon build enables eBPF by default. A developer build without the object
still compiles; the runtime reports `ebpf.unavailable.object` and falls back to
TPROXY/TUN. `--no-default-features` builds the lean CLI without `aya`, the
loader, or the object. The default daemon graph needs Rust 1.98+ for `aya`; the
`ssh` graph needs Rust 1.89+.

`cargo xtask ebpf build --gki` produces `target/ebpf/xudao-ebpf-gki.o` for the
Android GKI 6.1 object variant; verify it with `cargo xtask ebpf verify --gki`.
Object builds need a nightly cargo/rustc with matching `rust-src` and
`bpf-linker`; `rustup` is not required. `XUDAO_EBPF_OBJECT` overrides the
embedded object path at build time. The lean graph keeps the Rust 1.88
baseline.

The binary is `target/release/xudao`. Run the workspace tests before installing
a custom build:

```sh
cargo test --workspace
```

## Install layout

| Path                                                 | Purpose                                                     | Owner and mode        |
| ---------------------------------------------------- | ----------------------------------------------------------- | --------------------- |
| `/usr/bin/xudao`                                     | daemon binary                                               | `root:root`, `0755`   |
| `/usr/lib/systemd/system/xudao.service`              | unit for distribution packages                              | `root:root`, `0644`   |
| `/etc/systemd/system/xudao.service`                  | unit for local/manual installs                              | `root:root`, `0644`   |
| `/usr/share/xudao/config.toml.example`               | packaged minimal seed, not the active configuration         | `root:root`, `0644`   |
| `/usr/share/xudao/config.full.toml`                  | packaged native TOML reference (English)                    | `root:root`, `0644`   |
| `/usr/share/xudao/config.full.zh-CN.toml`            | packaged native TOML reference (Simplified Chinese)         | `root:root`, `0644`   |
| `/etc/xudao/`                                        | configuration and read-only data                            | `xudao:xudao`, `0700` |
| `/etc/xudao/config.toml`                             | main configuration; may contain secrets                     | `xudao:xudao`, `0600` |
| `/etc/xudao/GeoIP.dat`, `/etc/xudao/GeoSite.dat`     | optional geo databases                                      | `xudao:xudao`, `0644` |
| `/var/lib/xudao/`                                    | provider caches and persistent state (`StateDirectory=`)    | `xudao:xudao`, `0700` |
| `/var/lib/xudao/rules/`, `/var/lib/xudao/providers/` | optional HTTP provider cache directories; created on demand | `xudao:xudao`, `0700` |

The service sees `/etc/xudao` read-only because the unit uses
`ProtectSystem=strict`. The daemon can read the configuration and geo data but
cannot modify them, even though `xudao` owns the directory. `/var/lib/xudao` is
the only persistent writable path; the install step below creates it with mode
`0700`, and `StateDirectory=` keeps it writable and owned by `xudao`.

## Install

Create the dedicated user and group. Use `/sbin/nologin` instead of
`/usr/sbin/nologin` on distributions that do not provide the latter. Skip this
step if the user already exists.

```sh
sudo useradd --system --user-group --no-create-home \
  --home-dir /var/lib/xudao --shell /usr/sbin/nologin xudao
```

Install the binary, state directory and unit. Back up existing configuration
and state before making changes. Create `/var/lib/xudao` before the first
`check` so HTTP provider caches can be written.

```sh
sudo install -Dm0755 target/release/xudao /usr/bin/xudao
sudo install -d -o xudao -g xudao -m0700 /var/lib/xudao /etc/xudao
sudo install -Dm0644 packaging/common/xudao.service \
  /etc/systemd/system/xudao.service
sudo systemctl daemon-reload
```

Distribution packages should install the unit under
`/usr/lib/systemd/system/xudao.service` instead of `/etc/systemd/system`.

For a fresh configuration, you can [include a mihomo profile](../INSTALL.md#prepare-the-service-configuration)
or copy the example below. The copy skips existing files and symlinks.

```sh
if sudo test ! -e /etc/xudao/config.toml && sudo test ! -L /etc/xudao/config.toml; then
  sudo install -o xudao -g xudao -m0600 examples/minimal.toml \
    /etc/xudao/config.toml
fi
```

### Optional process observer

The manual steps above install only the main unit. To look up process names
and paths for other login users, install the same observer templates and
login drop-in as the distribution packages. Run these commands from the
repository root.

```sh
sudo install -Dm0644 packaging/common/xudao-process@.socket \
  /etc/systemd/system/xudao-process@.socket
sudo install -Dm0644 packaging/common/xudao-process@.service \
  /etc/systemd/system/xudao-process@.service
sudo install -Dm0644 packaging/common/xudao-process-login.conf \
  /etc/systemd/system/user@.service.d/xudao-process.conf
sudo systemctl daemon-reload
```

The drop-in starts a socket with each systemd user manager. For an existing
login, [check the socket and start it if needed](../docs/linux-process.md#first-install-and-existing-sessions).
The helper runs on demand as the login user.

## Configuration

Edit `/etc/xudao/config.toml`, not the public examples. The [English](../examples/full.toml)
and [Simplified Chinese](../docs/i18n/zh-CN/full.toml) native TOML references ship
under `/usr/share/xudao` in Debian, RPM and Arch packages. The Linux tarball
places `config.full.toml` and `config.full.zh-CN.toml` beside `minimal.toml`.
Both references use loopback and `DIRECT` by default. Copy only the settings you
need, replace placeholders and leave unused external data sources commented out.
When [including YAML](../docs/config.md#including-one-mihomo-yaml-file), omit
`rules` in TOML to preserve the YAML rules. Even one `[[rules]]` replaces them all.

A minimal `/etc/xudao/config.toml` equivalent to
[`../examples/minimal.toml`](../examples/minimal.toml) is:

```toml
version = 1

[general]
mode = "rule"
log_level = "info"

[inbounds.mixed]
listen = "127.0.0.1:7890"

[api]
listen = "127.0.0.1:9090"

[[rules]]
type = "match"
target = "DIRECT"
```

This serves SOCKS5 and HTTP CONNECT on loopback and needs no capabilities. The
mixed inbound has no authentication; keep it on loopback or protect it with a
firewall. For transparent capture, start from
[`../examples/tproxy.toml`](../examples/tproxy.toml) for an explicit TPROXY
inbound or [`../examples/tun.toml`](../examples/tun.toml) for the hybrid
TPROXY/TUN datapath. Both require the capabilities and kernel features below.

### eBPF fast path

eBPF is enabled by default in the daemon build. This example uses forwarded
TC on the listed LAN interfaces. It can bypass capture for DIRECT traffic
and deliver eligible IPv4 proxy UDP traffic to the existing TUN relay.

```toml
[ebpf]
enable = true                  # default on Linux; false opts out
interfaces = ["lan0"]          # forwarded TC only
require = false
max_rules = 16384
```

For forwarded TC, list existing, administratively up LAN interfaces with
names of 1–15 characters. Exclude duplicates, `lo`, WAN and the configured
TUN device. There is no auto-detection. An omitted or empty list skips only
forwarded TC. You can request `tcp_socket`, `udp_socket` and `local_tcp`
independently. With eBPF enabled, `require = true` needs at least one
requested path, and every requested path must start.

`require = false` falls back to TPROXY/TUN when the kernel, BTF, capabilities,
embedded object, an interface, or the capture path is unavailable; `require =
true` fails startup. Enabling eBPF does not change sniffing, fake-IP DNS,
routing, or forwarding. `max_rules` is the per-family plan limit (default
16384, hard cap 65536). `enable`, `interfaces`, `require`, and `max_rules`
require a restart. Compiled rule maps reload in process. DNS and UDP 443 use
normal capture.

After restart, the log line `eBPF fast path started` lists the attached
interfaces; configuration alone only makes eBPF eligible. Fallback logs `eBPF
fast path unavailable` with a stable code. A list written while eBPF was
disabled was previously inert; under the new default it is attempted after
restart. Set `enable = false` to keep it inert.

Distribution packages use the exact generic object. The Debian and RPM helpers
accept `--ebpf-object PATH` or `XUDAO_EBPF_OBJECT` and verify the embedded
bytes offline; the Arch source package builds and verifies it from clean
source. These checks do not execute the target binary.

The config guide covers prefix eligibility and the additional TUN, routing, and
mark requirements for IPv4 UDP delivery. [eBPF configuration](../docs/config.md#41-ebpf-fast-path) ·
[DIRECT behavior](../docs/adr/0010-ebpf-fast-path.md) · [UDP delivery](../docs/adr/0012-ebpf-proxied-redirect.md)

Geo databases are discovered in the `--directory` path (`/etc/xudao`) as
`GeoIP.dat`/`geoip.dat` and `GeoSite.dat`/`geosite.dat`, unless
`general.geoip_path` or `general.geosite_path` overrides them. They are
read-only to the service and are not secrets; mode `0644` is sufficient. See
[`../docs/config.md`](../docs/config.md#geo-data) for discovery precedence.
Eligible mihomo YAML profiles can acquire missing databases from configured
URLs. The service user owns the managed cache in `/var/lib/xudao/.xudao-geo/`.
The service unit provisions the state directory, and xudao can create it when
the caller can write to its parent. Run `check` as the service user to reuse
the cache. A matching cache remains usable when overdue. Set `geo-auto-update`
with a positive interval to enable refresh in the running daemon.
[Geo acquisition and refresh](../docs/config.md#automatic-acquisition-on-linux) · [ADR 0035](../docs/adr/0035-managed-mihomo-geo-data.md)

### Provider caches

File providers and Geo databases are inputs below `/etc/xudao` (the
`--directory` value) and are only read during load or reload. Relative HTTP
rule-provider and proxy-provider cache `path` values resolve below the writable
state directory `/var/lib/xudao`, preserving subdirectories, so a config can
keep a relative cache path. For example, insert this before the catch-all `match`:

```toml
[rule-providers.ads]
type = "http"
behavior = "domain"
format = "yaml"
url = "https://example.invalid/ads.yaml"   # replace with the real URL
path = "./rules/ads.yaml"                   # -> /var/lib/xudao/rules/ads.yaml
interval = "24h"

[[rules]]
type = "rule-set"
provider = "ads"
target = "REJECT"
```

Proxy providers use the same rule: a relative `type = "http"` cache path lands
under `/var/lib/xudao`, and an absolute `path` selects another writable
location. With the unit's `UMask=0077`, missing parent directories are created
as `0700`, and cache files are replaced atomically with mode `0600`. A relative
cache path that would escape `/var/lib/xudao` is rejected.

### Check before starting

Check as the service user in the unit's working directory:

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

`--strict` rejects configuration load warnings. `--offline` makes no requests
or writes and fails on missing provider bodies or required geo data. Supply
trusted files or deliberately omit `--offline` to allow downloads and cache
writes as the service user. The example above downloads directly on a cache
miss. With an explicit `proxy`, provide a usable route to the origin or a
trusted cache. [Provider download routing](../docs/provider-fetch-routing.md)

If caches or state files were created by an earlier root run, restore
ownership before starting the service:

```sh
sudo chown -R xudao:xudao /var/lib/xudao
```

## Enable, start, and logs

To run now, use `sudo systemctl start xudao.service`. To also start at boot,
use `sudo systemctl enable xudao.service`.

```sh
systemctl status xudao.service
journalctl -u xudao.service -f
```

The daemon logs to stderr, which the unit sends to the journal. It runs in the
foreground and is supervised by systemd.

## glibc mmap threshold

`xudao.service` sets `MALLOC_MMAP_THRESHOLD_=1048576` only for the service and
its children. Other C libraries may ignore this variable.

When glibc frees a short-lived QUIC buffer several MiB in size, it can raise
its `mmap` threshold. Later buffers may then come from the heap, where glibc
can retain the memory after use. Fixing the threshold at 1 MiB favors separate
mappings that glibc can release on `free` while avoiding the extra `mmap` and
`munmap` calls a lower threshold could cause for smaller buffers.

To restore glibc's default behavior, run `sudo systemctl edit xudao.service`
and add this systemd drop-in.

```ini
[Service]
UnsetEnvironment=MALLOC_MMAP_THRESHOLD_
```

After saving, reload the unit files and restart the service so the new process
inherits the updated environment.

```sh
sudo systemctl daemon-reload
sudo systemctl restart xudao.service
```

To set the same threshold when launching `xudao` directly with GNU libc, run
this from the repository root.

```sh
MALLOC_MMAP_THRESHOLD_=1048576 xudao run --config examples/minimal.toml
```

GNU libc reads this variable at startup. Changing the threshold requires a
restart of the running daemon. `SIGHUP` cannot change it.

## Capabilities

The unit runs as the unprivileged `xudao` user and grants only these ambient
capabilities:

| Capability             | Needed for                                                                                                                                                                 | Notes                                                                   |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `CAP_NET_ADMIN`        | nftables tables/rules, policy routing tables `2023`/`2024`, TUN creation and interface setup, socket marks, `IP_TRANSPARENT`, TC attachment, and the TUN `rp_filter` write | Transparent/TUN and eBPF                                                |
| `CAP_NET_RAW`          | Transparent and raw socket setup for the TPROXY path (`IP_TRANSPARENT`, `SO_MARK`; either this or `CAP_NET_ADMIN` is sufficient)                                           | Transparent/TUN mode                                                    |
| `CAP_NET_BIND_SERVICE` | Listeners on ports below 1024, such as DNS on `:53` or HTTP on `:80`/`:443`                                                                                                | Optional; remove it if every listener uses an unprivileged port         |
| `CAP_BPF`              | Load the embedded eBPF classifier and create/update its maps                                                                                                               | Only used when `ebpf.enable = true`; Linux 5.8+ (project baseline 6.18) |

`AmbientCapabilities=` gives the capabilities to the non-root service, and
`CapabilityBoundingSet=` prevents it from ever holding anything else. The
datapath executes `nft` and `ip` as child processes; those helpers inherit the
ambient set across `execve`.

A separate fully privileged `ExecStartPre=` helper tries to preload optional
kernel modules. The daemon process itself stays on the non-root user with only the
capabilities above and keeps `ProtectKernelModules=yes` without
`CAP_SYS_MODULE`.

Non-transparent SOCKS/HTTP mode needs no capabilities. Remove them with a
systemd drop-in (`sudo systemctl edit xudao.service`):

```ini
[Service]
AmbientCapabilities=
CapabilityBoundingSet=
ExecStartPre=
PrivateDevices=yes
ProtectKernelTunables=yes
```

The empty `ExecStartPre=` skips the privileged helper for this SOCKS/HTTP
deployment.

Remove the drop-in to restore the capabilities and helper before enabling
transparent mode again.

The eBPF DIRECT fast path is enabled by default in the daemon build. When
`ebpf.enable = true` (the default on Linux), it needs `CAP_BPF` in addition to
`CAP_NET_ADMIN`; `CAP_BPF` requires Linux 5.8+ (the project requires 6.18). The
unit grants it unconditionally; remove it with the same drop-in if the service
will never use eBPF.

## Kernel features

Transparent mode requires:

- `CONFIG_TUN` and a `/dev/net/tun` device node that the `xudao` user can
  open. Standard udev rules create it mode `0666`; restrictive device rules
  must grant `xudao` read/write access.
- nftables: `CONFIG_NF_TABLES`, `CONFIG_NF_TABLES_INET`, `CONFIG_NFT_TPROXY`,
  `CONFIG_NFT_NAT`, and `CONFIG_NFT_REDIR`.
- Policy routing: `CONFIG_IP_MULTIPLE_TABLES` for IPv4 and
  `CONFIG_IPV6_MULTIPLE_TABLES` for IPv6.
- IPv6 support (`CONFIG_IPV6`) if IPv6 capture is wanted. A host with IPv6
  disabled starts IPv4-only and logs a warning.

The eBPF fast path also requires:

- `CONFIG_BPF`, `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, and
  `CONFIG_DEBUG_INFO_BTF`, plus the kernel BTF file at
  `/sys/kernel/btf/vmlinux`.
- TC classifier support: `CONFIG_NET_CLS_BPF`, `CONFIG_NET_SCH_INGRESS`, and
  `CONFIG_NET_CLS_ACT`.
- `CAP_BPF` + `CAP_NET_ADMIN` and an existing capture path (`tun.enable` or a
  transparent inbound). No maps or links are pinned, so `/sys/fs/bpf` is not
  required.

Most distribution kernels ship these as modules and load them on demand. Do
not blacklist `nft_tproxy`, `nft_nat`, `nft_redir`, or `tun`. The userspace
`nft` and `ip` binaries must also be installed, as noted above; the eBPF path
also needs `tc`.

The packaged unit tries to load `nft_compat` and `xt_bpf` with
`ExecStartPre=-+/sbin/modprobe -a nft_compat xt_bpf` on every start and restart,
even when `ebpf.local_tcp` is disabled. Failure is nonfatal. If
`ebpf.local_tcp` is requested but the local-output hook is unavailable, the
opt-in local-output TCP DIRECT admission falls back to the normal local TCP
redirect. `require = true` instead fails startup, or keeps the old
configuration on reload.

For forwarded UDP, `net.ipv4.conf.all.rp_filter=1` (strict) can drop replies
injected from the TUN. The daemon disables `rp_filter` on its own TUN interface
but cannot override the global strict setting; use strict mode only if you do
not forward UDP. Loose mode (`2`) or `0` is recommended. See
[Transparent mode on Linux](../docs/linux-capture.md#transparent-mode-linux).

## Upgrade and reload

1. Build and stage the new binary, then use it to validate the current configuration:

   ```sh
   cargo build --release -p xudao &&
     sudo install -m0755 target/release/xudao /usr/bin/xudao.new &&
     sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
       /usr/bin/xudao.new check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
   ```

2. Only after the check passes, replace the running binary without `ETXTBSY` and restart:

   ```sh
   sudo mv /usr/bin/xudao.new /usr/bin/xudao &&
     sudo systemctl restart xudao.service
   ```

   The `mv` is an atomic rename within `/usr/bin`; the running process keeps
   its old inode until the restart.

3. For a configuration-only change, stage and validate the new file, then
   rename it over the old one and reload:

   ```sh
   sudo install -o xudao -g xudao -m0600 new.toml /etc/xudao/config.new.toml &&
     sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
       /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.new.toml &&
     sudo mv /etc/xudao/config.new.toml /etc/xudao/config.toml &&
     sudo systemctl reload xudao.service
   ```

   `systemctl reload` runs `ExecReload=/bin/kill -HUP $MAINPID`. The daemon
   validates the file and swaps the routing snapshot in-process; an invalid
   reload keeps the old configuration. Changes to non-transparent inbounds,
   transparent inbound sets or listen addresses, TUN settings, `[ebpf]`
   topology, the DNS listener, the API, or the derived socket mark require a
   restart instead.
   See [Reload](../docs/cli.md#reload).

## Uninstall

If you installed the [optional observer](#optional-process-observer), stop
its active socket instances and remove the two templates and login drop-in
you installed under `/etc/systemd/system` before reloading systemd.

```sh
sudo systemctl disable --now xudao.service
sudo rm -f /etc/systemd/system/xudao.service
sudo systemctl daemon-reload
sudo rm -f /usr/bin/xudao
sudo rm -rf /etc/xudao /var/lib/xudao
sudo userdel xudao
sudo groupdel xudao
```

Remove `/usr/lib/systemd/system/xudao.service` instead if the unit was
installed by a package. `/etc/xudao/config.toml` may contain credentials; back
it up before deleting the directory. User and group deletion is optional.

## Notes and assumptions

- These instructions assume a merged- or split-`/usr` Linux with systemd.
  Distribution package scripts should create the user with `systemd-sysusers`,
  install the unit under `/usr/lib/systemd/system`, and keep `/etc/xudao` and
  `/var/lib/xudao` out of the package payload.
- SELinux and AppArmor policies are not included. A confined service may need
  allow rules for nftables netlink access, TUN ioctls,
  `/proc/sys/net/ipv4/conf/*/rp_filter` writes, and execution of `nft`/`ip`.
  When eBPF is enabled, it also needs `bpf()` syscalls, TC netlink operations,
  and execution of `tc`.
- The [optional process observer](#optional-process-observer) lets the service
  resolve executable names and paths across UIDs on a best-effort basis.
  `SOCK_DIAG` can still verify a socket UID when the executable is unavailable.
- `PrivateDevices=no`, `ProtectKernelTunables=no`, and the absence of
  `ProcSubset=pid` are intentional: the TUN datapath needs `/dev/net/tun` and
  `/proc/sys/net/ipv4/conf/<device>/rp_filter`. The unit also avoids a
  `SystemCallFilter` because `nft` and `ip` are executed at runtime; add one
  only after testing the datapath and its helpers.
- Debian, Arch, and RPM recipes are provided under `packaging/`; see
  [`../docs/packaging-linux.md`](../docs/packaging-linux.md). This manual
  installation remains the baseline. Non-FHS distributions such as NixOS need
  the `/usr/bin/xudao` path, `PATH`, and helper locations adjusted.
- The [Simplified Chinese installation guide](../docs/i18n/zh-CN/install.md)
  covers packages. A full translation of this manual guide is pending.
