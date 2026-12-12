# Linux distribution packages

The Debian and RPM recipes build local artifacts from an existing release
binary (`target/release/xudao`, or `--binary PATH`); the Arch recipe archives
the committed HEAD tree and builds from source. All three write the completed
package to `target/packages/`. The output filesystem
must support hard links. The builder links the complete artifact into place in
one operation. An existing destination, including a symlink, causes the build
to fail and preserves that destination. Use a new `--output DIR` to rebuild
the same version. [Package recipes](../packaging/)

The manual installation guide covers the service layout, systemd unit, and
permissions. [Manual systemd installation](../packaging/README.md)

## 1. Requirements

Build host:

- Linux with a POSIX shell and `git`. The eBPF object needs a nightly
  cargo/rustc with matching `rust-src` plus `bpf-linker`; the default
  daemon graph needs Rust 1.98+ for `aya`, while the lean graph keeps the Rust
  1.88 baseline. Build verification uses `python3` and `readelf` or
  `llvm-readelf`.
- Debian package: `dpkg-deb` from `dpkg` (1.19 or newer for
  `--root-owner-group`). The builder falls back to `ar` and `tar` when
  `dpkg-deb` is absent, but `packaging/debian/validate-deb.sh` needs
  `dpkg-deb`.
- Arch package: `makepkg`, `bsdtar` (libarchive), `git`, and a nightly
  cargo/rustc with matching `rust-src` plus `bpf-linker` (on Arch these are
  `cargo-nightly`, `rust-src-nightly`, and `bpf-linker`). The builder archives
  the committed HEAD tree and compiles the daemon and generic eBPF object from
  source. `makepkg` refuses to run as root.
- RPM package: `rpmbuild` and `rpm` (the `rpm-tools` package on Arch), plus
  `rpm2cpio` and `cpio` for inspection. The builder uses a temporary `_topdir`
  and a temporary RPM database.
- Debian and RPM packages: the exact trusted generic eBPF object built for the
  daemon, by default `target/ebpf/xudao-ebpf.o`; override it with
  `--ebpf-object PATH` or `XUDAO_EBPF_OBJECT`. The builders verify the object
  and its exact embedded bytes offline without executing the binary, and reject
  a featureless or empty-object daemon.
- Optional: `objdump`/`strip` from binutils (`objdump` is used to derive the
  glibc dependency floor; stripping is best-effort), `shellcheck`, `xz`, `gzip`,
  and `zstd`.

Runtime requirements:

- Linux 6.18 or newer.
- systemd with ambient capabilities and `StateDirectory=` support (245 or newer
  recommended).
- Transparent TPROXY/TUN mode needs the `nft` and `ip` binaries, a usable
  `/dev/net/tun`, and the kernel nftables/policy-routing options described in
  [`packaging/README.md`](../packaging/README.md).
- The forwarded eBPF TC DIRECT path is enabled by default in the daemon build.
  It needs a kernel with BTF at `/sys/kernel/btf/vmlinux`, `CAP_BPF` plus
  `CAP_NET_ADMIN`, `tc` from iproute2, and an explicit LAN interface list in the
  configuration.
- The implemented local-output TCP DIRECT admission (ADR 0039) is independent
  of the forwarded TC path. It needs `nft_compat` and `xt_bpf`; if `xt_bpf` is
  modular and not already loaded, preload it as an administrator, for example
  `sudo modprobe xt_bpf`. Do not grant the daemon `CAP_SYS_MODULE`: it keeps only
  its existing `CAP_BPF`/`CAP_NET_ADMIN`. `ebpf.local_tcp = true` with an empty
  `interfaces` list is valid, and `require` is scoped to the requested consumers.
  A missing module or failed admission falls back to the normal local TCP
  redirect unless `require = true`. The privileged netns fixture passed; it
  requires preloaded modules and does not load or unload them, and exercises
  IPv4/IPv6 DIRECT, misses, TCP/UDP/53, reload retention, and cleanup.
- Non-transparent SOCKS/HTTP mode needs no capabilities and no helper binaries.

## 2. Build the release binary

The Debian and RPM packages do not compile Rust. They package a prebuilt
daemon and require the exact trusted generic eBPF object. Build and verify the
object, then build the default daemon with that object embedded:

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
XUDAO_EBPF_OBJECT=target/ebpf/xudao-ebpf.o \
  cargo build --locked --release -p xudao
```

The Debian and RPM builders default to `target/release/xudao`. Use
`--binary PATH` to package a binary from another location. The Arch builder
does not use `target/release/xudao`: it archives the committed HEAD tree and
compiles inside `makepkg`.

A developer build without the object still compiles and falls back to
TPROXY/TUN at runtime, but that is not a supported package. The builders reject
a featureless or empty-object daemon. `--no-default-features` produces the lean
CLI without `aya`.

Debian accepts `--arch ARCH`; the exact-byte check is offline, so
cross-architecture Debian packages are supported. The RPM builder has no
`--arch` override: it uses the host architecture and rejects a package whose RPM
architecture differs from `uname -m`. Both builders run the binary for the
default version lookup, so pass `--version` when packaging a
foreign-architecture Debian binary.

`SOURCE_DATE_EPOCH` defaults to the HEAD commit timestamp. Set it explicitly
when comparing builds:

```sh
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
```

## 3. Debian `.deb`

### Build

```sh
packaging/debian/build-deb.sh --version 0.1.0
```

The script stages the payload under a temporary directory and writes:

```
target/packages/xudao_<version>-<revision>_<arch>.deb
```

Useful options:

- `--binary PATH`, `--config PATH`, `--unit PATH` to override the inputs.
- `--ebpf-object PATH`, or `XUDAO_EBPF_OBJECT`. Trusted generic object to
  require, default `target/ebpf/xudao-ebpf.o`. The builder checks the input and
  staged payload for its exact bytes without executing the binary.
- `--revision REV` (default `1`) and `--arch ARCH` (default mapped from
  `uname -m`).
- `--maintainer TEXT`, or `XUDAO_DEB_MAINTAINER`. If neither is set, the builder
  uses `git config user.name` and `user.email`; it fails rather than inventing a
  maintainer.
- `--depends LIST`, or `XUDAO_DEB_DEPENDS`. The default is derived from the
  binary's highest `GLIBC_*` symbol and is `libc6 (>= ...), libgcc-s1`; it falls
  back to `libc6, libgcc-s1` when `objdump` is unavailable. Override this for
  musl/static or cross-architecture builds.
- `--no-strip` to keep the staged binary unstripped. Stripping is best-effort:
  a cross-architecture binary that the host `strip` cannot handle is packaged
  unchanged with a warning.

The object check never executes the staged daemon. The default version lookup
does run the binary; pass `--version` for a foreign-architecture build.
`--arch` is Debian-only.

Because the default `Depends` comes from the binary's GLIBC symbols, build or
cross-compile against the oldest glibc you intend to support. A binary built on
a newer distribution will require that newer `libc6`.

The payload contains only:

| Path                                       | Mode             | Purpose                  |
| ------------------------------------------ | ---------------- | ------------------------ |
| `/usr/bin/xudao`                           | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`    | `0644 root:root` | unit for packages        |
| `/usr/lib/sysusers.d/xudao.conf`           | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`           | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`     | `0644 root:root` | sample config            |
| `/usr/share/doc/xudao/copyright`           | `0644 root:root` | GPL-3.0-only notice      |
| `/usr/share/doc/xudao/SOURCE-NOTICES.txt`  | `0644 root:root` | vendored source notices  |
| `/usr/share/doc/xudao/changelog.Debian.gz` | `0644 root:root` | generated changelog      |

`/etc/xudao` and `/var/lib/xudao` are intentionally not in the payload.

### Inspect and validate

The package is never installed by the build or validation scripts:

```sh
packaging/debian/validate-deb.sh target/packages/xudao_0.1.0-1_amd64.deb
dpkg-deb --info target/packages/xudao_0.1.0-1_amd64.deb
dpkg-deb --contents target/packages/xudao_0.1.0-1_amd64.deb
```

The validator checks the control fields, the exact payload, root ownership and
modes, `md5sums` coverage, the GPL notice, the sysusers/tmpfiles entries, the
unit's unprivileged user and ambient capabilities, and the config-preservation
logic in the maintainer scripts. It also rejects `/etc` or `/var` in the payload.

### Install, upgrade, and remove

The following commands are documentation only; they are not run by the build or
tests:

```sh
# Install or upgrade. The package seeds /etc/xudao/config.toml only on a fresh
# install and never replaces an existing file.
sudo apt install ./target/packages/xudao_0.1.0-1_amd64.deb

# Remove the package and stop the service; keep configuration and state.
sudo apt remove xudao

# Purge removes an unmodified example and empty directories. A modified
# configuration and nonempty state, including provider seeds, are preserved.
sudo apt purge xudao
```

A fresh install creates the `xudao` system user/group, `/etc/xudao`, and
`/var/lib/xudao` with mode `0700`, seeds `/etc/xudao/config.toml` as
`xudao:xudao` mode `0600`, and reloads systemd. It does not enable or start the
service. An upgrade restarts the service only if it is already active and a
configuration exists.

## 4. Arch package

### Build

```sh
packaging/arch/build-arch.sh
```

`build-arch.sh` archives the committed HEAD tree as `xudao-<version>.tar.gz`,
substitutes `pkgver` and `sha256sums` in a copy of `packaging/arch/PKGBUILD`,
and runs
`makepkg` in a private temporary directory. `makepkg` fetches locked
dependencies, builds and verifies `target/ebpf/xudao-ebpf.o` with `cargo xtask
ebpf build`, compiles the daemon with the default eBPF-enabled graph, and the
script checks the packaged daemon embeds the exact object bytes before
publishing it at

```
target/packages/xudao-<version>-<pkgrel>-<arch>.pkg.tar.zst
```

`packaging/arch/PKGBUILD` is a source-package template. It has no committed
release archive, so running `makepkg` directly in `packaging/arch` is not
supported. The package is named `xudao`, conflicts with and replaces
`xudao-bin`, and takes its runtime files from
`packaging/common/xudao.service`, `packaging/common/xudao.sysusers`,
`packaging/common/xudao.tmpfiles`, and `examples/minimal.toml`.

The build requires nightly cargo/rustc with matching `rust-src` and
`bpf-linker` (the PKGBUILD declares `cargo-nightly`, `rust-src-nightly`, and
`bpf-linker`). The source build verifies the object and the embedded bytes; it
does not need an external object.

The payload contains:

| Path                                           | Mode             | Purpose                  |
| ---------------------------------------------- | ---------------- | ------------------------ |
| `/usr/bin/xudao`                               | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`        | `0644 root:root` | unit                     |
| `/usr/lib/sysusers.d/xudao.conf`               | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`               | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`         | `0644 root:root` | sample config            |
| `/usr/share/licenses/xudao/LICENSE`            | `0644 root:root` | GPL-3.0-only text        |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt` | `0644 root:root` | vendored source notices  |

`/etc/xudao` and `/var/lib/xudao` are not in the payload. There is no
`.install` hook: systemd's pacman hooks apply the sysusers and tmpfiles files,
and the example config is not seeded.

### Inspect and validate

`build-arch.sh` validates the package before copying it to the output
directory. It checks `.PKGINFO`, the exact payload, root ownership and modes,
the absence of `/etc`, `/var`, and `.INSTALL`, the ELF header, the unit's
unprivileged user and ambient capabilities, and the sysusers/tmpfiles entries.
To inspect it again:

```sh
bsdtar -xOf target/packages/xudao-0.1.0-1-x86_64.pkg.tar.zst .PKGINFO
bsdtar -tvf target/packages/xudao-0.1.0-1-x86_64.pkg.tar.zst
```

### Install, upgrade, and remove

Documentation only; not run by the build or tests:

```sh
sudo pacman -U ./target/packages/xudao-0.1.0-1-x86_64.pkg.tar.zst
sudo pacman -R xudao
```

The pacman hooks create the account and directories from `xudao.sysusers` and
`xudao.tmpfiles`, but the example config is not seeded. Copy
`/usr/share/xudao/config.toml.example` to `/etc/xudao/config.toml`, set the
owner and mode, edit it, and restart the service:

```sh
sudo install -o xudao -g xudao -m0600 \
  /usr/share/xudao/config.toml.example /etc/xudao/config.toml
sudo systemctl restart xudao
```

Removing the package keeps `/etc/xudao` and `/var/lib/xudao`; remove them
manually if they are no longer wanted. Back up `/etc/xudao/config.toml` first,
because it may contain credentials.

## 5. RPM package

### Build

```sh
packaging/rpm/build-rpm.sh --version 0.1.0
```

The wrapper stages the binary and support files as `Source*` entries in a
temporary `_topdir`, substitutes the version, release, and changelog date,
builds with `rpmbuild`, inspects the result, and writes:

```
target/packages/xudao-<version>-<release>.<arch>.rpm
```

On distributions that define `%{dist}`, RPM appends a distribution suffix to
the release and filename. `packaging/rpm/xudao.spec` is a local source
template; it does not download or build Rust code.

Options:

- `--binary`, `--config`, `--unit`, `--output`, and `--ebpf-object`.
- `--ebpf-object PATH`, or `XUDAO_EBPF_OBJECT`. Trusted generic object to
  require, default `target/ebpf/xudao-ebpf.o`. The builder checks the input and
  extracted payload for exact bytes without executing the binary.
- `--version` and `--release` (default `1`).
- `--maintainer TEXT`, or `XUDAO_RPM_MAINTAINER`. If neither is set, the
  builder uses the git identity and fails if it cannot find one.

The RPM builder has no `--arch` override: it uses the host architecture and
validates the resulting RPM architecture against `uname -m`. The object checks
do not execute the binary; the default version lookup does, so pass `--version`
if it must not run.

RPM generates ELF dependencies from the binary, so build against the oldest
glibc you intend to support.

The payload path and mode layout matches the Arch package; RPM keeps the
prebuilt binary unstripped:

| Path                                           | Mode             | Purpose                  |
| ---------------------------------------------- | ---------------- | ------------------------ |
| `/usr/bin/xudao`                               | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`        | `0644 root:root` | unit                     |
| `/usr/lib/sysusers.d/xudao.conf`               | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`               | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`         | `0644 root:root` | sample config            |
| `/usr/share/licenses/xudao/LICENSE`            | `0644 root:root` | GPL-3.0-only text        |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt` | `0644 root:root` | vendored source notices  |

`/etc/xudao` and `/var/lib/xudao` are not in the payload.

### Scriptlet semantics

- `%pre` creates the `xudao` group/user idempotently on install and upgrade.
  `Requires(pre)` file dependencies provide `getent`, `groupadd`, and `useradd`.
- `%post` runs sysusers/tmpfiles when available, creates `/etc/xudao` and
  `/var/lib/xudao` mode `0700`, seeds `config.toml` as `xudao:xudao` mode `0600`
  only when `$1` is 1 and the file is missing, repairs root ownership, reloads
  systemd, and `try-restart`s an existing service only on upgrade (`$1 >= 2`).
- `%preun` stops and disables the service only on final removal (`$1 == 0`);
  upgrades leave it running.
- `%postun` reloads systemd.
- Erasing the package preserves `/etc/xudao` and `/var/lib/xudao`. Back up the
  config before manual cleanup; it may contain credentials.

`Recommends: nftables, iproute` cover transparent capture; the iproute package
name varies by RPM distribution.

### Inspect and validate

`build-rpm.sh` validates before copying the artifact. It checks the RPM tags,
`BUILDTIME`/`BUILDHOST`, payload list, modes and ownership, absence of `/etc`
and `/var`, scriptlet semantics, and the packaged unit/sysusers/tmpfiles. To
inspect it again on a non-RPM host, use a temporary RPM database:

```sh
db=$(mktemp -d)
rpm --dbpath "$db" --initdb
rpm --dbpath "$db" -qp --info target/packages/xudao-0.1.0-1.x86_64.rpm
rpm --dbpath "$db" -qpl target/packages/xudao-0.1.0-1.x86_64.rpm
rpm --dbpath "$db" -qp --scripts target/packages/xudao-0.1.0-1.x86_64.rpm
rpm2cpio target/packages/xudao-0.1.0-1.x86_64.rpm | cpio -itv
rm -rf "$db"
```

### Install, upgrade, and remove

Documentation only; not run by the build or tests:

```sh
sudo dnf install ./target/packages/xudao-0.1.0-1.x86_64.rpm   # Fedora
sudo rpm -Uvh ./target/packages/xudao-0.1.0-1.x86_64.rpm     # generic RPM
sudo rpm -e xudao
```

A fresh install does not enable or start the service. Final removal stops and
disables it and keeps configuration/state.

## 6. Service privileges

All three packages install the existing
[`xudao.service`](../packaging/common/xudao.service) at
`/usr/lib/systemd/system/xudao.service`. The unit:

- runs as `User=xudao` / `Group=xudao`, never as root;
- grants only the ambient capabilities `CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE`, and `CAP_BPF`, with a matching
  `CapabilityBoundingSet=`;
- sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, and `UMask=0077`;
- keeps `PrivateDevices=no` and `ProtectKernelTunables=no` because the TUN
  datapath needs `/dev/net/tun` and writes the TUN `rp_filter`;
- uses `StateDirectory=xudao` for `/var/lib/xudao`.

The dedicated service-profile fixture models this non-root boundary: UID/GID
65534, exactly the four capabilities above (`0x8000003400`), `NoNewPrivileges`,
no file capabilities, and an 8 MiB memlock limit.

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

A root-only run does not cover it. A load or verifier rejection with these
capabilities is bounded `ebpf.load.verifier` (4 KiB tail), not
`ebpf.unavailable.cap`; only a permission failure with no verifier log maps to
the latter. Do not add capabilities, raise `LimitMEMLOCK`, or weaken the unit.

The unit sets `MALLOC_MMAP_THRESHOLD_=1048576` for the service and its children
only. This fixes glibc's `mmap` threshold at 1 MiB to reduce heap retention
after short-lived QUIC allocations. Other C libraries may ignore it.
See [how to disable the setting with a systemd drop-in](../packaging/README.md#glibc-mmap-threshold).

Relative HTTP provider cache paths in a `/etc/xudao` data directory resolve
below `/var/lib/xudao`, preserving subdirectories. File providers and local Geo
databases are inputs below `/etc/xudao`. Absolute provider cache paths are used
as written. Mihomo profiles with managed Geo sources use
`/var/lib/xudao/.xudao-geo/` for acquisition and scheduled refresh. When the
state directory is missing, acquisitions can create it with write access to
`/var/lib`. [Geo acquisition settings](config.md#automatic-acquisition-on-linux) · [ADR 0035](adr/0035-managed-mihomo-geo-data.md)

For SOCKS/HTTP-only deployments, remove the capabilities with a systemd
drop-in as described in [`packaging/README.md`](../packaging/README.md). The
packages do not add SELinux or AppArmor policy.

## 7. Reproducibility

All three builders export a `SOURCE_DATE_EPOCH` (HEAD commit time by default)
and a UTC/C locale. The Debian helper uses deterministic `tar`/`ar` ordering
and root-owned modes in the fallback path, and `dpkg-deb --root-owner-group`
plus `gzip -n` when `dpkg-deb` is available. The Arch helper builds a
deterministic source archive from the committed HEAD tree and lets `makepkg`
clamp payload timestamps and build metadata to `SOURCE_DATE_EPOCH`.

The RPM helper passes the epoch as both `BUILDTIME` and the payload mtime, sets
`BUILDHOST=reproducible`, and disables RPM post-install rewriting because the
payload is a prebuilt binary. With the same inputs, epoch, and tool versions,
two RPM builds are byte-identical.

Byte-identical Arch output also depends on the source archive, `Cargo.lock`
(the package builds with `--frozen`), `PACKAGER`, tool versions (including the
nightly toolchain and `bpf-linker`), and `SOURCE_DATE_EPOCH`. The object build
remaps the checkout path to `/xudao` in DWARF/BTF, so the embedded object does
not depend on the build directory. Use the same checkout, `Cargo.lock`,
`SOURCE_DATE_EPOCH`, `PACKAGER`, and tool versions when comparing builds. The
`.deb` and RPM producers can be compared with `sha256sum` when the same inputs,
epoch, and tool versions are used.

## 8. Validation commands

The repository does not run packaging in CI yet. Locally:

```sh
# Script syntax and lint.
sh -n packaging/debian/build-deb.sh packaging/debian/DEBIAN/postinst \
  packaging/debian/DEBIAN/prerm packaging/debian/DEBIAN/postrm \
  packaging/rpm/build-rpm.sh packaging/common/verify-ebpf-object.sh
shellcheck packaging/debian/build-deb.sh packaging/debian/validate-deb.sh \
  packaging/debian/DEBIAN/postinst packaging/debian/DEBIAN/prerm \
  packaging/debian/DEBIAN/postrm packaging/arch/build-arch.sh \
  packaging/rpm/build-rpm.sh packaging/common/verify-ebpf-object.sh

# Trusted object and its embedding (offline; the binary is never executed).
sh packaging/common/verify-ebpf-object.sh object target/ebpf/xudao-ebpf.o
sh packaging/common/verify-ebpf-object.sh embedded \
  target/ebpf/xudao-ebpf.o target/release/xudao

# Unit syntax. The verifier may warn that /usr/bin/xudao is absent on the build
# host; inspect the staged package for the real unit.
systemd-analyze verify packaging/common/xudao.service

# Real artifacts.
packaging/debian/build-deb.sh
packaging/debian/validate-deb.sh target/packages/xudao_0.1.0-1_amd64.deb
packaging/arch/build-arch.sh
packaging/rpm/build-rpm.sh
```

## 9. Translation status

Simplified Chinese translation pending; the short packaging summary in
[`README.zh-CN.md`](../README.zh-CN.md#打包) is updated, but this detailed guide
remains English-only. English is canonical; see [`docs/i18n.md`](i18n.md) for
the translation workflow.
