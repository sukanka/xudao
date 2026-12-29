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

## Configuration files

Debian, RPM and Arch install the [minimal TOML](../examples/minimal.toml) as
`/usr/share/xudao/config.toml.example` plus two annotated native TOML references:
[English](../examples/full.toml) and [Simplified Chinese](i18n/zh-CN/full.toml).
The Linux tarball puts `config.full.toml` and `config.full.zh-CN.toml` alongside
`minimal.toml`. Neither reference is the active config. [Prepare and check the
service config](../INSTALL.md#prepare-the-service-configuration) before starting.

## Publish a Linux release

1. Set `version` under `[workspace.package]` in `Cargo.toml` to `X.Y.Z` and
   refresh `Cargo.lock`. In `packaging/arch/PKGBUILD`, set `pkgver=X.Y.Z`
   and reset `pkgrel=1`.
2. Optionally add highlights as Markdown bullets without headings in
   `docs/releases/vX.Y.Z.md` and `docs/i18n/zh-CN/releases/vX.Y.Z.md`.
   CI automatically summarizes Conventional Commits since the previous reachable
   stable tag in English and Simplified Chinese.
3. Use the exact subject `release: vX.Y.Z` for the final commit, matching the
   workspace version. Push that commit as the tip of `master`. The Release
   workflow handles that push without the reusable regular CI and netns gates,
   creates the tag, and publishes the official GitHub release as
   [Latest](https://github.com/sukanka/xudao/releases/latest). No manual tag is
   needed.

Other pushes to `master` publish [nightly prereleases](https://github.com/sukanka/xudao/releases)
without changing Latest. The reusable CI and netns gates run in parallel with
packaging, and nightly publishing waits for both. Independent workflows such as
Android and Linux cross-builds may also run on the same push, but Release
neither waits for them nor is blocked by them. Tags use
`nightly-YYYY-MM-DDTHHMMSSZ-<sha>` (UTC commit time).
Package versions use `<Cargo version>.r<workflow run number>.g<7-char SHA>`.

## 1. Requirements

Build host:

- Linux with a POSIX shell and `git`. The eBPF object needs a nightly
  cargo/rustc with matching `rust-src` plus `bpf-linker`; the default
  daemon graph needs Rust 1.98+ for `aya`, while the lean graph keeps the Rust
  1.88 baseline. Build verification uses `python3` and `readelf` or
  `llvm-readelf`.
- Debian builds and validation require `python3` for the ELF header check.
  The builder uses `dpkg-deb` from `dpkg` (1.19 or newer for
  `--root-owner-group`) or falls back to `ar` and `tar`.
  `packaging/debian/validate-deb.sh` requires `dpkg-deb` and `tar`.
- Arch builds require `base-devel`, `makepkg`, `bsdtar` (libarchive), `cmp`, `git`,
  and the dependencies declared in [PKGBUILD](../packaging/arch/PKGBUILD).
  Run the builder as a regular user. By default, `makepkg` checks runtime and
  build dependencies through pacman, including package `provides`. Missing
  dependencies stop the build. The builder never installs them.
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
  of the forwarded TC path. It needs `nft_compat` and `xt_bpf`, which the
  packaged unit tries to load with a privileged `ExecStartPre=` helper on every
  start and restart, even when `ebpf.local_tcp` is disabled. Failure is
  nonfatal. The daemon keeps `ProtectKernelModules=yes` and never receives
  `CAP_SYS_MODULE`. `ebpf.local_tcp = true` with an empty `interfaces` list is
  valid, and `require` is scoped to the requested consumers. If
  `ebpf.local_tcp` is requested but the local-output hook is unavailable, it
  falls back to the normal local TCP redirect. `require = true` instead fails
  startup, or keeps the old configuration on reload. The privileged netns
  fixture passed. It requires preloaded modules and does not load or unload
  them, and exercises IPv4/IPv6 DIRECT, misses, TCP/UDP/53, reload retention,
  and cleanup.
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

For a cross-architecture Debian package, supply both `--arch ARCH` and
`--version VERSION`. The RPM builder uses the host architecture and rejects
a package whose RPM architecture differs from `uname -m`.

`SOURCE_DATE_EPOCH` defaults to the HEAD commit timestamp. Set it explicitly
when comparing builds:

```sh
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
```

## 3. Debian `.deb`

### Build

```sh
packaging/debian/build-deb.sh --version 0.2.6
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
  `uname -m`). Supported targets are `amd64`, `arm64`, `armhf`, `i386` and `riscv64`.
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

After any stripping, the builder checks the staged daemon's ELF class, byte
order and machine against `--arch`. Only native builds with no `--version`
run the input binary to read its version.

Because the default `Depends` comes from the binary's GLIBC symbols, build or
cross-compile against the oldest glibc you intend to support. A binary built on
a newer distribution will require that newer `libc6`.

The payload contains only:

| Path                                                         | Mode             | Purpose                  |
| ------------------------------------------------------------ | ---------------- | ------------------------ |
| `/usr/bin/xudao`                                             | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`                      | `0644 root:root` | unit for packages        |
| `/usr/lib/systemd/system/xudao-process@.socket`              | `0644 root:root` | process observer socket  |
| `/usr/lib/systemd/system/xudao-process@.service`             | `0644 root:root` | process observer service |
| `/usr/lib/systemd/system/user@.service.d/xudao-process.conf` | `0644 root:root` | observer login drop-in   |
| `/usr/lib/sysusers.d/xudao.conf`                             | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`                             | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`                       | `0644 root:root` | minimal config seed      |
| `/usr/share/xudao/config.full.toml`                          | `0644 root:root` | English TOML reference   |
| `/usr/share/xudao/config.full.zh-CN.toml`                    | `0644 root:root` | Chinese TOML reference   |
| `/usr/share/doc/xudao/copyright`                             | `0644 root:root` | GPL-3.0-only notice      |
| `/usr/share/doc/xudao/SOURCE-NOTICES.txt`                    | `0644 root:root` | vendored source notices  |
| `/usr/share/doc/xudao/changelog.Debian.gz`                   | `0644 root:root` | generated changelog      |

`/etc/xudao` and `/var/lib/xudao` are intentionally not in the payload.

### Inspect and validate

The package is never installed by the build or validation scripts:

```sh
packaging/debian/validate-deb.sh target/packages/xudao_0.2.6-1_amd64.deb
dpkg-deb --info target/packages/xudao_0.2.6-1_amd64.deb
dpkg-deb --contents target/packages/xudao_0.2.6-1_amd64.deb
```

The validator checks the extracted daemon's ELF header against the package's
`Architecture` field without running it. It also checks the control fields,
the exact payload, root ownership and
modes, `md5sums` coverage, the GPL notice, the sysusers/tmpfiles entries, the
unit's unprivileged user and ambient capabilities, and the config-preservation
logic in the maintainer scripts. It also rejects `/etc` or `/var` in the payload.

### Install, upgrade, and remove

The following commands are documentation only; they are not run by the build or
tests:

```sh
# Install or upgrade. The package seeds /etc/xudao/config.toml only on a fresh
# install and never replaces an existing file.
sudo apt install ./target/packages/xudao_0.2.6-1_amd64.deb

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
# For the next packaging-only change to the same upstream version
packaging/arch/build-arch.sh --pkgrel 2
```

Use `build-arch.sh --host-deps` only on non-Arch hosts with externally
provisioned dependencies, such as the Ubuntu runners for nightly builds.
The script runs `makepkg --nodeps` to skip the dependency check because pacman
does not manage those dependencies. Both modes compile from source, run
`check()`, and verify the eBPF object and package payload.

The version defaults to the `xudao` Cargo version. `--version` accepts an
ASCII letter or digit followed by letters, digits, `.`, `_`, `+` or `-`.
Hyphens become underscores in `pkgver`. The release defaults to `pkgrel` in
`packaging/arch/PKGBUILD`. Increase it for a packaging-only rebuild and reset
it to 1 for a new upstream version. `--pkgrel` takes a positive decimal integer
without leading zeros and changes only the staged recipe.

`build-arch.sh` archives the committed HEAD tree as `xudao-<pkgver>.tar.gz`
and stages [`xudao.install`](../packaging/arch/xudao.install) from the same
archive beside a private copy of `PKGBUILD`. It fills in `pkgver`, `pkgrel`
and `sha256sums`, then runs `makepkg --check --nosign`. `prepare()` fetches
locked Cargo dependencies. `build()` builds and verifies `target/ebpf/xudao-ebpf.o`,
then compiles the daemon with eBPF enabled by default. The builder verifies
the exact object bytes in both the release binary and the packaged payload
before publishing the package at

```
target/packages/xudao-<pkgver>-<pkgrel>-<arch>.pkg.tar.zst
```

`packaging/arch/PKGBUILD` is a source-package template. It has no committed
release archive, so running `makepkg` directly in `packaging/arch` is not
supported. The package is named `xudao`, conflicts with and replaces
`xudao-bin`, and takes its units and account definitions from `packaging/common/`.
The [configuration files](#configuration-files) come from the same source archive.

The build needs nightly Cargo and rustc, matching Rust sources and `bpf-linker`.
On a split nightly installation, `cargo-nightly` pulls in `rust-nightly`.
Check dependency resolution without installing anything with
`pacman -T glibc gcc-libs cargo-nightly rust-src-nightly bpf-linker binutils python`.
With the Cargo and nightly `build-std` dependencies cached, set
`CARGO_NET_OFFLINE=true` for a fully offline build. Set `TMPDIR` to an absolute
path on a filesystem with space for the Rust build if `/tmp` is small.
`CARGO_TARGET_DIR` can cache the daemon build across runs. Each build compiles
`xtask` privately because it records the location of its source tree.

The following files are owned by `root:root`.

| Path                                                         | Mode   | Purpose                  |
| ------------------------------------------------------------ | ------ | ------------------------ |
| `/usr/bin/xudao`                                             | `0755` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`                      | `0644` | unit                     |
| `/usr/lib/systemd/system/xudao-process@.socket`              | `0644` | process observer socket  |
| `/usr/lib/systemd/system/xudao-process@.service`             | `0644` | process observer service |
| `/usr/lib/systemd/system/user@.service.d/xudao-process.conf` | `0644` | observer login drop-in   |
| `/usr/lib/sysusers.d/xudao.conf`                             | `0644` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`                             | `0644` | config/state directories |
| `/usr/share/xudao/config.toml.example`                       | `0644` | minimal config seed      |
| `/usr/share/xudao/config.full.toml`                          | `0644` | English TOML reference   |
| `/usr/share/xudao/config.full.zh-CN.toml`                    | `0644` | Chinese TOML reference   |
| `/usr/share/licenses/xudao/LICENSE`                          | `0644` | GPL-3.0-only text        |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt`               | `0644` | vendored source notices  |

Systemd's pacman hooks apply the sysusers and tmpfiles files. The package
ships no files under `/etc` or `/var`. On install and upgrade, `xudao.install`
only prints advice. It never looks up a UID, edits configuration or manages units.

### Inspect and validate

`makepkg` runs `check()` even when its local `BUILDENV` disables checks. It
runs the newly built release binary with `--version` and `check -d` using a
private temporary data directory. The shipped `examples/minimal.toml` must
pass and a config with `version = 0` must fail with the expected error. These
checks are offline and start no listeners or services.

Before publication `build-arch.sh` checks the filename and `.PKGINFO` against
the selected version, release and host architecture. It also verifies the exact
payload, ownership, modes, ELF header, absence of `/etc` and `/var`, service
user and capabilities, and the sysusers and tmpfiles entries. The packaged
`.INSTALL` must match the committed `xudao.install` byte for byte.
For example, inspect a local rebuild with these commands.

```sh
candidate=./target/packages/xudao-0.2.6-1-x86_64.pkg.tar.zst
bsdtar -xOf "$candidate" .PKGINFO
bsdtar -xOf "$candidate" .INSTALL
bsdtar -tvf "$candidate"
```

Run the [offline Linux soak test](linux-soak.md) on the extracted binary to
check reloads and provider recovery before installation.

### Install, upgrade, roll back, and remove

The following steps are operator actions. The builder and package do not
install a live configuration or enable, start, reload or restart `xudao.service`.
On **first install only**, use `sudo pacman -U "$candidate"`. Once the pacman
hooks have created the account and directories, seed the example only if the
config is absent. The CLI infers the format from the filename, so give the
copy a `.toml` extension. Edit it and validate it before starting the service.

```sh
if sudo test ! -e /etc/xudao/config.toml && sudo test ! -L /etc/xudao/config.toml; then
    sudo install -o xudao -g xudao -m0600 \
      /usr/share/xudao/config.toml.example /etc/xudao/config.toml
fi
sudoedit /etc/xudao/config.toml
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

**Optional process names in an existing session.** Starting `xudao.service`
does not start `xudao-process@<uid>.socket`. The packaged drop-in pulls in this
socket when systemd starts a new user manager (`user@<uid>.service`). If yours
was already running at install or upgrade, you can start the socket for
[process names](linux-process.md) on new connections. Run the command from
your non-root login shell so `$(id -u)` expands before `sudo` runs.

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

Systemd starts `xudao-process@<uid>.service` on demand.

For an **upgrade**, keep the previous package and secure backups of
`/etc/xudao` and `/var/lib/xudao`. Check the current config with the **candidate
binary** extracted from a trusted local package. The installed `/usr/bin/xudao`
still belongs to the old release. Use an executable temporary filesystem that
`xudao` can traverse. Run `check --offline` as the service account in the
unit's working directory. Use the unit's actual `-d` and `-f` if overridden.
The packaged `-d /etc/xudao` keeps relative file providers under `/etc/xudao`
and resolves relative HTTP caches, managed geo data and the CLI profile under
`/var/lib/xudao`.

```sh
previous=./target/packages/xudao-0.2.3-1-x86_64.pkg.tar.zst
check_arch_package() (
    work=$(mktemp -d /var/tmp/xudao-check.XXXXXX) || exit 1
    trap 'rm -rf -- "$work"' EXIT
    bsdtar -xOf "$1" usr/bin/xudao >"$work/xudao" &&
        chmod 0755 "$work/xudao" && chmod 0711 "$work" &&
        sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
            "$work/xudao" check --offline -d /etc/xudao -f /etc/xudao/config.toml
)
check_arch_package "$candidate" && sudo pacman -U "$candidate"
```

Offline validation reads the configured profile snapshots and validates the
engine without remote requests, listeners, cache writes or profile updates.
Direct and routed HTTP providers both need valid cached bodies. Provider
caches are selected by path, so verify their origin when changing a subscription
URL. Local geo files take precedence. A managed mihomo database must match its
`geox-url` source, even for DNS-only GeoSite use. The check cannot verify
freshness, connectivity, write access or kernel prerequisites. If data is missing, verify
paths and permissions, supply trusted local files or deliberately seed caches
with a trusted online load, then repeat the offline check. Ordinary `check`
can download and publish data and may defer unavailable providers.

For a [mihomo import](cli.md#run), add `--strict` beside `--offline` to
reject all configuration load warnings, including ignored routing options.
Warnings appear on stderr even with logging disabled. `--strict` alone can
fetch and stage downloads, but warning rejection leaves them unpublished.

For a **rollback**, restore compatible configuration and state from backup if
needed, stopping the service before restoring live files. Check with the
previous binary and install that exact archive. If it lacks `--offline`, let
the command fail. Validate that version in an isolated environment with copies
of the inputs and networking disabled. Avoid an automatic fallback to plain
`check` against live data.

```sh
check_arch_package "$previous" && sudo pacman -U "$previous"
```

If validation fails, leave the installed package in place and resolve the
error. After a successful transaction, explicitly run
`sudo systemctl restart xudao.service` when ready to switch binaries and check
`systemctl status xudao.service`. A configuration reload keeps the running binary.

To remove the package, stop the service and run `sudo pacman -R xudao`.
Pacman leaves `/etc/xudao` and `/var/lib/xudao` in place. Back up any
credentials before removing these directories manually.

## 5. RPM package

### Build

```sh
packaging/rpm/build-rpm.sh --version 0.2.6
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

| Path                                                         | Mode             | Purpose                  |
| ------------------------------------------------------------ | ---------------- | ------------------------ |
| `/usr/bin/xudao`                                             | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service`                      | `0644 root:root` | unit                     |
| `/usr/lib/systemd/system/xudao-process@.socket`              | `0644 root:root` | process observer socket  |
| `/usr/lib/systemd/system/xudao-process@.service`             | `0644 root:root` | process observer service |
| `/usr/lib/systemd/system/user@.service.d/xudao-process.conf` | `0644 root:root` | observer login drop-in   |
| `/usr/lib/sysusers.d/xudao.conf`                             | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`                             | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`                       | `0644 root:root` | minimal config seed      |
| `/usr/share/xudao/config.full.toml`                          | `0644 root:root` | English TOML reference   |
| `/usr/share/xudao/config.full.zh-CN.toml`                    | `0644 root:root` | Chinese TOML reference   |
| `/usr/share/licenses/xudao/LICENSE`                          | `0644 root:root` | GPL-3.0-only text        |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt`               | `0644 root:root` | vendored source notices  |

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
rpm --dbpath "$db" -qp --info target/packages/xudao-0.2.6-1.x86_64.rpm
rpm --dbpath "$db" -qpl target/packages/xudao-0.2.6-1.x86_64.rpm
rpm --dbpath "$db" -qp --scripts target/packages/xudao-0.2.6-1.x86_64.rpm
rpm2cpio target/packages/xudao-0.2.6-1.x86_64.rpm | cpio -itv
rm -rf "$db"
```

### Install, upgrade, and remove

Documentation only; not run by the build or tests:

```sh
sudo dnf install ./target/packages/xudao-0.2.6-1.x86_64.rpm   # Fedora
sudo rpm -Uvh ./target/packages/xudao-0.2.6-1.x86_64.rpm     # generic RPM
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
- preloads `nft_compat` and `xt_bpf` on every start and restart with a fully
  privileged `ExecStartPre=-+/sbin/modprobe -a nft_compat xt_bpf` helper, even
  when `ebpf.local_tcp` is disabled. Helper failure is nonfatal. The daemon
  keeps `ProtectKernelModules=yes` and no `CAP_SYS_MODULE`.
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

For SOCKS/HTTP-only deployments, remove the capabilities and reset the module
preload helper with a systemd drop-in as described in
[`packaging/README.md`](../packaging/README.md). The packages do not add
SELinux or AppArmor policy.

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
nightly toolchain and `bpf-linker`), and `SOURCE_DATE_EPOCH`. The Arch recipe
sets `CARGO_PROFILE_RELEASE_TRIM_PATHS=all` for `cargo xtask ebpf build` to
keep temporary source paths out of the embedded object's DWARF and BTF.
Use the same checkout, `Cargo.lock`, `SOURCE_DATE_EPOCH`, `PACKAGER` and tool
versions when comparing builds. Compare `.deb` and RPM artifacts built with
the same inputs, epoch and tool versions using `sha256sum`.

## 8. Validation commands

Run the following checks locally.

```sh
# Script syntax and lint.
sh -n packaging/debian/build-deb.sh packaging/debian/DEBIAN/postinst \
  packaging/debian/DEBIAN/prerm packaging/debian/DEBIAN/postrm \
  packaging/rpm/build-rpm.sh packaging/common/verify-ebpf-object.sh
shellcheck packaging/debian/build-deb.sh packaging/debian/validate-deb.sh \
  packaging/debian/DEBIAN/postinst packaging/debian/DEBIAN/prerm \
  packaging/debian/DEBIAN/postrm packaging/arch/*.sh \
  packaging/rpm/build-rpm.sh packaging/common/verify-ebpf-object.sh
bash -n packaging/arch/PKGBUILD
sh -n packaging/arch/xudao.install
shellcheck packaging/arch/xudao.install
sh packaging/arch/build-arch.test.sh

# Trusted object and its embedding (offline; the binary is never executed).
sh packaging/common/verify-ebpf-object.sh object target/ebpf/xudao-ebpf.o
sh packaging/common/verify-ebpf-object.sh embedded \
  target/ebpf/xudao-ebpf.o target/release/xudao

# Unit syntax. The verifier may warn that /usr/bin/xudao is absent on the build
# host; inspect the staged package for the real unit.
systemd-analyze verify packaging/common/xudao.service

# Real artifacts.
packaging/debian/build-deb.sh
packaging/debian/validate-deb.sh target/packages/xudao_0.2.6-1_amd64.deb
packaging/arch/build-arch.sh
packaging/rpm/build-rpm.sh
```

## 9. Translation status

The [Simplified Chinese guide](i18n/zh-CN/packaging-linux.md) covers publishing
and Arch packaging (section 4). Translation of the remaining sections is
pending. English is canonical. See [the translation workflow](i18n.md).
