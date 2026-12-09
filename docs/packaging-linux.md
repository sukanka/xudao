# Linux distribution packages

Status: Debian `.deb` and Arch pacman recipes are available under
[`packaging/`](../packaging/). The manual, systemd-based installation remains
[`packaging/README.md`](../packaging/README.md); this document covers the
distribution package helpers. The two recipes consume an existing release
binary and never install, enable, start, or publish a package.

The recipes deliberately do not ship a binary, package, or source archive in
Git. Both builders require `target/release/xudao` (or `--binary PATH`) and write
their output to `target/packages/`, which is already ignored by Git.

> `packaging/README.md` predates these recipes and still says that no distro
> package metadata is provided. That note is superseded by this document; the
> manual install layout and the systemd unit remain authoritative.

## 1. Requirements

Build host:

- Linux with a POSIX shell, `git`, and the Rust toolchain used by the project
  (edition 2024). The release binary is normally built with
  `cargo build --release -p xudao`.
- Debian package: `dpkg-deb` from `dpkg` (1.19 or newer for
  `--root-owner-group`). The builder falls back to `ar` and `tar` when
  `dpkg-deb` is absent, but `packaging/debian/validate-deb.sh` needs
  `dpkg-deb`.
- Arch package: `makepkg` and `bsdtar` (libarchive). `makepkg` refuses to run
  as root.
- Optional: `objdump`/`strip` from binutils (`objdump` is used to derive the
  glibc dependency floor; stripping is best-effort), `shellcheck`, `xz`, `gzip`,
  and `zstd`.

Runtime requirements are unchanged from the manual guide:

- Linux 6.18 or newer.
- systemd with ambient capabilities and `StateDirectory=` support (245 or newer
  recommended).
- Transparent TPROXY/TUN mode needs the `nft` and `ip` binaries, a usable
  `/dev/net/tun`, and the kernel nftables/policy-routing options described in
  [`packaging/README.md`](../packaging/README.md).
- The optional eBPF DIRECT path needs a binary built with the `ebpf` feature, a
  kernel with BTF at `/sys/kernel/btf/vmlinux`, `CAP_BPF` plus `CAP_NET_ADMIN`,
  and `tc` from iproute2.
- Non-transparent SOCKS/HTTP mode needs no capabilities and no helper binaries.

## 2. Build the release binary

The packages do not compile Rust. Build the binary first, with or without the
optional eBPF object:

```sh
cargo build --release -p xudao

# Optional: build and embed the eBPF object.
cargo xtask ebpf build
cargo build --release -p xudao --features ebpf
```

Both builders default to `target/release/xudao`. Use `--binary PATH` to package
a binary from another location, for example a cross-compiled or previously
built release.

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

# Purge. Unmodified seeded configuration and /var/lib/xudao are removed; a
# modified /etc/xudao/config.toml is preserved and reported.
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

The script copies the binary and support files into a temporary `makepkg`
staging directory, replaces `pkgver` and `sha256sums`, and writes:

```
target/packages/xudao-bin-<version>-<pkgrel>-<arch>.pkg.tar.zst
```

`packaging/arch/PKGBUILD` is a local binary-package template. It has no source
URL or committed archive; running `makepkg` directly in `packaging/arch` is not
supported because the binary and support files are supplied by the wrapper. The
package is named `xudao-bin`, provides `xudao`, and conflicts with `xudao`.

The payload contains:

| Path                                    | Mode             | Purpose                  |
| --------------------------------------- | ---------------- | ------------------------ |
| `/usr/bin/xudao`                        | `0755 root:root` | daemon                   |
| `/usr/lib/systemd/system/xudao.service` | `0644 root:root` | unit                     |
| `/usr/lib/sysusers.d/xudao.conf`        | `0644 root:root` | service account          |
| `/usr/lib/tmpfiles.d/xudao.conf`        | `0644 root:root` | config/state directories |
| `/usr/share/xudao/config.toml.example`  | `0644 root:root` | sample config            |
| `/usr/share/licenses/xudao/LICENSE`     | `0644 root:root` | GPL-3.0-only text        |

`/etc/xudao` and `/var/lib/xudao` are not in the payload. The package uses the
`xudao.install` hook to create them.

### Inspect and validate

`build-arch.sh` validates the package before copying it to the output
directory. It checks `.PKGINFO`, the payload list, root ownership and modes, the
absence of `/etc` and `/var`, the unit's unprivileged user and ambient
capabilities, the sysusers/tmpfiles entries, and the install-hook
config-preservation logic. To inspect it again:

```sh
bsdtar -xOf target/packages/xudao-bin-0.1.0-1-x86_64.pkg.tar.zst .PKGINFO
bsdtar -tvf target/packages/xudao-bin-0.1.0-1-x86_64.pkg.tar.zst
bsdtar -xOf target/packages/xudao-bin-0.1.0-1-x86_64.pkg.tar.zst .INSTALL
```

### Install, upgrade, and remove

Documentation only; not run by the build or tests:

```sh
sudo pacman -U ./target/packages/xudao-bin-0.1.0-1-x86_64.pkg.tar.zst
sudo pacman -R xudao-bin
```

`post_install` creates the account and directories, seeds the example config
only when `/etc/xudao/config.toml` is missing, and reloads systemd. It does not
enable or start the service. `post_upgrade` repairs root ownership left by a
manual run, keeps mode `0600`, and restarts an already-running service.
`pre_remove` stops and disables the service. Removing the package keeps
`/etc/xudao` and `/var/lib/xudao`; remove them manually if they are no longer
wanted. Back up `/etc/xudao/config.toml` first, because it may contain
credentials.

## 5. Service privileges

Both packages install the existing
[`xudao.service`](../packaging/systemd/xudao.service) at
`/usr/lib/systemd/system/xudao.service`. The unit:

- runs as `User=xudao` / `Group=xudao`, never as root;
- grants only the ambient capabilities `CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE`, and `CAP_BPF`, with a matching
  `CapabilityBoundingSet=`;
- sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, and `UMask=0077`;
- keeps `PrivateDevices=no` and `ProtectKernelTunables=no` because the TUN
  datapath needs `/dev/net/tun` and writes the TUN `rp_filter`;
- uses `StateDirectory=xudao` for `/var/lib/xudao`.

For SOCKS/HTTP-only deployments, remove the capabilities with a systemd
drop-in as described in [`packaging/README.md`](../packaging/README.md). The
packages do not add SELinux or AppArmor policy.

## 6. Reproducibility

Both builders export a `SOURCE_DATE_EPOCH` (HEAD commit time by default) and a
UTC/C locale. The Debian helper uses deterministic `tar`/`ar` ordering and
root-owned modes in the fallback path, and `dpkg-deb --root-owner-group` plus
`gzip -n` when `dpkg-deb` is available. The Arch helper lets `makepkg` clamp
payload timestamps and build metadata to `SOURCE_DATE_EPOCH`.

Byte-identical Arch output also depends on the build directory and `PACKAGER`
recorded in `.BUILDINFO`; use the same path, `PACKAGER`, tool versions, and
`SOURCE_DATE_EPOCH` when comparing builds. The `.deb` producer can be compared
with `sha256sum` when the same inputs, epoch, and `dpkg-deb` version are used.

## 7. Validation commands

The repository does not run packaging in CI yet. Locally:

```sh
# Script syntax and lint.
sh -n packaging/debian/DEBIAN/postinst \
  packaging/debian/DEBIAN/prerm packaging/debian/DEBIAN/postrm \
  packaging/arch/xudao.install
shellcheck packaging/debian/build-deb.sh packaging/debian/validate-deb.sh \
  packaging/debian/DEBIAN/postinst packaging/debian/DEBIAN/prerm \
  packaging/debian/DEBIAN/postrm packaging/arch/build-arch.sh \
  packaging/arch/xudao.install

# Unit syntax. The verifier may warn that /usr/bin/xudao is absent on the build
# host; inspect the staged package for the real unit.
systemd-analyze verify packaging/systemd/xudao.service

# Real artifacts.
packaging/debian/build-deb.sh
packaging/debian/validate-deb.sh target/packages/xudao_0.1.0-1_amd64.deb
packaging/arch/build-arch.sh
```

## 8. Translation status

Simplified Chinese translation pending. English is canonical; see
[`docs/i18n.md`](i18n.md) for the translation workflow.
