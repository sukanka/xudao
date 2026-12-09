#!/bin/sh
# Build an Arch package from an existing release binary.
#
# makepkg performs the package assembly in a temporary staging directory. The
# result is inspected before it is copied to target/packages; it is never
# installed. The PKGBUILD is a local binary-package template: build-arch.sh
# supplies the binary and support files, replaces pkgver and sha256sums, and
# runs makepkg. No source archive or prebuilt package is committed.
set -eu
umask 022
export TZ=UTC
export LC_ALL=C

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "$script_dir/../.." && pwd)

binary="$repo_root/target/release/xudao"
config="$repo_root/examples/minimal.toml"
unit="$repo_root/packaging/systemd/xudao.service"
output_dir="$repo_root/target/packages"
version=""

usage() {
    cat <<'EOF'
Usage: build-arch.sh [options]

Build a binary pacman package from target/release/xudao without installing it.

Options:
  --binary PATH     Release binary (default: target/release/xudao)
  --config PATH     Example configuration (default: examples/minimal.toml)
  --unit PATH       systemd unit (default: packaging/systemd/xudao.service)
  --output DIR      Output directory (default: target/packages)
  --version VERSION Package version (default: binary --version)
  -h, --help        Show this help

Environment:
  SOURCE_DATE_EPOCH Reproducible build timestamp (default: HEAD commit time)
  PACKAGER          Package maintainer (default: git user.name/user.email)
  PKGEXT            Package extension (forced to .pkg.tar.zst)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
    --binary)
        binary=$2
        shift 2
        ;;
    --config)
        config=$2
        shift 2
        ;;
    --unit)
        unit=$2
        shift 2
        ;;
    --output)
        output_dir=$2
        shift 2
        ;;
    --version)
        version=$2
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        echo "unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
done

[ -f "$binary" ] && [ -x "$binary" ] || {
    echo "error: release binary not found or not executable: $binary" >&2
    echo "build it with: cargo build --release -p xudao" >&2
    exit 1
}
[ -f "$config" ] || {
    echo "error: config not found: $config" >&2
    exit 1
}
[ -f "$unit" ] || {
    echo "error: systemd unit not found: $unit" >&2
    exit 1
}
command -v makepkg >/dev/null 2>&1 || {
    echo "error: makepkg is required" >&2
    exit 1
}
command -v bsdtar >/dev/null 2>&1 || {
    echo "error: bsdtar (libarchive) is required for inspection" >&2
    exit 1
}
if [ "$(id -u)" -eq 0 ]; then
    echo "error: makepkg must not run as root" >&2
    exit 1
fi

if [ -z "$version" ]; then
    version=$("$binary" --version 2>/dev/null | awk 'NR == 1 { print $NF }')
fi
[ -n "$version" ] || {
    echo "error: cannot determine version; pass --version" >&2
    exit 1
}
pkgver=$(printf '%s' "$version" | tr '-' '_')

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$repo_root" log -1 --format=%ct 2>/dev/null || date +%s)
fi
case "$SOURCE_DATE_EPOCH" in
'' | *[!0-9]*)
    echo "error: SOURCE_DATE_EPOCH must be a non-negative integer" >&2
    exit 1
    ;;
esac
export SOURCE_DATE_EPOCH
export PKGEXT='.pkg.tar.zst'

if [ -z "${PACKAGER:-}" ]; then
    git_name=$(git -C "$repo_root" config user.name 2>/dev/null || true)
    git_email=$(git -C "$repo_root" config user.email 2>/dev/null || true)
    if [ -n "$git_name" ] && [ -n "$git_email" ]; then
        PACKAGER="$git_name <$git_email>"
    fi
fi
[ -n "${PACKAGER:-}" ] || {
    echo "error: set PACKAGER to a non-empty package maintainer" >&2
    exit 1
}
export PACKAGER

stage=$(mktemp -d "${TMPDIR:-/tmp}/xudao-arch.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM

cp "$binary" "$stage/xudao"
chmod 0755 "$stage/xudao"
cp "$unit" "$stage/xudao.service"
cp "$script_dir/../common/xudao.sysusers" "$stage/xudao.sysusers"
cp "$script_dir/../common/xudao.tmpfiles" "$stage/xudao.tmpfiles"
cp "$config" "$stage/config.toml.example"
cp "$repo_root/LICENSE" "$stage/LICENSE"
cp "$script_dir/PKGBUILD" "$stage/PKGBUILD"
cp "$script_dir/xudao.install" "$stage/xudao.install"
sed -i.bak "s|^pkgver=.*|pkgver=$pkgver|" "$stage/PKGBUILD"
sums=$(cd "$stage" && sha256sum xudao xudao.service xudao.sysusers \
    xudao.tmpfiles config.toml.example LICENSE |
    awk '{ printf "%s\047%s\047", sep, $1; sep = " " }')
sed -i.bak "s|^sha256sums=.*|sha256sums=($sums)|" "$stage/PKGBUILD"
rm -f "$stage/PKGBUILD.bak"

(
    cd "$stage"
    makepkg --nodeps --nocheck --noconfirm --nosign
)

pkg_file=$(find "$stage" -maxdepth 1 -type f -name '*.pkg.tar.*' -print -quit)
[ -n "$pkg_file" ] || {
    echo "error: makepkg produced no package" >&2
    exit 1
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pkg_info=$(bsdtar -xOf "$pkg_file" .PKGINFO)
for expected in \
    'pkgname = xudao-bin' \
    'pkgver = '"$pkgver"'-1' \
    'arch = '"$(uname -m)" \
    'url = https://github.com/sukanka/xudao' \
    'license = GPL-3.0-only' \
    'depend = glibc' \
    'depend = gcc-libs' \
    'provides = xudao' \
    'conflict = xudao' \
    'packager = '"$PACKAGER"; do
    printf '%s\n' "$pkg_info" | grep -qxF "$expected" ||
        fail "unexpected .PKGINFO: missing '$expected'"
done

contents=$(bsdtar -tf "$pkg_file")
printf '%s\n' "$contents" | grep -qx '.INSTALL' || fail "missing .INSTALL"
for path in \
    usr/bin/xudao \
    usr/lib/systemd/system/xudao.service \
    usr/lib/sysusers.d/xudao.conf \
    usr/lib/tmpfiles.d/xudao.conf \
    usr/share/xudao/config.toml.example \
    usr/share/licenses/xudao/LICENSE; do
    printf '%s\n' "$contents" | grep -qx "$path" || fail "missing $path"
done
if printf '%s\n' "$contents" | grep -Eq '^(etc|var)/'; then
    fail "package payload must not include /etc or /var"
fi

listing=$(bsdtar -tvf "$pkg_file")
binary_line=$(printf '%s\n' "$listing" | grep ' usr/bin/xudao$' || true)
case "$binary_line" in
-rwxr-xr-x*root*root*) ;;
*) fail "binary must be root:root mode 0755" ;;
esac
for path in \
    usr/lib/systemd/system/xudao.service \
    usr/lib/sysusers.d/xudao.conf \
    usr/lib/tmpfiles.d/xudao.conf \
    usr/share/xudao/config.toml.example \
    usr/share/licenses/xudao/LICENSE; do
    line=$(printf '%s\n' "$listing" | grep " $path$" || true)
    case "$line" in
    -rw-r--r--*root*root*) ;;
    *) fail "$path must be root:root mode 0644" ;;
    esac
done

unit_text=$(bsdtar -xOf "$pkg_file" usr/lib/systemd/system/xudao.service)
for expected in \
    'User=xudao' \
    'Group=xudao' \
    'ExecStart=/usr/bin/xudao run --directory /etc/xudao --config /etc/xudao/config.toml' \
    'NoNewPrivileges=yes' \
    'ProtectSystem=strict' \
    'PrivateDevices=no' \
    'ProtectKernelTunables=no' \
    'StateDirectory=xudao' \
    'StateDirectoryMode=0700' \
    'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF' \
    'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF'; do
    printf '%s\n' "$unit_text" | grep -qxF "$expected" || fail "unit missing: $expected"
done
if printf '%s\n' "$unit_text" | grep -qx 'User=root'; then
    fail "unit must not run as root"
fi

sysusers=$(bsdtar -xOf "$pkg_file" usr/lib/sysusers.d/xudao.conf)
printf '%s\n' "$sysusers" | grep -q '^u xudao ' || fail "sysusers must create xudao"
printf '%s\n' "$sysusers" | grep -q '/var/lib/xudao' || fail "sysusers must use /var/lib/xudao"

tmpfiles=$(bsdtar -xOf "$pkg_file" usr/lib/tmpfiles.d/xudao.conf)
for expected in \
    'd /etc/xudao 0700 xudao xudao -' \
    'd /var/lib/xudao 0700 xudao xudao -'; do
    printf '%s\n' "$tmpfiles" | grep -qxF "$expected" || fail "tmpfiles missing: $expected"
done

install_text=$(bsdtar -xOf "$pkg_file" .INSTALL)
printf '%s\n' "$install_text" | grep -qF '[ ! -e /etc/xudao/config.toml ]' ||
    fail ".INSTALL must seed config only on a fresh install"
printf '%s\n' "$install_text" | grep -qF 'post_upgrade' ||
    fail ".INSTALL must handle upgrades"
printf '%s\n' "$install_text" | grep -qF 'try-restart xudao.service' ||
    fail ".INSTALL must restart an existing service on upgrade"

mkdir -p "$output_dir"
output_dir=$(CDPATH='' cd -- "$output_dir" && pwd)
dest="$output_dir/$(basename "$pkg_file")"
cp "$pkg_file" "$dest"

printf 'Built %s\n' "$dest"
