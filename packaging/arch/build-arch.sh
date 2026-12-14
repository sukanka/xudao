#!/bin/sh
# Build an Arch source package from the committed repository tree.
#
# build-arch.sh archives the committed HEAD tree, fills in the PKGBUILD version,
# release and checksum, and runs makepkg in a temporary staging directory. makepkg
# compiles the crate and the generic eBPF object from source; the finished
# package is inspected, including an exact-byte check that its daemon embeds the
# object built in the source tree, before it is copied to target/packages. It is
# never installed. No source archive or prebuilt package is committed.
set -eu
umask 022
export TZ=UTC
export LC_ALL=C

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "$script_dir/../.." && pwd)

pkgname=xudao
template="$script_dir/PKGBUILD"
output_dir="$repo_root/target/packages"
version=""
pkgrel=$(sed -n 's/^pkgrel=//p' "$template")
host_deps=0

usage() {
    cat <<'EOF'
Usage: build-arch.sh [options]

Build a source pacman package for xudao without installing it. The script
archives the committed HEAD tree and compiles it inside makepkg.

Options:
  --output DIR      Output directory (default: target/packages)
  --version VERSION Package version (default: cargo pkgid -p xudao)
  --pkgrel N        Positive package release number (default: PKGBUILD)
  --host-deps       Use host-provided dependencies and skip pacman dependency checks
  -h, --help        Show this help

Environment:
  SOURCE_DATE_EPOCH Reproducible build timestamp (default: HEAD commit time)
  PACKAGER          Package maintainer (default: git user.name/user.email)
  PKGEXT            Package extension (forced to .pkg.tar.zst)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
    --output | --version | --pkgrel)
        case "${2:-}" in
        '' | --* | -h)
            echo "error: $1 requires a value" >&2
            exit 2
            ;;
        esac
        case "$1" in
        --output) output_dir=$2 ;;
        --version) version=$2 ;;
        --pkgrel) pkgrel=$2 ;;
        esac
        shift 2
        ;;
    --host-deps)
        host_deps=1
        shift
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

case "$pkgrel" in
'' | 0* | *[!0-9]*)
    echo "error: pkgrel must be a positive integer without leading zeros" >&2
    exit 2
    ;;
esac

if [ -z "$version" ]; then
    pkgid=$(cd "$repo_root" && cargo pkgid --locked -p xudao) || {
        echo "error: cannot determine the package version. Specify --version" >&2
        exit 1
    }
    version=${pkgid##*#}
fi
# The normalized version becomes an archive path and an unquoted Bash assignment.
case "$version" in
'' | [!A-Za-z0-9]* | *[!A-Za-z0-9._+-]*)
    echo "error: version must start with an ASCII letter or digit and contain only letters, digits, '.', '_', '+' or '-'" >&2
    exit 2
    ;;
esac
pkgver=$(printf '%s' "$version" | tr '-' '_')

require_tools() {
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "error: $tool is required" >&2
            exit 1
        }
    done
}

require_tools makepkg bsdtar cargo cmp
if [ "$host_deps" -eq 1 ]; then
    # The recipe's xtask checks nightly Cargo and rustc, rust-src and bpf-linker.
    require_tools fakeroot zstd git cc ar strip readelf python3
fi
if [ "$(id -u)" -eq 0 ]; then
    echo "error: makepkg must not run as root" >&2
    exit 1
fi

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

# The source archive comes from HEAD, not the working tree, so uncommitted
# edits are not packaged silently. Warn when the checkout is dirty.
if ! git -C "$repo_root" diff --quiet ||
    ! git -C "$repo_root" diff --cached --quiet; then
    echo "warning: working tree has uncommitted changes; the source archive is built from HEAD" >&2
fi
# Extract the committed tree under $stage/source. Do not use $stage/src:
# makepkg owns BUILDDIR/src and extracts the source archive there itself.
mkdir -p "$stage/source"
git -C "$repo_root" archive --format=tar \
    --prefix="$pkgname-$pkgver/" HEAD |
    tar -xf - -C "$stage/source"

tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
    --numeric-owner -czf "$stage/$pkgname-$pkgver.tar.gz" \
    -C "$stage/source" "$pkgname-$pkgver"

# makepkg looks for the scriptlet beside PKGBUILD before unpacking the source.
install_script="$stage/source/$pkgname-$pkgver/packaging/arch/xudao.install"
cp "$install_script" "$stage/xudao.install"

archive_sha=$(sha256sum <"$stage/$pkgname-$pkgver.tar.gz" | awk '{ print $1 }')
sed -e "s|^pkgver=.*|pkgver=$pkgver|" \
    -e "s|^pkgrel=.*|pkgrel=$pkgrel|" \
    -e "s|^sha256sums=.*|sha256sums=('$archive_sha')|" \
    "$template" >"$stage/PKGBUILD"

arch=$(uname -m)
(
    cd "$stage"
    set -- --check --nosign
    if [ "$host_deps" -eq 1 ]; then
        export CARCH="$arch"
        set -- "$@" --nodeps
    fi
    PKGDEST="$PWD" SRCDEST="$PWD" BUILDDIR="$PWD" LOGDEST="$PWD" SRCPKGDEST="$PWD" \
        makepkg "$@"
)

pkg_file="$stage/$pkgname-$pkgver-$pkgrel-$arch$PKGEXT"
[ -f "$pkg_file" ] || {
    echo "error: makepkg did not produce $pkg_file" >&2
    exit 1
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pkg_info=$(bsdtar -xOf "$pkg_file" .PKGINFO)
for expected in \
    'pkgname = xudao' \
    "pkgver = $pkgver-$pkgrel" \
    "arch = $arch" \
    'url = https://github.com/sukanka/xudao' \
    'license = GPL-3.0-only' \
    'depend = glibc' \
    'depend = gcc-libs' \
    'packager = '"$PACKAGER"; do
    printf '%s\n' "$pkg_info" | grep -qxF "$expected" ||
        fail "unexpected .PKGINFO: missing '$expected'"
done

listing=$(bsdtar -tvf "$pkg_file")

if printf '%s\n' "$listing" | awk '{ print $NF }' | grep -Eq '^(etc|var)/'; then
    fail "package payload must not include /etc or /var"
fi

# Require one scriptlet alongside the payload, ignoring other makepkg metadata.
actual_payload=$(printf '%s\n' "$listing" |
    grep -v '^d' |
    awk '$NF == ".INSTALL" || $NF !~ /^\./ { print $NF }' |
    LC_ALL=C sort)
expected_payload=$(printf '%s\n' \
    .INSTALL \
    usr/bin/xudao \
    usr/lib/systemd/system/xudao.service \
    usr/lib/systemd/system/xudao-process@.socket \
    usr/lib/systemd/system/xudao-process@.service \
    usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    usr/lib/sysusers.d/xudao.conf \
    usr/lib/tmpfiles.d/xudao.conf \
    usr/share/xudao/config.toml.example \
    usr/share/xudao/config.full.toml \
    usr/share/xudao/config.full.zh-CN.toml \
    usr/share/licenses/xudao/LICENSE \
    usr/share/licenses/xudao/SOURCE-NOTICES.txt | LC_ALL=C sort)
[ "$actual_payload" = "$expected_payload" ] ||
    fail "unexpected package payload:
$actual_payload"

bsdtar -xOf "$pkg_file" .INSTALL >"$stage/packaged.install" || fail "cannot read .INSTALL"
cmp -s "$install_script" "$stage/packaged.install" ||
    fail ".INSTALL differs from the committed xudao.install"

binary_line=$(printf '%s\n' "$listing" | grep ' usr/bin/xudao$' || true)
case "$binary_line" in
-rwxr-xr-x*root*root*) ;;
*) fail "binary must be root:root mode 0755" ;;
esac
for path in \
    usr/lib/systemd/system/xudao.service \
    usr/lib/systemd/system/xudao-process@.socket \
    usr/lib/systemd/system/xudao-process@.service \
    usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    usr/lib/sysusers.d/xudao.conf \
    usr/lib/tmpfiles.d/xudao.conf \
    usr/share/xudao/config.toml.example \
    usr/share/xudao/config.full.toml \
    usr/share/xudao/config.full.zh-CN.toml \
    usr/share/licenses/xudao/LICENSE \
    usr/share/licenses/xudao/SOURCE-NOTICES.txt; do
    line=$(printf '%s\n' "$listing" | grep " $path$" || true)
    case "$line" in
    -rw-r--r--*root*root*) ;;
    *) fail "$path must be root:root mode 0644" ;;
    esac
done

payload_binary="$stage/xudao-payload"
bsdtar -xOf "$pkg_file" usr/bin/xudao >"$payload_binary"
magic=$(od -An -N4 -tx1 "$payload_binary" | tr -d ' \n')
[ "$magic" = "7f454c46" ] || fail "usr/bin/xudao is not an ELF binary"

unit_text=$(bsdtar -xOf "$pkg_file" usr/lib/systemd/system/xudao.service)
for expected in \
    'User=xudao' \
    'Group=xudao' \
    'ExecStart=/usr/bin/xudao run --directory /etc/xudao --config /etc/xudao/config.toml' \
    'ExecStartPre=-+/sbin/modprobe -a nft_compat xt_bpf' \
    'NoNewPrivileges=yes' \
    'ProtectSystem=strict' \
    'PrivateDevices=no' \
    'ProtectKernelTunables=no' \
    'ProtectKernelModules=yes' \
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

# Reject a package whose daemon was built without the ebpf feature or with an
# empty/placeholder object. The object and the packaged binary are checked
# offline, without executing the target binary.
ebpf_object="$stage/src/$pkgname-$pkgver/target/ebpf/xudao-ebpf.o"
[ -f "$ebpf_object" ] ||
    fail "source build did not produce the generic eBPF object: $ebpf_object"
sh "$script_dir/../common/verify-ebpf-object.sh" embedded \
    "$ebpf_object" "$payload_binary"

sh "$script_dir/../common/publish-package.sh" "$pkg_file" "$output_dir"
