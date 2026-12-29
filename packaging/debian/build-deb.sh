#!/bin/sh
# Build a Debian binary package from an existing release binary.
#
# This is a binary packaging helper, not a full dpkg-buildpackage source
# package. It stages the payload under a temporary root, writes the control
# metadata and maintainer scripts, and never installs into the running host.
# dpkg-deb is used when available; an ar(1)/tar(1) fallback keeps the recipe
# usable on non-Debian build hosts.
set -eu
umask 022
export TZ=UTC
export LC_ALL=C

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "$script_dir/../.." && pwd)

binary="$repo_root/target/release/xudao"
config="$repo_root/examples/minimal.toml"
config_full="$repo_root/examples/full.toml"
config_full_zh_cn="$repo_root/docs/i18n/zh-CN/full.toml"
unit="$repo_root/packaging/common/xudao.service"
ebpf_object="${XUDAO_EBPF_OBJECT:-$repo_root/target/ebpf/xudao-ebpf.o}"
output_dir="$repo_root/target/packages"
version=""
revision="1"
arch=""
maintainer="${XUDAO_DEB_MAINTAINER:-}"
depends="${XUDAO_DEB_DEPENDS:-}"
strip_binary=1

usage() {
    cat <<'EOF'
Usage: build-deb.sh [options]

Build a binary .deb from target/release/xudao without installing it.

Options:
  --binary PATH       Release binary (default: target/release/xudao)
  --config PATH       Example configuration (default: examples/minimal.toml)
  --unit PATH         systemd unit (default: packaging/common/xudao.service)
  --ebpf-object PATH  Trusted generic eBPF object to require (default:
                      target/ebpf/xudao-ebpf.o, or XUDAO_EBPF_OBJECT)
  --output DIR        Output directory (default: target/packages)
  --version VERSION   Required for cross builds (native default: binary --version)
  --revision REV      Debian revision (default: 1)
  --arch ARCH         Debian architecture (default: mapped from uname -m)
  --maintainer TEXT   Maintainer field (default: XUDAO_DEB_MAINTAINER or git)
  --depends LIST      Depends field (default: XUDAO_DEB_DEPENDS or derived)
  --no-strip          Do not strip the staged binary
  -h, --help          Show this help

Environment:
  SOURCE_DATE_EPOCH   Reproducible build timestamp (default: HEAD commit time)
  XUDAO_DEB_MAINTAINER
  XUDAO_DEB_DEPENDS
  XUDAO_EBPF_OBJECT   Trusted generic eBPF object (overridden by --ebpf-object)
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
    --ebpf-object)
        ebpf_object=$2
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
    --revision)
        revision=$2
        shift 2
        ;;
    --arch)
        arch=$2
        shift 2
        ;;
    --maintainer)
        maintainer=$2
        shift 2
        ;;
    --depends)
        depends=$2
        shift 2
        ;;
    --no-strip)
        strip_binary=0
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

[ -f "$binary" ] && [ -x "$binary" ] || {
    echo "error: release binary not found or not executable: $binary" >&2
    echo "build it with: cargo build --release -p xudao" >&2
    exit 1
}
[ -f "$config" ] || {
    echo "error: config not found: $config" >&2
    exit 1
}
[ -f "$config_full" ] || {
    echo "error: full config not found: $config_full" >&2
    exit 1
}
[ -f "$config_full_zh_cn" ] || {
    echo "error: translated full config not found: $config_full_zh_cn" >&2
    exit 1
}
[ -f "$unit" ] || {
    echo "error: systemd unit not found: $unit" >&2
    exit 1
}
[ -n "$ebpf_object" ] || {
    echo "error: --ebpf-object must not be empty" >&2
    exit 1
}
[ -f "$ebpf_object" ] || {
    echo "error: trusted eBPF object not found: $ebpf_object" >&2
    echo "build it with: cargo xtask ebpf build" >&2
    exit 1
}

case "$(uname -m)" in
x86_64 | amd64) native_arch=amd64 ;;
aarch64 | arm64) native_arch=arm64 ;;
armv7l | armhf) native_arch=armhf ;;
i386 | i686) native_arch=i386 ;;
riscv64) native_arch=riscv64 ;;
*) native_arch="" ;;
esac
arch=${arch:-$native_arch}
[ -n "$arch" ] || {
    echo "error: unsupported architecture: $(uname -m); pass --arch" >&2
    exit 1
}

if [ -z "$maintainer" ]; then
    git_name=$(git -C "$repo_root" config user.name 2>/dev/null || true)
    git_email=$(git -C "$repo_root" config user.email 2>/dev/null || true)
    if [ -n "$git_name" ] && [ -n "$git_email" ]; then
        maintainer="$git_name <$git_email>"
    fi
fi
[ -n "$maintainer" ] || {
    echo "error: set --maintainer or XUDAO_DEB_MAINTAINER" >&2
    exit 1
}

if [ -z "$depends" ]; then
    if command -v objdump >/dev/null 2>&1; then
        glibc_min=$(objdump -T "$binary" 2>/dev/null |
            grep -o 'GLIBC_[0-9][0-9.]*' | LC_ALL=C sort -V | tail -n 1 |
            sed 's/^GLIBC_//')
        if [ -n "$glibc_min" ]; then
            depends="libc6 (>= $glibc_min), libgcc-s1"
        else
            depends="libc6, libgcc-s1"
        fi
    else
        depends="libc6, libgcc-s1"
    fi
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

workdir=$(mktemp -d "${TMPDIR:-/tmp}/xudao-deb.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM

pkgroot="$workdir/pkg"
mkdir -p "$pkgroot"

install -Dm0755 "$binary" "$pkgroot/usr/bin/xudao"
if [ "$strip_binary" -eq 1 ] && command -v strip >/dev/null 2>&1; then
    if ! strip --strip-unneeded "$pkgroot/usr/bin/xudao" 2>/dev/null; then
        echo "warning: strip failed; packaging the binary unstripped" >&2
    fi
fi

# Verify the final staged bytes before any native version lookup.
python3 "$script_dir/verify-elf-arch.py" "$arch" "$pkgroot/usr/bin/xudao"
sh "$script_dir/../common/verify-ebpf-object.sh" embedded \
    "$ebpf_object" "$pkgroot/usr/bin/xudao"

if [ -z "$version" ] && [ "$arch" = "$native_arch" ]; then
    version=$("$binary" --version 2>/dev/null | awk 'NR == 1 { print $NF }')
fi
[ -n "$version" ] || {
    echo "error: cannot determine version; pass --version" >&2
    exit 1
}

# Escape characters that are special in the sed replacement text.
version_full="$version-$revision"
version_escaped=$(printf '%s' "$version_full" | sed 's/[\\&|]/\\&/g')
arch_escaped=$(printf '%s' "$arch" | sed 's/[\\&|]/\\&/g')
maintainer_escaped=$(printf '%s' "$maintainer" | sed 's/[\\&|]/\\&/g')
depends_escaped=$(printf '%s' "$depends" | sed 's/[\\&|]/\\&/g')

unitdir="$pkgroot/usr/lib/systemd/system"
install -Dm0644 "$unit" "$unitdir/xudao.service"
for template in xudao-process@.socket xudao-process@.service; do
    install -Dm0644 "$script_dir/../common/$template" "$unitdir/$template"
done
install -Dm0644 "$script_dir/../common/xudao-process-login.conf" "$unitdir/user@.service.d/xudao-process.conf"
install -Dm0644 "$script_dir/../common/xudao.sysusers" \
    "$pkgroot/usr/lib/sysusers.d/xudao.conf"
install -Dm0644 "$script_dir/../common/xudao.tmpfiles" \
    "$pkgroot/usr/lib/tmpfiles.d/xudao.conf"
install -Dm0644 "$config" "$pkgroot/usr/share/xudao/config.toml.example"
install -Dm0644 "$config_full" "$pkgroot/usr/share/xudao/config.full.toml"
install -Dm0644 "$config_full_zh_cn" \
    "$pkgroot/usr/share/xudao/config.full.zh-CN.toml"
install -Dm0644 "$script_dir/copyright" "$pkgroot/usr/share/doc/xudao/copyright"
sh "$script_dir/../common/source-notices.sh" "$repo_root" >"$pkgroot/usr/share/doc/xudao/SOURCE-NOTICES.txt"

if ! changelog_date=$(date -u -R -d "@$SOURCE_DATE_EPOCH" 2>/dev/null); then
    changelog_date=$(date -u -R)
fi
{
    printf 'xudao (%s-%s) unstable; urgency=medium\n\n' "$version" "$revision"
    printf '  * Package the prebuilt release binary.\n\n'
    printf ' -- %s  %s\n' "$maintainer" "$changelog_date"
} | gzip -9n >"$pkgroot/usr/share/doc/xudao/changelog.Debian.gz"

installed_size=$(du -sk "$pkgroot" | awk '{ print $1 }')

mkdir -p "$pkgroot/DEBIAN"
sed \
    -e "s|@VERSION@|$version_escaped|g" \
    -e "s|@ARCH@|$arch_escaped|g" \
    -e "s|@MAINTAINER@|$maintainer_escaped|g" \
    -e "s|@INSTALLED_SIZE@|$installed_size|g" \
    -e "s|@DEPENDS@|$depends_escaped|g" \
    "$script_dir/DEBIAN/control.in" >"$pkgroot/DEBIAN/control"

install -m0755 "$script_dir/DEBIAN/postinst" "$pkgroot/DEBIAN/postinst"
install -m0755 "$script_dir/DEBIAN/prerm" "$pkgroot/DEBIAN/prerm"
config_sha=$(sha256sum "$config" | awk '{ print $1 }')
sed "s|@CONFIG_SHA256@|$config_sha|g" \
    "$script_dir/DEBIAN/postrm" >"$pkgroot/DEBIAN/postrm"
chmod 0755 "$pkgroot/DEBIAN/postrm"

(
    cd "$pkgroot"
    find . -path ./DEBIAN -prune -o -type f -printf '%P\0' |
        LC_ALL=C sort -z | xargs -0 md5sum
) >"$pkgroot/DEBIAN/md5sums"

case "$version-$revision-$arch" in
*/*)
    echo 'error: package filename fields must not contain a slash' >&2
    exit 1
    ;;
esac
deb="$workdir/xudao_${version}-${revision}_${arch}.deb"

build_deb_fallback() {
    root=$1
    out=$2
    stage="$workdir/ar"
    mkdir -p "$stage"
    printf '2.0\n' >"$stage/debian-binary"
    (
        cd "$root/DEBIAN"
        tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
            --numeric-owner -cJf "$stage/control.tar.xz" .
    )
    (
        cd "$root"
        tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
            --numeric-owner --exclude=./DEBIAN -cJf "$stage/data.tar.xz" .
    )
    (
        cd "$stage"
        ar rcsD "$out" debian-binary control.tar.xz data.tar.xz
    )
}

if command -v dpkg-deb >/dev/null 2>&1; then
    if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
        dpkg-deb --root-owner-group --build "$pkgroot" "$deb" >/dev/null
    else
        dpkg-deb --build "$pkgroot" "$deb" >/dev/null
    fi
else
    build_deb_fallback "$pkgroot" "$deb"
    echo "note: dpkg-deb not found; used ar/tar fallback" >&2
fi

sh "$script_dir/../common/publish-package.sh" "$deb" "$output_dir"
