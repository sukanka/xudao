#!/bin/sh
# Build an RPM from an existing release binary with rpmbuild.
#
# The recipe does not compile Rust code. It stages the binary, unit,
# sysusers/tmpfiles files, sample config, and LICENSE as Source* entries,
# builds in a temporary _topdir, inspects the result, and never installs it.
# Before building it verifies that the binary embeds the exact trusted generic
# eBPF object, and it repeats that check on the extracted payload. The check is
# offline and does not execute the target binary, so cross-architecture
# packages are supported.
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
release="1"
maintainer="${XUDAO_RPM_MAINTAINER:-}"

usage() {
    cat <<'EOF'
Usage: build-rpm.sh [options]

Build an RPM from target/release/xudao without installing it.

Options:
  --binary PATH     Release binary (default: target/release/xudao)
  --config PATH     Example configuration (default: examples/minimal.toml)
  --unit PATH       systemd unit (default: packaging/common/xudao.service)
  --ebpf-object PATH
                    Trusted generic eBPF object to require (default:
                    target/ebpf/xudao-ebpf.o, or XUDAO_EBPF_OBJECT)
  --output DIR      Output directory (default: target/packages)
  --version VERSION Package version (default: binary --version)
  --release REL     RPM release (default: 1)
  --maintainer TEXT Maintainer for the changelog
                    (default: XUDAO_RPM_MAINTAINER or git identity)
  -h, --help        Show this help

Environment:
  SOURCE_DATE_EPOCH Reproducible build timestamp (default: HEAD commit time)
  XUDAO_RPM_MAINTAINER
  XUDAO_EBPF_OBJECT Trusted generic eBPF object (overridden by --ebpf-object)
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
    --release)
        release=$2
        shift 2
        ;;
    --maintainer)
        maintainer=$2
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
for tool in rpmbuild rpm rpm2cpio cpio; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "error: $tool is required" >&2
        exit 1
    }
done

if [ -z "$version" ]; then
    version=$("$binary" --version 2>/dev/null | awk 'NR == 1 { print $NF }')
fi
[ -n "$version" ] || {
    echo "error: cannot determine version; pass --version" >&2
    exit 1
}
version=$(printf '%s' "$version" | tr ' -' '__')
[ -n "$release" ] || {
    echo "error: release must not be empty" >&2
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
    echo "error: set --maintainer or XUDAO_RPM_MAINTAINER" >&2
    exit 1
}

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

changelog_date=$(date -u '+%a %b %d %Y' -d "@$SOURCE_DATE_EPOCH" 2>/dev/null ||
    date -u '+%a %b %d %Y')

sed_escape() {
    printf '%s' "$1" | sed 's/[\\&|]/\\&/g'
}
version_escaped=$(sed_escape "$version")
release_escaped=$(sed_escape "$release")
maintainer_escaped=$(sed_escape "$maintainer")

workdir=$(mktemp -d "${TMPDIR:-/tmp}/xudao-rpm.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
rpmdb="$workdir/rpmdb"
mkdir -p "$rpmdb"
rpm --dbpath "$rpmdb" --initdb >/dev/null 2>&1 || :
rpmq() { rpm --dbpath "$rpmdb" -qp "$@"; }
top="$workdir/rpmbuild"
mkdir -p "$top/BUILD" "$top/BUILDROOT" "$top/RPMS" "$top/SOURCES" \
    "$top/SPECS" "$top/SRPMS"

cp "$binary" "$top/SOURCES/xudao"
chmod 0755 "$top/SOURCES/xudao"
cp "$unit" "$top/SOURCES/xudao.service"
cp "$script_dir/../common/xudao-process@.socket" "$script_dir/../common/xudao-process@.service" \
    "$script_dir/../common/xudao-process-login.conf" "$top/SOURCES/"
cp "$script_dir/../common/xudao.sysusers" "$top/SOURCES/xudao.sysusers"
cp "$script_dir/../common/xudao.tmpfiles" "$top/SOURCES/xudao.tmpfiles"
cp "$config" "$top/SOURCES/config.toml.example"
cp "$config_full" "$top/SOURCES/config.full.toml"
cp "$config_full_zh_cn" "$top/SOURCES/config.full.zh-CN.toml"
cp "$repo_root/LICENSE" "$top/SOURCES/LICENSE"
sh "$script_dir/../common/source-notices.sh" "$repo_root" >"$top/SOURCES/SOURCE-NOTICES.txt"

sed \
    -e "s|@VERSION@|$version_escaped|g" \
    -e "s|@RELEASE@|$release_escaped|g" \
    -e "s|@CHANGELOG_DATE@|$changelog_date|g" \
    -e "s|@MAINTAINER@|$maintainer_escaped|g" \
    "$script_dir/xudao.spec" >"$top/SPECS/xudao.spec"

# Fail before rpmbuild when the input daemon is featureless or embeds a
# different/empty object. The extracted-payload check below is the final gate.
sh "$script_dir/../common/verify-ebpf-object.sh" embedded \
    "$ebpf_object" "$binary"

rpmbuild -bb --define "_topdir $top" --define "_dbpath $rpmdb" \
    --define "_buildhost reproducible" \
    --define "xudao_source_date_epoch $SOURCE_DATE_EPOCH" \
    "$top/SPECS/xudao.spec"

rpm_file=$(find "$top/RPMS" -type f -name 'xudao-*.rpm' \
    ! -name '*-debuginfo-*' -print -quit)
[ -n "$rpm_file" ] || {
    echo "error: rpmbuild produced no package" >&2
    exit 1
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

name=$(rpmq --qf '%{NAME}' "$rpm_file")
[ "$name" = "xudao" ] || fail "unexpected package name: $name"
rpm_version=$(rpmq --qf '%{VERSION}' "$rpm_file")
[ "$rpm_version" = "$version" ] || fail "unexpected version: $rpm_version"
rpm_release=$(rpmq --qf '%{RELEASE}' "$rpm_file")
case "$rpm_release" in
"$release"*) ;;
*) fail "unexpected release: $rpm_release" ;;
esac
rpm_arch=$(rpmq --qf '%{ARCH}' "$rpm_file")
[ "$rpm_arch" = "$(uname -m)" ] || fail "unexpected architecture: $rpm_arch"
rpm_license=$(rpmq --qf '%{LICENSE}' "$rpm_file")
[ "$rpm_license" = "GPL-3.0-only" ] || fail "unexpected license: $rpm_license"
rpm_url=$(rpmq --qf '%{URL}' "$rpm_file")
[ "$rpm_url" = "https://github.com/sukanka/xudao" ] ||
    fail "unexpected URL: $rpm_url"
rpm_buildtime=$(rpmq --qf '%{BUILDTIME}' "$rpm_file")
[ "$rpm_buildtime" = "$SOURCE_DATE_EPOCH" ] ||
    fail "BUILDTIME $rpm_buildtime does not match SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH"
rpm_buildhost=$(rpmq --qf '%{BUILDHOST}' "$rpm_file")
[ "$rpm_buildhost" = "reproducible" ] ||
    fail "BUILDHOST is not reproducible: $rpm_buildhost"
provides=$(rpmq --provides "$rpm_file")
printf '%s\n' "$provides" | grep -q "^xudao = " ||
    fail "package does not provide xudao"
changelog=$(rpmq --changelog "$rpm_file")
printf '%s\n' "$changelog" | grep -q "$version" ||
    fail "changelog does not mention version $version"

file_list=$(rpmq -l "$rpm_file")
file_count=$(printf '%s\n' "$file_list" | grep -c .)
[ "$file_count" -eq 12 ] || fail "unexpected payload file count: $file_count"
for path in \
    /usr/bin/xudao \
    /usr/lib/systemd/system/xudao.service \
    /usr/lib/systemd/system/xudao-process@.socket \
    /usr/lib/systemd/system/xudao-process@.service \
    /usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    /usr/lib/sysusers.d/xudao.conf \
    /usr/lib/tmpfiles.d/xudao.conf \
    /usr/share/xudao/config.toml.example \
    /usr/share/xudao/config.full.toml \
    /usr/share/xudao/config.full.zh-CN.toml \
    /usr/share/licenses/xudao/LICENSE \
    /usr/share/licenses/xudao/SOURCE-NOTICES.txt; do
    printf '%s\n' "$file_list" | grep -qx "$path" || fail "missing $path"
done
if printf '%s\n' "$file_list" | grep -Eq '^/(etc|var)/'; then
    fail "package payload must not include /etc or /var"
fi

file_meta=$(rpmq --qf \
    '[%{FILENAMES} %{FILEMODES:perms} %{FILEUSERNAME} %{FILEGROUPNAME}\n]' \
    "$rpm_file")
for path in \
    /usr/bin/xudao \
    /usr/lib/systemd/system/xudao.service \
    /usr/lib/systemd/system/xudao-process@.socket \
    /usr/lib/systemd/system/xudao-process@.service \
    /usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    /usr/lib/sysusers.d/xudao.conf \
    /usr/lib/tmpfiles.d/xudao.conf \
    /usr/share/xudao/config.toml.example \
    /usr/share/xudao/config.full.toml \
    /usr/share/xudao/config.full.zh-CN.toml \
    /usr/share/licenses/xudao/LICENSE \
    /usr/share/licenses/xudao/SOURCE-NOTICES.txt; do
    case "$path" in
    /usr/bin/xudao) expected="-rwxr-xr-x root root" ;;
    *) expected="-rw-r--r-- root root" ;;
    esac
    actual=$(printf '%s\n' "$file_meta" |
        awk -v p="$path" '$1 == p { print $2 " " $3 " " $4 }')
    [ "$actual" = "$expected" ] ||
        fail "$path mode/owner is '$actual', expected '$expected'"
done

scripts=$(rpmq --scripts "$rpm_file")
# shellcheck disable=SC2016
fresh_install_check='[ "${1:-0}" -eq 1 ]'
# shellcheck disable=SC2016
final_remove_check='[ "${1:-1}" -eq 0 ]'
printf '%s\n' "$scripts" | grep -q 'preinstall scriptlet' ||
    fail "missing %pre scriptlet"
printf '%s\n' "$scripts" | grep -q 'useradd' ||
    fail "%pre must create the service account"
printf '%s\n' "$scripts" | grep -qF "$fresh_install_check" ||
    fail "%post must seed config only on a fresh install"
printf '%s\n' "$scripts" | grep -qF '[ ! -e /etc/xudao/config.toml ]' ||
    fail "%post must not overwrite an existing config"
printf '%s\n' "$scripts" | grep -qF 'systemctl try-restart xudao.service' ||
    fail "%post must restart an existing service on upgrade"
printf '%s\n' "$scripts" | grep -qF "$final_remove_check" ||
    fail "%preun must stop the service only on final removal"
printf '%s\n' "$scripts" | grep -qF 'systemctl --no-reload disable --now xudao.service' ||
    fail "%preun must disable the service on final removal"
printf '%s\n' "$scripts" | grep -qF 'systemctl daemon-reload' ||
    fail "%postun must reload systemd"
if printf '%s\n' "$scripts" | grep -Eq 'rm [^#]*(/etc/xudao|/var/lib/xudao)'; then
    fail "scriptlets must preserve configuration and state on erase"
fi

extract="$workdir/extract"
mkdir -p "$extract"
(
    cd "$extract"
    rpm2cpio "$rpm_file" | cpio -idm --quiet
)
unit_path="$extract/usr/lib/systemd/system/xudao.service"
payload_binary="$extract/usr/bin/xudao"
[ -f "$payload_binary" ] || fail "missing packaged daemon"
sh "$script_dir/../common/verify-ebpf-object.sh" embedded \
    "$ebpf_object" "$payload_binary"
[ -f "$unit_path" ] || fail "missing packaged systemd unit"
unit_text=$(cat "$unit_path")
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
    printf '%s\n' "$unit_text" | grep -qxF "$expected" ||
        fail "unit missing: $expected"
done
if printf '%s\n' "$unit_text" | grep -qx 'User=root'; then
    fail "unit must not run as root"
fi

sysusers=$(cat "$extract/usr/lib/sysusers.d/xudao.conf")
printf '%s\n' "$sysusers" | grep -q '^u xudao ' || fail "sysusers must create xudao"
printf '%s\n' "$sysusers" | grep -q '/var/lib/xudao' ||
    fail "sysusers must use /var/lib/xudao"
tmpfiles=$(cat "$extract/usr/lib/tmpfiles.d/xudao.conf")
for expected in \
    'd /etc/xudao 0700 xudao xudao -' \
    'd /var/lib/xudao 0700 xudao xudao -'; do
    printf '%s\n' "$tmpfiles" | grep -qxF "$expected" ||
        fail "tmpfiles missing: $expected"
done

sh "$script_dir/../common/publish-package.sh" "$rpm_file" "$output_dir"
