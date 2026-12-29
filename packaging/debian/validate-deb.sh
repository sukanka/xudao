#!/bin/sh
# Inspect a built .deb and verify the expected layout, metadata, maintainer
# scripts, service privileges, and file modes. This never installs the package.
set -eu
export LC_ALL=C

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
deb=${1:-}
if [ -z "$deb" ]; then
    echo "usage: validate-deb.sh <package.deb>" >&2
    exit 2
fi
[ -f "$deb" ] || {
    echo "error: package not found: $deb" >&2
    exit 1
}
command -v dpkg-deb >/dev/null 2>&1 || {
    echo "error: dpkg-deb is required for validation" >&2
    exit 1
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

field() {
    dpkg-deb --field "$deb" "$1"
}

[ "$(field Package)" = "xudao" ] || fail "Package must be xudao"
version=$(field Version)
case "$version" in
[0-9]*-[0-9]*) ;;
*) fail "Version must be upstream-revision, got: $version" ;;
esac
arch=$(field Architecture)
[ -n "$arch" ] || fail "Architecture is empty"
[ "$arch" != "all" ] || fail "Architecture must be concrete"
[ -n "$(field Maintainer)" ] || fail "Maintainer is empty"
[ -n "$(field Description)" ] || fail "Description is empty"
[ -n "$(field Depends)" ] || fail "Depends is empty"
if dpkg-deb --field "$deb" | grep -q '@[A-Z_][A-Z_]*@'; then
    fail "unsubstituted control field placeholder"
fi

contents=$(dpkg-deb --contents "$deb")
for path in \
    ./usr/bin/xudao \
    ./usr/lib/systemd/system/xudao.service \
    ./usr/lib/systemd/system/xudao-process@.socket \
    ./usr/lib/systemd/system/xudao-process@.service \
    ./usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    ./usr/lib/sysusers.d/xudao.conf \
    ./usr/lib/tmpfiles.d/xudao.conf \
    ./usr/share/xudao/config.toml.example \
    ./usr/share/xudao/config.full.toml \
    ./usr/share/xudao/config.full.zh-CN.toml \
    ./usr/share/doc/xudao/copyright \
    ./usr/share/doc/xudao/SOURCE-NOTICES.txt \
    ./usr/share/doc/xudao/changelog.Debian.gz; do
    printf '%s\n' "$contents" | grep -q " $path$" || fail "missing $path"
done

if printf '%s\n' "$contents" | grep -Eq ' \./(etc|var)/'; then
    fail "package payload must not include /etc or /var"
fi

control_list=$(dpkg-deb --ctrl-tarfile "$deb" | tar -tf -)
for path in ./control ./md5sums ./postinst ./prerm ./postrm; do
    printf '%s\n' "$control_list" | grep -qx "$path" || fail "missing control member $path"
done

fsys=$(dpkg-deb --fsys-tarfile "$deb" | tar --numeric-owner -tvf -)
binary_line=$(printf '%s\n' "$fsys" | grep ' \./usr/bin/xudao$' || true)
case "$binary_line" in
-rwxr-xr-x\ 0/0\ *) ;;
*) fail "binary must be root:root mode 0755" ;;
esac
binary=$(mktemp "${TMPDIR:-/tmp}/xudao-deb-bin.XXXXXX")
trap 'rm -f -- "$binary"' EXIT
dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/bin/xudao >"$binary"
python3 "$script_dir/verify-elf-arch.py" "$arch" "$binary"

for path in \
    ./usr/lib/systemd/system/xudao.service \
    ./usr/lib/systemd/system/xudao-process@.socket \
    ./usr/lib/systemd/system/xudao-process@.service \
    ./usr/lib/systemd/system/user@.service.d/xudao-process.conf \
    ./usr/lib/sysusers.d/xudao.conf \
    ./usr/lib/tmpfiles.d/xudao.conf \
    ./usr/share/xudao/config.toml.example \
    ./usr/share/xudao/config.full.toml \
    ./usr/share/xudao/config.full.zh-CN.toml \
    ./usr/share/doc/xudao/copyright \
    ./usr/share/doc/xudao/SOURCE-NOTICES.txt \
    ./usr/share/doc/xudao/changelog.Debian.gz; do
    line=$(printf '%s\n' "$fsys" | grep " $path$" || true)
    case "$line" in
    -rw-r--r--\ 0/0\ *) ;;
    *) fail "$path must be root:root mode 0644" ;;
    esac
done

files=$(dpkg-deb --fsys-tarfile "$deb" | tar -tf - | grep -vc '/$' || true)
sums=$(dpkg-deb --ctrl-tarfile "$deb" | tar -xOf - ./md5sums | grep -c . || true)
[ "$files" -eq "$sums" ] || fail "md5sums count $sums does not match payload files $files"

copyright=$(dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/share/doc/xudao/copyright)
printf '%s\n' "$copyright" | grep -q 'GPL-3.0-only' || fail "copyright must name GPL-3.0-only"
printf '%s\n' "$copyright" | grep -q 'GNU General Public License' || fail "copyright must reference the GPL"

unit=$(dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/lib/systemd/system/xudao.service)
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
    printf '%s\n' "$unit" | grep -qxF "$expected" || fail "unit missing: $expected"
done
printf '%s\n' "$unit" | grep -q '^User=root$' && fail "unit must not run as root"

sysusers=$(dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/lib/sysusers.d/xudao.conf)
printf '%s\n' "$sysusers" | grep -q '^u xudao ' || fail "sysusers must create xudao"
printf '%s\n' "$sysusers" | grep -q '/var/lib/xudao' || fail "sysusers must use /var/lib/xudao"

tmpfiles=$(dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/lib/tmpfiles.d/xudao.conf)
for expected in \
    'd /etc/xudao 0700 xudao xudao -' \
    'd /var/lib/xudao 0700 xudao xudao -'; do
    printf '%s\n' "$tmpfiles" | grep -qxF "$expected" || fail "tmpfiles missing: $expected"
done

postinst=$(dpkg-deb --ctrl-tarfile "$deb" | tar -xOf - ./postinst)
printf '%s\n' "$postinst" | grep -qF '[ ! -e /etc/xudao/config.toml ]' ||
    fail "postinst must seed config only on a fresh install"
printf '%s\n' "$postinst" | grep -qF 'try-restart xudao.service' ||
    fail "postinst must restart an existing service on upgrade"

postrm=$(dpkg-deb --ctrl-tarfile "$deb" | tar -xOf - ./postrm)
printf '%s\n' "$postrm" | grep -qF 'preserving modified /etc/xudao/config.toml' ||
    fail "postrm must preserve a modified config on purge"
printf '%s\n' "$postrm" | grep -qF 'rmdir /var/lib/xudao' ||
    fail "postrm must preserve nonempty state on purge"
if printf '%s\n' "$postrm" | grep -qF '@CONFIG_SHA256@'; then
    fail "postrm contains an unsubstituted config hash"
fi

printf 'OK: %s (%s, %s)\n' "$deb" "$version" "$arch"
printf '  Depends: %s\n' "$(field Depends)"
printf '  Recommends: %s\n' "$(field Recommends)"
