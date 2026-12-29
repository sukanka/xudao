#!/bin/sh
# Exercise both architecture gates with a synthetic daemon and BPF object.
set -eu
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/xudao-deb-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"

python3 - <<'PY'
from pathlib import Path
from struct import pack

# ELF64 relocatable BPF object with a nonempty .BTF and a section name table.
ident = b'\x7fELF\x02\x01\x01' + bytes(9)
names = b'\0.BTF\0.shstrtab\0'
obj = ident + pack('<HHIQQQIHHHHHH', 1, 247, 1, 0, 0, 64, 0, 64, 0, 0, 64, 3, 2)
obj += bytes(64)
obj += pack('<IIQQQQIIQQ', 1, 1, 0, 0, 256, 4, 0, 0, 4, 0)
obj += pack('<IIQQQQIIQQ', 6, 3, 0, 0, 260, len(names), 0, 0, 1, 0)
obj += b'\x9f\xeb\x01\0' + names
Path('fixture.o').write_bytes(obj)
for name, machine in [('amd64', 62), ('arm64', 183)]:
    Path(name).write_bytes(ident + pack('<HH', 3, machine) + obj[20:] + obj)
for name, offset, value in [('bad-class', 4, 1), ('bad-order', 5, 2)]:
    data = bytearray(Path('arm64').read_bytes())
    data[offset] = value
    Path(name).write_bytes(data)
PY
chmod 755 amd64 arm64 bad-class bad-order

build() {
    sh "$script_dir/build-deb.sh" --binary "$tmp/$2" --ebpf-object "$tmp/fixture.o" \
        --no-strip --maintainer 'Fixture <fixture@example.invalid>' --version 1.0.0 \
        --depends libc6 --output "$tmp" --arch "$1"
}
reject_mismatch() {
    if "$@" >log 2>&1; then
        echo "unexpected success: $*" >&2
        exit 1
    fi
    grep -F 'ELF architecture does not match arm64' log
}

for binary in amd64 bad-class bad-order; do
    reject_mismatch build arm64 "$binary"
done
build arm64 arm64
sh "$script_dir/validate-deb.sh" xudao_1.0.0-1_arm64.deb
build amd64 amd64
deb=xudao_1.0.0-1_amd64.deb
sh "$script_dir/validate-deb.sh" "$deb"
dpkg-deb --raw-extract "$deb" changed
sed -i 's/^Architecture: amd64$/Architecture: arm64/' changed/DEBIAN/control
dpkg-deb --root-owner-group --build changed changed.deb
reject_mismatch sh "$script_dir/validate-deb.sh" changed.deb
