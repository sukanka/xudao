#!/bin/sh
# Self-test for verify-ebpf-object.sh using small synthetic ELF fixtures.
set -eu
export LC_ALL=C

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
verifier="$script_dir/verify-ebpf-object.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/xudao-ebpf-verify-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

command -v python3 >/dev/null 2>&1 || {
    echo "error: python3 is required for the verifier self-test" >&2
    exit 1
}

python3 - "$tmp" <<'PY'
import struct
import sys
from pathlib import Path

out = Path(sys.argv[1])


def align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def make_elf(machine, sections, elf_type=1):
    # sections: (name, sh_type, payload). A None payload is the name table.
    names = b"\0"
    name_offsets = {}
    for name, _, _ in sections:
        name_offsets[name] = len(names)
        names += name.encode("ascii") + b"\0"

    resolved = []
    for name, sh_type, payload in sections:
        if payload is None:
            payload = names
        resolved.append((name, sh_type, payload, 4 if name == ".BTF" else 1))

    body = bytearray()
    data_offsets = {}
    for name, sh_type, payload, alignment in resolved:
        current = align(64 + len(body), alignment)
        body += b"\0" * (current - (64 + len(body)))
        data_offsets[name] = current
        body += payload

    shoff = align(64 + len(body), 8)
    body += b"\0" * (shoff - (64 + len(body)))
    shstr_index = 1 + [name for name, _, _ in sections].index(".shstrtab")

    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    header += struct.pack(
        "<HHIQQQIHHHHHH",
        elf_type,
        machine,
        1,
        0,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        len(resolved) + 1,
        shstr_index,
    )

    section_headers = bytearray(64)
    for name, sh_type, payload, alignment in resolved:
        section_headers += struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[name],
            sh_type,
            0,
            0,
            data_offsets[name],
            len(payload),
            0,
            0,
            alignment,
            0,
        )
    return bytes(header + body + section_headers)


good = make_elf(
    247,
    [
        (".BTF", 1, b"\x9f\xeb\x01\x00valid fixture"),
        (".shstrtab", 3, None),
    ],
)
marker = make_elf(
    247,
    [
        (".BTF.marker", 1, b".BTF text without a .BTF section"),
        (".shstrtab", 3, None),
    ],
)
empty_btf = make_elf(247, [(".BTF", 1, b""), (".shstrtab", 3, None)])
bad_machine = make_elf(
    62,
    [(".BTF", 1, b"\x9f\xeb\x01\x00valid fixture"), (".shstrtab", 3, None)],
)
other = make_elf(
    247,
    [(".BTF", 1, b"\x9f\xeb\x01\x00different fixture"), (".shstrtab", 3, None)],
)

out.joinpath("good.o").write_bytes(good)
out.joinpath("marker.o").write_bytes(marker)
out.joinpath("empty-btf.o").write_bytes(empty_btf)
out.joinpath("bad-machine.o").write_bytes(bad_machine)
out.joinpath("other.o").write_bytes(other)
out.joinpath("empty.o").write_bytes(b"")
out.joinpath("text.bin").write_bytes(b"not an ELF file\n")

# Valid ELF prefix with the object embedded at a byte boundary.
out.joinpath("embedded.bin").write_bytes(marker + b"\0" * 7 + good + b"tail")
# Valid ELF prefix with the object's hexadecimal text shifted by one nibble.
nibble = bytes.fromhex("a" + good.hex() + "0")
out.joinpath("nibble.bin").write_bytes(marker + nibble)
# A valid ELF without the trusted object.
out.joinpath("lean.bin").write_bytes(marker)
PY

pass=0
fail=0
ok() {
    echo "PASS: $*"
    pass=$((pass + 1))
}
bad() {
    echo "FAIL: $*"
    fail=$((fail + 1))
}
expect_ok() {
    desc=$1
    shift
    if sh "$verifier" "$@" >"$tmp/out" 2>"$tmp/err"; then
        ok "$desc"
    else
        bad "$desc"
        sed 's/^/  /' "$tmp/err"
    fi
}
expect_fail() {
    desc=$1
    shift
    if sh "$verifier" "$@" >"$tmp/out" 2>"$tmp/err"; then
        bad "$desc (unexpected success)"
    else
        ok "$desc"
    fi
}
expect_fail_with() {
    desc=$1
    needle=$2
    shift 2
    if sh "$verifier" "$@" >"$tmp/out" 2>"$tmp/err"; then
        bad "$desc (unexpected success)"
    elif grep -qF "$needle" "$tmp/err"; then
        ok "$desc"
    else
        bad "$desc (missing '$needle')"
        sed 's/^/  /' "$tmp/err"
    fi
}

expect_ok "object: exact nonempty .BTF section" object "$tmp/good.o"
expect_ok "embedded: byte-aligned containment" embedded "$tmp/good.o" "$tmp/embedded.bin"
expect_fail_with "object: .BTF marker without a section" "no .BTF section" \
    object "$tmp/marker.o"
expect_fail_with "object: empty .BTF section" "empty .BTF section" \
    object "$tmp/empty-btf.o"
expect_fail_with "object: wrong machine" "EM_BPF" object "$tmp/bad-machine.o"
expect_fail_with "object: missing" "not found" object "$tmp/missing.o"
expect_fail_with "object: empty file" "empty" object "$tmp/empty.o"
expect_fail_with "object: not ELF" "ELF" object "$tmp/text.bin"
expect_fail "embedded: lean binary" embedded "$tmp/good.o" "$tmp/lean.bin"
expect_fail "embedded: wrong object" embedded "$tmp/other.o" "$tmp/embedded.bin"
expect_fail "embedded: nibble-shifted bytes" embedded "$tmp/good.o" "$tmp/nibble.bin"
expect_fail_with "embedded: missing binary" "not found" embedded "$tmp/good.o" "$tmp/missing.bin"
expect_fail_with "embedded: non-ELF binary" "ELF" embedded "$tmp/good.o" "$tmp/text.bin"

echo "SUMMARY: pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
