#!/bin/sh
# Verify an xudao eBPF object and its exact embedding in a release binary.
#
# The object check is structural: readelf/llvm-readelf must report a 64-bit
# little-endian relocatable EM_BPF file with a nonempty .BTF section. The
# embedding check uses Python's mmap.find on raw bytes, so it is byte-aligned,
# never turns the binary into a second large temporary file, and never executes
# the target binary. Cross-architecture packages are therefore supported.
#
# Usage:
#   verify-ebpf-object.sh object OBJECT
#   verify-ebpf-object.sh embedded OBJECT BINARY
set -eu
export LC_ALL=C

usage() {
    cat >&2 <<'EOF'
Usage: verify-ebpf-object.sh object OBJECT
       verify-ebpf-object.sh embedded OBJECT BINARY

  object     Validate OBJECT as a little-endian relocatable EM_BPF ELF with a
             nonempty .BTF section.
  embedded   Validate OBJECT and require BINARY to contain its exact bytes.
EOF
    exit 2
}

fail() {
    echo "verify-ebpf-object: FAIL: $*" >&2
    exit 1
}

mode=${1:-}
case "$mode" in
object)
    [ "$#" -eq 2 ] || usage
    object=$2
    binary=""
    ;;
embedded)
    [ "$#" -eq 3 ] || usage
    object=$2
    binary=$3
    ;;
*) usage ;;
esac

[ -n "$object" ] || usage
[ -f "$object" ] || fail "object not found: $object"
[ -s "$object" ] || fail "object is empty: $object"

if command -v llvm-readelf >/dev/null 2>&1; then
    readelf=llvm-readelf
elif command -v readelf >/dev/null 2>&1; then
    readelf=readelf
else
    fail "neither llvm-readelf nor readelf is in PATH; install llvm or binutils"
fi

verify_object() {
    file=$1
    header=$("$readelf" -h "$file" 2>/dev/null) ||
        fail "not a readable ELF file: $file"
    printf '%s\n' "$header" |
        grep -Eq '^[[:space:]]*Class:[[:space:]]+ELF64[[:space:]]*$' ||
        fail "object is not ELF64: $file"
    printf '%s\n' "$header" |
        grep -Eq '^[[:space:]]*Data:.*little endian' ||
        fail "object is not little-endian: $file"
    printf '%s\n' "$header" |
        grep -Eq '^[[:space:]]*Type:[[:space:]]+REL([[:space:]]|$)' ||
        fail "object is not a relocatable ELF: $file"
    printf '%s\n' "$header" |
        grep -Eq '^[[:space:]]*Machine:.*(Linux BPF|EM_BPF)' ||
        fail "object is not an EM_BPF ELF: $file"

    sections=$("$readelf" -SW "$file" 2>/dev/null) ||
        fail "cannot read section headers: $file"
    btf=$(printf '%s\n' "$sections" | awk '
        {
            for (i = 1; i <= NF; i++) {
                if ($i == ".BTF") {
                    print $(i + 1), $(i + 4)
                    exit
                }
            }
        }
    ')
    [ -n "$btf" ] || fail "object has no .BTF section: $file"
    btf_type=${btf%% *}
    btf_size=${btf##* }
    [ "$btf_type" = "PROGBITS" ] ||
        fail "object .BTF section is not PROGBITS: $file"
    case "$btf_size" in
    *[!0]*) ;;
    *) fail "object has an empty .BTF section: $file" ;;
    esac
}

verify_object "$object"

if [ "$mode" = "object" ]; then
    printf 'OK: verified eBPF object %s (%s bytes)\n' \
        "$object" "$(wc -c <"$object" | tr -d ' ')"
    exit 0
fi

[ -f "$binary" ] || fail "binary not found: $binary"
[ -s "$binary" ] || fail "binary is empty: $binary"
"$readelf" -h "$binary" >/dev/null 2>&1 ||
    fail "binary is not a readable ELF file: $binary"
command -v python3 >/dev/null 2>&1 ||
    fail "python3 is required for the byte containment check; install python3"

if ! offset=$(python3 - "$object" "$binary" <<'PY'
import mmap
import os
import sys

object_path, binary_path = sys.argv[1], sys.argv[2]
with open(object_path, "rb") as stream:
    needle = stream.read()
if not needle:
    sys.exit("object is empty")
if os.path.getsize(binary_path) < len(needle):
    sys.exit("binary is smaller than the trusted object")
with open(binary_path, "rb") as stream:
    with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        offset = view.find(needle)
        if offset < 0:
            sys.exit("trusted object not found")
print(offset)
PY
); then
    fail "binary does not embed the exact trusted eBPF object bytes: $binary"
fi

printf 'OK: %s embeds the verified eBPF object at byte offset %s\n' \
    "$binary" "$offset"
