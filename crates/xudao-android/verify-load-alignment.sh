#!/usr/bin/env bash
set -eu -o pipefail

if (( $# == 0 )); then
    echo 'Usage: verify-load-alignment.sh library.so ...' >&2
    exit 2
fi

for library in "$@"; do
    headers=$(LC_ALL=C "${LLVM_READELF:-llvm-readelf}" --program-headers --wide "$library")
    segments=0
    while read -r kind offset vaddr remainder; do
        [[ $kind == LOAD ]] || continue
        align=${remainder##* }
        if [[ ! $align =~ ^0x[[:xdigit:]]+$ ]] ||
            (( align < 16384 || (align & (align - 1)) != 0 || (offset - vaddr) % 16384 != 0 )); then
            echo "$library: incompatible PT_LOAD (offset=$offset vaddr=$vaddr align=$align)" >&2
            exit 1
        fi
        segments=$((segments + 1))
    done <<< "$headers"
    if (( segments == 0 )); then
        echo "$library: no PT_LOAD segments" >&2
        exit 1
    fi
    echo "$library: verified $segments PT_LOAD segments for 16 KB pages"
done
