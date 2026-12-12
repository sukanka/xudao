#!/bin/sh
# Build the xudao TC classifier as a relocatable eBPF object.
#
# The output is target/ebpf/xudao-ebpf.o. The linker is taken from
# CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER, then BPF_LINKER, and finally PATH.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
linker=${CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER:-${BPF_LINKER:-bpf-linker}}

if ! command -v "$linker" >/dev/null 2>&1; then
    echo "error: bpf linker '$linker' not found" >&2
    echo "set CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER to a bpf-linker binary" >&2
    exit 1
fi

cd "$repo_root"

# Share both compilation passes and the final object checks with cargo xtask.
export CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER="$linker"
exec cargo run --locked --package xtask -- ebpf build
