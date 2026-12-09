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

out_dir=target/ebpf
mkdir -p "$out_dir"

CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER="$linker" \
    RUSTFLAGS='-C debuginfo=2 -C link-arg=--btf' \
    cargo build \
    --manifest-path crates/xudao-ebpf/Cargo.toml \
    --locked \
    --release \
    --target bpfel-unknown-none \
    -Z build-std=core \
    --config 'profile.release.panic="abort"' \
    --config 'profile.release.opt-level=3' \
    --config 'profile.release.lto=true' \
    --config 'profile.release.codegen-units=1'

artifact=target/bpfel-unknown-none/release/libxudao_ebpf.so
if [ ! -f "$artifact" ]; then
    echo "error: expected eBPF artifact '$artifact' was not produced" >&2
    exit 1
fi

cp "$artifact" "$out_dir/xudao-ebpf.o"
echo "wrote $out_dir/xudao-ebpf.o"
