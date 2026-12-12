# xudao-ebpf

Experimental ABI 3 and TC ingress classifier for CIDR DIRECT, conditional IPv4
TCP DIRECT, and guarded IPv4 UDP delivery. The 5% performance regression gate
remains open. [Benchmark results and limits](../../docs/ebpf-port-rules.md#benchmark)

The generic Linux object also carries the local-output TCP socket filter and
[`xudao_udp_sock`](../../docs/adr/0048-ebpf-udp-socket.md) for TCX ingress on
loopback. The Android GKI variant keeps only the LAN classifier. Non-BPF
builds compile the shared ABI, with packet parsers included in host tests.

## Host checks

```sh
cargo test -p xudao-ebpf
cargo clippy -p xudao-ebpf --all-targets -- -D warnings
cargo check -p xudao-ebpf --features userspace
```

`userspace` enables the optional `aya` dependency and the `aya::Pod`
implementation for the 16-byte `RuleValue`. The state map holds a single
`u32` generation. Both inner LPM tries store the action, rule ID, generation,
and operand in that order. [ADR 0027](../../docs/adr/0027-ebpf-port-rules.md)

## eBPF object

The object is not committed. Build it with a nightly toolchain that has
`rust-src`, plus `bpf-linker` and preferably `bpftool`/LLVM:

```sh
crates/xudao-ebpf/build-ebpf.sh
```

The script uses `CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER`, then `BPF_LINKER`,
then `bpf-linker` from `PATH`. The equivalent command is:

```sh
CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER=/usr/bin/bpf-linker \
RUSTFLAGS='-C debuginfo=2 -C link-arg=--btf' \
cargo build \
    --manifest-path crates/xudao-ebpf/Cargo.toml \
    --locked --release --target bpfel-unknown-none -Z build-std=core \
    --config 'profile.release.panic="abort"' \
    --config 'profile.release.opt-level=3' \
    --config 'profile.release.lto=true' \
    --config 'profile.release.codegen-units=1'
cp target/bpfel-unknown-none/release/libxudao_ebpf.so \
    target/ebpf/xudao-ebpf.o
```

The resulting object is a relocatable eBPF ELF. Verify the BTF map metadata
before embedding it:

```sh
llvm-readelf -S target/ebpf/xudao-ebpf.o
bpftool btf dump file target/ebpf/xudao-ebpf.o format raw
```

`llvm-readelf -S` must show `.BTF`, `.BTF.ext`, `.maps`, `classifier`, and
`xudao_abi`. The loader checks the ABI version section, the four classification
maps, and both LPM templates. On Linux, `xudao_udp_abi` independently versions
`XUDAO_UDP_SOCKS`. Version 1 is an unpinned two-entry sockmap with 32-bit keys
and socket descriptors. Slot 0 holds IPv4 and slot 1 optionally holds IPv6.
This program reads no rule maps and always returns `TCX_NEXT`.
