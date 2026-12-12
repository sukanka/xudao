# xudao-ebpf

Experimental ABI 3 and TC ingress classifier for CIDR DIRECT, conditional IPv4
TCP DIRECT, and guarded IPv4 UDP delivery. The 5% performance regression gate
remains open. [Benchmark results and limits](../../docs/ebpf-port-rules.md#benchmark)

The generic Linux object carries the local-output TCP socket filter and embeds
[`xudao_udp_sock`](../../docs/adr/0048-ebpf-udp-socket.md) for TCX ingress on
loopback in a separate ELF section. Aya creates every map in a loaded ELF, so
only socket mode loads the nested ELF and creates its sockmap. The Android GKI
variant keeps only the LAN classifier. Non-BPF builds compile the shared ABI,
with packet parsers included in host tests.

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

Use a nightly toolchain with `rust-src` and `bpf-linker` to build the object.

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
```

`crates/xudao-ebpf/build-ebpf.sh` runs the same build. The script selects
`CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER`, then `BPF_LINKER`, then `bpf-linker`
from `PATH`. The first pass builds the UDP program with `udp-socket-object`.
The second embeds those bytes in `target/ebpf/xudao-ebpf.o`. Package only that
file or select it with `XUDAO_EBPF_OBJECT` when building the daemon. Older
four-map ABI 3 objects still support classification without UDP socket mode.
Use `--gki` on both commands for the single-pass Android build.

Inspect the classifier's BTF map metadata with LLVM and `bpftool`.

```sh
llvm-readelf -S target/ebpf/xudao-ebpf.o
bpftool btf dump file target/ebpf/xudao-ebpf.o format raw
```

`llvm-readelf -S` must show `.BTF`, `.BTF.ext`, `.maps`, `classifier`, and
`xudao_abi`. The loader checks the ABI version section, the four classification
maps, and both LPM templates. New generic builds also have `socket` and
`xudao_udp_elf`. Inside `xudao_udp_elf`, `xudao_udp_abi` independently versions
`XUDAO_UDP_SOCKS`. Version 1 is an unpinned two-entry sockmap with 32-bit keys
and socket descriptors. Slot 0 holds IPv4 and slot 1 optionally holds IPv6.
This program reads no rule maps and always returns `TCX_NEXT`.
