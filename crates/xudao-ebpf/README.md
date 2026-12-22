# xudao-ebpf

Experimental ABI 3 and TC ingress classifier for CIDR DIRECT, conditional IPv4
TCP DIRECT, and guarded IPv4 UDP delivery. The 5% performance regression gate
remains open. [Benchmark results and limits](../../docs/ebpf-port-rules.md#benchmark)

The generic Linux object carries the local-output TCP socket filter and embeds
[`xudao_udp_sock`](../../docs/adr/0048-ebpf-udp-socket.md) and
[`xudao_tcp_sock`](../../docs/adr/0049-ebpf-tcp-socket.md) for TCX ingress on
loopback in separate ELF sections. Aya creates every map in a loaded ELF, so
each requested protocol loads only its own nested ELF and sockmap. The Android GKI
variant keeps only the LAN classifier. Non-BPF builds compile the shared ABI,
with packet parsers included in host tests.

## Host checks

```sh
cargo test -p xudao-ebpf
cargo clippy -p xudao-ebpf --all-targets -- -D warnings
cargo check -p xudao-ebpf --features userspace
```

The ignored kernel harness in `src/test_run.rs` compiles only with the explicit
`kernel-test` feature. That feature embeds the generic and GKI objects at
compile time, so build both variants before running it. The harness needs
`CAP_BPF`, `CAP_NET_ADMIN`, and BTF. Build it with

```sh
cargo test --locked -p xudao-ebpf --features kernel-test --lib --no-run
```

and run each exact name inside `sudo -n unshare`. The trusted job verifies the
compiled `--ignored --list` first. Both embedded classifiers run the focused
rule, mark and counter matrix, including DIRECT, conditional TCP, PROXY_UDP4,
pre-existing marks, DNS, QUIC, disabled and stale-generation cases. A second
test mutates each parseable focused sample 64 times and checks the expected
DIRECT or punt outcome. This is a host-kernel regression gate, not
coverage-guided fuzzing or Android GKI 6.1 device validation. The zh-CN
translation is pending.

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
from `PATH`. It builds `udp-socket-object` and `tcp-socket-object` separately,
then embeds both in `target/ebpf/xudao-ebpf.o`. Package only that file or
select it with `XUDAO_EBPF_OBJECT` when building the daemon. Older four-map
ABI 3 objects still support classification and any socket ELF they carry.
Use `--gki` on both commands for the single-pass Android build.

Inspect the classifier's BTF map metadata with LLVM and `bpftool`.

```sh
llvm-readelf -S target/ebpf/xudao-ebpf.o
bpftool btf dump file target/ebpf/xudao-ebpf.o format raw
```

`llvm-readelf -S` must show `.BTF`, `.BTF.ext`, `.maps`, `classifier`, and
`xudao_abi`. The loader checks the ABI version section, the four classification
maps, and both LPM templates. Generic builds also have `socket`, `xudao_udp_elf`
and `xudao_tcp_elf`. Inside each socket ELF, `xudao_udp_abi` or `xudao_tcp_abi`
versions its own `XUDAO_UDP_SOCKS` or `XUDAO_TCP_SOCKS` map. Version 1 uses
unpinned two-entry sockmaps with 32-bit keys and socket descriptors. Slot 0
holds IPv4 and slot 1 holds IPv6. Disabled families leave their slots empty.
Both programs return `TCX_NEXT` and read no rule maps.

TCP checks exact mark `0x41` and looks up the original tuple of a data-free
SYN with `bpf_skc_lookup_tcp`. Any socket, including a pending request or
`TIME_WAIT`, leaves the packet for nftables. Only a successful assignment to
the matching private listener changes the mark to `0x1`.
