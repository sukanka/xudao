# Linux 6.18.y guest qualification

`tests/linux-618/run.sh` checks the running kernel config and BTF, then runs seven
fixtures. They cover hybrid TPROXY/TUN, standalone TPROXY DNS, reload, process
UID attribution, eBPF lifecycle, eBPF forwarding and the port-rule differential.
The hybrid fixture checks IPv6 UDP route and rule conflicts, rollback, coexistence
with a disjoint rule at priority 110, and IPv4-only fallback. [Hybrid policy routing](adr/0002-hybrid-linux-datapath.md)

## Recorded guest runs

The [2026-12-12 Arch KVM results](arch-linux.md#arch-validation-results) cover all seven
fixtures and capture health at `754220e` on both 6.18 kernels below, plus the
`df5b44b` eBPF forwarding retest.

On 2026-12-10, the daemon, eBPF lifecycle binary and namespace fixtures from
`97e6843` passed the kernel check and all seven fixtures on Arch `6.18.0-arch1-1`
and `6.18.67-1-lts`. Each QEMU 11.1.4/KVM guest used three vCPUs, 768 MiB RAM,
a private read-only disk and `-nic none`.

The original six-fixture runs on those kernels used `4d4efdb` (`e5a115f` in
the rewritten history). Arch package signatures authenticated the kernels, QEMU
and guest tools. The first release came from `linux 6.18.arch1-1`. Its module
directory matched `uname -r`, and the guest verified the kernel image, TUN module
and TC BPF module hashes against that package. [Arch archive signature](https://archive.archlinux.org/packages/l/linux/linux-6.18.arch1-1-x86_64.pkg.tar.zst.sig)

| Guest run                          | Observed result                                                                                                                                                                                                                                        |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| One vCPU on 6.18.67                | Dual-stack hybrid, reload and UID fixtures passed. TC attached `xudao_classify`. Both families' DIRECT counters advanced, PROXY_UDP4 reached the TUN, and reload preserved the attachment. SIGTERM removed owned state and preserved a foreign filter. |
| Three vCPUs pinned to one host CPU | The port-rule differential requires three CPU IDs. All four hybrid/ABI 3 policy profiles passed, including a marked SYN held across reload in NFQUEUE. A full-suite boot on each kernel passed every fixture in one invocation.                        |

Guest tools were iproute2 7.3.0, nftables 1.1.7, bpftool 7.8.0 and Python 3.14.10.
Physical-NIC forwarding and the dedicated-host 5% performance gate remain open.

## Repeat in a disposable guest

Build the daemon and lifecycle test from the same checkout as the fixtures on an
ABI-compatible Linux system. Cargo prints the test executable's path. [eBPF toolchain requirements](engineering.md#2-commands)

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
cargo build --locked -p xudao
cargo test --locked -p xudao-datapath --features ebpf --test ebpf_netns --no-run
```

Copy `target/debug/xudao` to `/suite/xudao`, the test executable to `/suite/ebpf_netns`,
and the complete `tests/netns/` and `tests/linux-618/` directories to `/suite/tests/`.
Boot the initial stable 6.18 release or a 6.18.y update with matching modules from a
signed distro package. Give the runner at least three available vCPUs for the port-rule
differential. Include vmlinux BTF, TUN, TC BPF, nftables with NFQUEUE, iproute2,
bpftool, ethtool, procps, util-linux, Python 3 and standard shell utilities including
`timeout`. Run as root with the guest NIC disconnected.

```sh
modprobe tun
sh /suite/tests/linux-618/run.sh /suite/xudao /suite/ebpf_netns
```

The runner reads `/proc/config.gz` or the matching config under `/boot`. Load
`configs` first if the distro provides `/proc/config.gz` through that module.
Invalid arguments, an unsuitable kernel or UID, and failed preflight commands exit 2.
Once checks begin, the runner attempts every fixture. It exits 1 if any check fails,
77 if any check skips and the rest pass or skip, and 0 when every check passes.

The original checkout kept the 6.18.0 signed package, `archive.log`,
`full.serial.log` and the live `full.config` under
`target/validation-artifacts/linux-618-0-4d4efdb/`. The 6.18.67 transcripts (`one-cpu-final.serial.log`, `port-rules.serial.log`
and `full-replay.serial.log`) are under `target/validation-artifacts/linux-618-4d4efdb/`.
