# 0010: First eBPF fast-path slice — forwarded-ingress DIRECT bypass

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Linux forwarded-ingress DIRECT was implemented on 2026-12-09. The benchmark
  report compares this slice with hybrid capture and ABI 2. The classifier-only
  GKI object now has a host-side netns closure (build, embed, load, attach,
  transport rules, reload, cleanup) on the Linux runner. The parser
  `BPF_PROG_TEST_RUN` harness is wired into the trusted netns gate.
  Coverage-guided fuzzing remains pending. Android GKI 6.1 device validation,
  SELinux/netd integration, the root helper, and forwarding CPU qualification
  are pending. [Datapath benchmarks](../ebpf-benchmarks.md)
- Related: [0002](0002-hybrid-linux-datapath.md),
  [0005](0005-ipv6-tcp-transparent.md),
  [0007](0007-zero-downtime-reload.md),
  [0008](0008-process-metadata.md),
  [architecture](../architecture.md), [engineering](../engineering.md)

## Context

### Current datapath

`xudao-datapath` currently captures traffic with two userspace-backed
mechanisms ([nft.rs](../../crates/xudao-datapath/src/nft.rs),
[tproxy.rs](../../crates/xudao-datapath/src/tproxy.rs),
[tun.rs](../../crates/xudao-datapath/src/tun.rs)):

- Every forwarded TCP packet is offered to an nftables `tproxy` rule in
  prerouting; locally generated TCP is redirected in the output NAT hook.
  Accepted connections are handled by the proxy engine through a transparent
  socket.
- UDP is marked `0x2` and policy-routed into a TUN device. The datapath reads
  every datagram from the TUN, relays it through the engine, and synthesizes
  replies from the original destination.
- Marks `0x1` (TPROXY delivery), `0x2` (UDP TUN capture), and `0x4` (outbound
  socket bypass) are fixed; policy tables `2023` and `2024` carry the marked
  traffic.
- The rule engine is userspace-only. A connection whose first matching rule is
  `DIRECT` still consumes a transparent socket or TUN flow and is relayed
  through userspace before it reaches the network.

That is correct and it preserves the original destination (ADR 0002 and ADR
0005), but it is unnecessary work for forwarded traffic that is definitely
direct. The architecture calls for a TC fast path that keeps direct traffic in
the kernel and punts uncertain cases to userspace
([architecture.md](../architecture.md), section 4; `AGENTS.md` rules 5-7).
ADR 0007 already gives the userspace side an immutable `EngineState` snapshot
with atomic publication; this decision must fit that model rather than replace
it. ADR 0008 discusses per-connection metadata but explicitly treats eBPF as a
future path, not a prerequisite.

### Investigation environment

The findings below were measured on the investigation host. All privileged
experiments ran in throwaway network namespaces; no host interface, qdisc,
filter, or route was changed. Throwaway C and Rust probes live under
`/tmp/xudao-ebpf-exp` and `/tmp/xudao-aya-probe`; none is part of the
repository.

```text
$ uname -a
Linux tx 7.3.7-zen1-1-zen #1 ZEN SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 16:41:01 +0000 x86_64 GNU/Linux

$ ls -l /sys/kernel/btf/vmlinux
-r--r--r-- 1 root root 6444354 Dec  8 00:20 /sys/kernel/btf/vmlinux
$ stat -c '%s bytes' /sys/kernel/btf/vmlinux
6444354 bytes

$ stat -fc %T /sys/fs/cgroup
cgroup2fs
$ mount | grep ' /sys/fs/cgroup '
cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot,memory_hugetlb_accounting)
$ cat /sys/fs/cgroup/cgroup.controllers
cpuset cpu io memory hugetlb pids rdma misc dmem

$ sysctl kernel.unprivileged_bpf_disabled net.core.bpf_jit_enable \
    net.ipv4.ip_forward net.ipv6.conf.all.forwarding kernel.kptr_restrict
kernel.unprivileged_bpf_disabled = 2
net.core.bpf_jit_enable = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
kernel.kptr_restrict = 0
$ sudo sysctl net.core.bpf_jit_harden
net.core.bpf_jit_harden = 0

$ ulimit -l
8192
$ id
uid=1000(user) gid=1000(user) groups=1000(user),960(nopasswdlogin),998(wheel)
$ grep '^Cap' /proc/self/status
CapInh:	0000000800000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
$ sudo sh -c 'grep ^Cap /proc/self/status'
CapInh:	0000000800000000
CapPrm:	000001ffffffffff
CapEff:	000001ffffffffff
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000

$ mount | grep ' /sys/fs/bpf '
bpf on /sys/fs/bpf type bpf (rw,nosuid,nodev,noexec,relatime,mode=700)
```

Relevant kernel configuration from `/proc/config.gz`:

```text
CONFIG_BPF=y
CONFIG_BPF_JIT=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_BPF_SYSCALL=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DUMMY=m
CONFIG_NETKIT=y
CONFIG_NET_ACT_BPF=m
CONFIG_NET_CLS_ACT=y
CONFIG_NET_CLS_BPF=m
CONFIG_NET_SCH_INGRESS=m
CONFIG_NFT_TPROXY=m
CONFIG_NF_TABLES=m
CONFIG_VETH=m
```

The host kernel is newer than the project minimum (6.18+), but it is not a
6.18 kernel. This proves that the required features exist on this kernel; it
does not replace a 6.18 gate or the Android GKI 6.1 gate in CI. Host forwarding
is disabled, so every forwarding test must enable it inside a network
namespace, as the existing e2e tests do.

Toolchain:

```text
$ for c in clang llc llvm-strip llvm-objdump bpftool cargo rustc rustup bpf-linker; do
    printf '%-14s ' "$c"; command -v "$c" || echo MISSING; done
clang          /usr/bin/clang
llc            /usr/bin/llc
llvm-strip     /usr/bin/llvm-strip
llvm-objdump   /usr/bin/llvm-objdump
bpftool        MISSING
cargo          /usr/bin/cargo
rustc          /usr/bin/rustc
rustup         MISSING
bpf-linker     MISSING

$ clang --version | head -1
clang version 23.1.5
$ cargo --version
cargo 1.100.1 (3acc79c0c 2026-11-05) (Arch Linux rust 1:1.100.1-1)
$ rustc --version
rustc 1.100.1 (20ddd0171 2026-11-25) (Arch Linux rust 1:1.100.1-1)
$ pkg-config --modversion libbpf
1.8.0
$ tc -V
tc utility, iproute2-7.3.0, libbpf 1.8.0
$ nft --version
nftables v1.1.7 (Commodore Bullmoose #8)

$ rustc --print target-list | grep -E '^bpf(el|eb)-unknown-none$'
bpfeb-unknown-none
bpfel-unknown-none
$ rustc --target bpfel-unknown-none --print target-libdir
/usr/lib/rustlib/bpfel-unknown-none/lib
$ rustc --target bpfel-unknown-none --crate-type lib --emit=metadata \
    -o /tmp/xudao-ebpf-probe/probe.rmeta /tmp/xudao-ebpf-probe/probe.rs
error[E0463]: can't find crate for `core`
  |
  = note: the `bpfel-unknown-none` target may not be installed
  = help: consider building the standard library from source with `cargo build -Zbuild-std`
exit=1
```

At investigation time the BPF target names were recognized, but the target's
`core` was not installed and `rustup`, nightly, and `bpf-linker` were absent.
`rust-src 1.100.1` was installed, and the distribution offered
`bpf-linker 0.11.0-2`, but neither made the repository's Rust eBPF build
reproducible by itself. The implementation task later closed this gap with a
non-rustup nightly toolchain (section 9); it was an implementation bootstrap
requirement, not a kernel limitation.

Aya crates are fetchable and their APIs were inspected:

```text
aya 0.16.0 (latest 0.16.0), rust-version 1.98.0
aya-ebpf 0.3.0, rust-version 1.98.0
aya-ebpf-macros 0.4.0, rust-version 1.98.0
aya-build 0.2.1, rust-version 1.98.0
bpf-linker 0.13.0
```

Aya 0.16 provides `maps::ArrayOfMaps`, `maps::lpm_trie::{LpmTrie, Key}`,
`programs::SchedClassifier`, `TcAttach::Netlink`, and `SchedClassifier::test_run`.
The eBPF-side crate has BTF `ArrayOfMaps` and `LpmTrie` definitions and a
`#[classifier]` macro that emits a `classifier` section. The lock on `aya` +
CO-RE does not require a specific version; this ADR uses 0.16/0.3 because they
are the versions whose loader-side map-in-map and LPM APIs were verified here.

### What was actually loaded

A throwaway TC classifier was compiled with `clang -target bpf` and loaded with
libbpf 1.8. It parses Ethernet/IPv4/IPv6 TCP and UDP, uses IPv4 and IPv6 LPM
tries, installs them behind two-generation `ARRAY_OF_MAPS`, checks a versioned
state map, counts punt reasons in a per-CPU array, and sets
`skb->mark |= 0x8` only for a map-matched DIRECT destination. It punts DNS
(UDP/TCP 53), QUIC (UDP 443), IPv4 fragments, IPv6 extension headers, and
malformed packets.

```text
$ clang -target bpf -O2 -g -c classifier.bpf.c -o classifier.bpf.o
$ stat -c '%s bytes' classifier.bpf.o
31264 bytes
$ llvm-readelf -S classifier.bpf.o | grep -E 'classifier|\.maps|\.BTF'
  [ 3] classifier        PROGBITS        0000000000000000 000040 000c80 00  AX  0   0  8
  [ 5] .maps             PROGBITS        0000000000000000 000cc0 000100 00  WA  0   0  8
  [17] .BTF              PROGBITS        0000000000000000 002f80 001233 00      0   0  4
  [19] .BTF.ext          PROGBITS        0000000000000000 0041b4 000ac0 00      0   0  4

$ sudo /tmp/xudao-ebpf-exp/loader /tmp/xudao-ebpf-exp/classifier.bpf.o
loaded /tmp/xudao-ebpf-exp/classifier.bpf.o
  v4 tcp direct: retval=0 duration=978ns
  v4 tcp punt: retval=0 duration=977ns
  v4 dns punt: retval=0 duration=978ns
  v4 quic punt: retval=0 duration=1397ns
  v4 fragment punt: retval=0 duration=978ns
  v6 tcp direct: retval=0 duration=1467ns
  v6 tcp punt: retval=0 duration=1886ns
  v4 direct after gen swap: retval=0 duration=908ns
  disabled punt: retval=0 duration=908ns
PASS
```

The `duration` values are the kernel's per-test-run numbers; they are not
forwarding throughput measurements and must not be presented as such.

The same object was attached with `cls_bpf` netlink on `lo` inside a throwaway
network namespace and then detached:

```text
filter protocol all pref 49152 bpf chain 0
filter protocol all pref 49152 bpf chain 0 handle 0x1 classifier.bpf.o:[classifier] direct-action not_in_hw id 109 name classify tag 23744be6c51a67de jited
```

A second probe used `bpf_loop`, confirming the helper the architecture wants
for later bounded iteration. The first slice does not use it, but the verifier
accepted it and `tc` attached it:

```text
$ llvm-objdump -d loop.bpf.o | grep 'call 0xb5'
       5:	85 00 00 00 b5 00 00 00	call 0xb5
filter protocol all pref 49152 bpf chain 0 handle 0x1 loop.bpf.o:[classifier] direct-action not_in_hw id 114 name loop_prog tag 3ad20de214453cef jited
```

Kernel BTF was parsed independently of any program:

```text
$ /tmp/xudao-ebpf-exp/btfprobe
vmlinux BTF type_cnt=144667
task_struct id=132256
```

The same libbpf-style BTF map object was loaded by a throwaway userspace probe
using `aya 0.16.0`. The probe created both LPM maps, populated them, installed
them into the `ARRAY_OF_MAPS` generations, set the state map, loaded the TC
program, and attached it with `TcAttach::Netlink`:

```text
aya loaded object
aya created and installed v4 LPM generation
aya created and installed v6 LPM generation
aya published ABI/generation
aya loaded TC program
aya attached TC ingress to lo
aya detached TC ingress
```

The nftables half of the design was tested in a throwaway network namespace
using `tc ... matchall action skbedit mark 8` to simulate the eBPF mark. Without
the mark, the test drop rule saw the datagram; with the mark, the `ct mark`
rules returned and the drop counter did not increase for the marked datagram:

```text
--- without direct mark: UDP/9999 must hit drop ---
ct mark & 0x00000008 == 0x00000008 counter packets 0 bytes 0 return
meta mark & 0x00000008 == 0x00000008 ct state new ct mark set ct mark | 0x00000008 counter packets 0 bytes 0 return
udp dport 9999 counter packets 1 bytes 29 drop

--- with direct mark: UDP/9999 must bypass drop ---
ct mark & 0x00000008 == 0x00000008 counter packets 1 bytes 57 return
meta mark & 0x00000008 == 0x00000008 ct state new ct mark set ct mark | 0x00000008 counter packets 1 bytes 29 return
udp dport 9999 counter packets 1 bytes 29 drop
```

The second output shows the drop counter still at one packet: the marked
datagram was returned by the direct rules and did not reach the drop. The
57-byte `ct mark` counter includes a second traversal/related packet on
loopback; it is not a byte-count benchmark. This probe placed the expressions
directly in the base `prerouting` chain, where `return` ends evaluation. The
production `direct` chain is reached through `jump`, so it uses `accept`
(section 6).

### Load, attach, and cleanup findings

- `bpf_tc_hook_create`/`bpf_tc_attach` and `tc filter add ... bpf da obj`
  both worked. The filter was attached in direct-action mode and reported as
  JITed.
- `bpf_tc_hook_destroy` did **not** remove the `clsact` qdisc. After the loader
  printed success, `tc qdisc show dev lo` still contained
  `qdisc clsact ffff: parent ffff:fff1`. An explicit
  `tc qdisc del dev lo clsact` removed it. Cleanup must not rely on
  `hook_destroy`.
- A raw libbpf detach succeeded only with a fresh options struct
  (`prog_fd = 0`, the attach handle/priority); reusing the attach options
  returned `EINVAL`. The aya probe's link detach succeeded. The loader must
  follow the library's documented link ownership rather than copy raw options.
- No objects were pinned. All network-namespace state was removed; `ip netns
list` was empty after each experiment. No host network state was touched.
- `bpftool` is missing, so `bpftool prog load`/`bpftool prog run` were not used.
  The libbpf loader and `tc`, followed by the aya loader, cover the same
  kernel path. A future CI image should install `bpftool` for diagnostics.

### What this ADR does not establish

- At investigation time, the `aya-ebpf` Rust object was not built: the host
  lacked rustup, a nightly toolchain, `bpf-linker`, and the `bpfel` target's
  `core`. The implementation task later built it with a non-rustup nightly
  toolchain (section 9).
- No packet was forwarded between real LAN/WAN namespaces with the eBPF
  program attached during the investigation; the nftables direct-mark path and
  the program's packet parser were tested separately. The implemented netns
  e2e now covers forwarded IPv4/IPv6 TCP/UDP DIRECT bypass and proxied punts
  (section 11).
- No Android GKI 6.1 device or VM was used. The GKI object now builds and passes
  the host-side netns loader/ABI/transport-rule closure, but remains untested on
  GKI 6.1 device/VM conditions, SELinux, netd, and the root helper.
- No end-to-end physical-NIC measurement exists, and no Android GKI 6.1
  device/VM measurement exists. The Linux namespace benchmark results are in
  [Datapath benchmarks](../ebpf-benchmarks.md). The expected wins below are
  hypotheses with a measurement plan, not results.

## Decision

### 1. Scope: a DIRECT-only accelerator for forwarded ingress

The first slice is a TC ingress classifier on explicitly configured forwarding
ingress interfaces. It enforces exactly one kernel decision:

- **DIRECT:** set a new `DIRECT_MARK` (`0x8`) on the skb and return
  `TC_ACT_OK`. The existing nftables rules see the mark and leave prerouting
  (via `accept` in the `direct` chain) before TPROXY/TUN capture, so the kernel
  routes or forwards the packet normally.

Everything else is **PUNT**: the program returns `TC_ACT_OK` without the mark,
and the existing TPROXY/TUN/userspace path makes the decision exactly as it
does today. The first slice does not redirect into a TUN device, does not call
`bpf_sk_assign`, does not rewrite addresses or ports, and does not create
per-flow NAT state. It is a bypass accelerator, not a replacement datapath.

```mermaid
flowchart TD
    LAN[LAN ingress] --> TC[TC cls_bpf ingress]
    TC -->|DIRECT mark| FWD[Kernel routing and forwarding]
    TC -->|PUNT| NFT[nft prerouting]
    NFT -->|TPROXY or TUN| DP[Userspace datapath]
    DP --> ENG[Proxy engine]
    FWD --> NET[Network]
    ENG --> NET
```

Traffic coverage in the first slice:

| Traffic                                                        | First-slice behavior | Existing path retained                    |
| -------------------------------------------------------------- | -------------------- | ----------------------------------------- |
| Forwarded IPv4/IPv6 TCP to a DIRECT prefix                     | mark and `TC_ACT_OK` | kernel forwarding; no userspace relay     |
| Forwarded TCP to any other destination                         | punt                 | nft TPROXY and proxy engine               |
| Forwarded IPv4/IPv6 UDP to a DIRECT prefix, not port 53 or 443 | mark and `TC_ACT_OK` | kernel forwarding; no TUN relay           |
| Forwarded UDP/TCP DNS (port 53)                                | punt                 | DNS redirect/TUN hijack                   |
| Forwarded UDP 443 (QUIC)                                       | punt                 | `block_quic` or TUN relay                 |
| Local output TCP/UDP                                           | no eBPF              | existing output NAT/TPROXY and TUN        |
| IPv4 fragments, IPv6 extension headers, non-TCP/UDP            | punt                 | existing behavior (fragments are dropped) |
| WAN ingress                                                    | no eBPF              | existing behavior                         |

The scope is deliberately asymmetric: forwarded DIRECT traffic is where the
largest safe win is available without duplicating the proxy engine's
original-destination and flow-state machinery. Local output is a follow-up
because TC egress runs after the output NAT/TPROXY decision; it needs a
cgroup/skb or socket hook and UID-aware attribution. WAN ingress is not
attached because bypassing capture there would also bypass the operator's
inbound policy and is not needed for LAN forwarding.

### 2. Program type and attach points

- Program type: `BPF_PROG_TYPE_SCHED_CLS` (TC classifier), `#[classifier]`,
  section `classifier`, direct-action.
- Attach point: `clsact` **ingress** via netlink `cls_bpf`
  (`aya::programs::TcAttach::Netlink { parent: TcAttachType::Ingress.into(),
options: NlOptions::default() }`). Do not use TCX: TCX requires Linux 6.6+
  and Android GKI 6.1 does not have it. Netlink `cls_bpf` exists on both
  targets and gives a deterministic parent/priority/handle for cleanup.
- Interface selection: an explicit list in configuration (for example
  `ebpf.interfaces = ["lan0"]`). No auto-detection, no "all interfaces", and
  no WAN ingress by default. Config validation rejects `lo`, the configured
  TUN device, duplicate names, and empty lists when enabled; the loader rejects
  names that do not exist or are down before creating kernel state. This avoids
  silently accelerating the wrong side of a router.
- Attach one program object to each configured interface. Attachment is
  all-or-nothing: if any interface fails, detach the links and remove the
  qdiscs created on the interfaces that succeeded, then fall back to TPROXY.
  A partial acceleration set is harder to reason about and harder to observe.
- Use a stable program name, `xudao_classify` (14 characters), so startup
  reconciliation can remove a stale filter left by a previous crash. Use a
  fixed filter priority/handle (for example priority 1, handle 1) and record
  them in `EbpfServer` for exact cleanup.
- The program never returns `TC_ACT_SHOT` in this slice. A bad packet is a
  punt, not a drop. REJECT semantics (especially TCP reset behavior) are a
  later decision.

### 3. Packet parsing and punt policy

The program parses only the minimum needed to make an exact DIRECT decision:

- Ethernet L2; VLAN, QinQ, MPLS, and PPPoE are unsupported and punt.
- IPv4: version 4, `ihl >= 5`, no `MF` and no fragment offset, protocol TCP or
  UDP, complete L4 header. TCP data offset must be at least 5; UDP length must
  be at least 8. IPv4 options are skipped by using `ihl`.
- IPv6: version 6, next header immediately TCP or UDP. Extension headers,
  fragment headers, ESP/AH, and jumbograms punt. IPv4-mapped IPv6 destinations
  punt in the first slice rather than silently using the v4 rules.
- TCP checksum and UDP checksum are not validated; the kernel will do normal
  validation. Do not compute checksums in the fast path.
- DNS: TCP and UDP destination port 53 punt, regardless of any DIRECT prefix
  covering the server. This preserves the existing local redirect and
  forwarded TUN DNS hijack.
- QUIC: UDP destination port 443 punts. This preserves `block_quic` and the
  existing TUN relay semantics. TCP 443 may be directed.
- Any malformed, truncated, unknown, or unsupported packet punts with a
  reason counter. No per-packet log is emitted.

The program always returns `TC_ACT_OK`. On a DIRECT result it performs a
read-modify-write of `__sk_buff.mark` with `skb->mark |= 0x8` to preserve other
bits. `aya-ebpf` 0.3 exposes `TcContext::set_mark` but no getter; the program
uses `EbpfContext::as_ptr()` and a `// SAFETY:` raw-pointer block to update the
`__sk_buff` field. The throwaway C probe used the equivalent
`skb->mark |= 0x8` form and the verifier accepted it. This raw access must be
centralized in one small helper with a safety comment, not repeated throughout
the classifier.

### 4. First supported rule subset

The first slice compiles only an ordered leading run of non-overlapping
`IP-CIDR` rules, optionally followed by a terminal `MATCH` rule. Everything
after the first unsupported or overlapping rule punts. This is narrow on
purpose: it is exact, testable against the userspace matcher, and still covers
the common "direct prefixes first, then domain/proxy rules" configuration
shape.

| Rule shape                                                                                                                                     | First-slice handling                                                               |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `IP-CIDR,<prefix>,DIRECT`                                                                                                                      | insert `DIRECT` for the prefix                                                     |
| `IP-CIDR,<prefix>,<other target>`                                                                                                              | insert `PUNT` for the prefix                                                       |
| terminal `MATCH,DIRECT` after the compiled run                                                                                                 | insert a `/0` `DIRECT` default for each family without an existing `/0` prefix     |
| terminal `MATCH,<other target>`                                                                                                                | no default; unmatched traffic punts                                                |
| any other rule (`DOMAIN`, `GEOIP`, `GEOSITE`, `SRC-IP-CIDR`, ports, `RULE-SET`, `PROCESS`, `UID`, `IN-NAME`, `NETWORK`, `AND`/`OR`/`NOT`, ...) | stop compiling at that rule; no later rule is trusted; all unmatched traffic punts |
| overlapping `IP-CIDR` rule in the compiled run                                                                                                 | stop before the overlapping rule; earlier compiled entries stay                    |
| no `DIRECT` entry and no default                                                                                                               | do not attach eBPF; keep TPROXY/TUN                                                |

The exact compiler procedure:

1. Walk the validated rule list in order. Collect `IpCidr` rules until the
   first rule that is not an `IpCidr`. If that rule is a `Match` (whether or
   not it is last), it is the terminal rule for the compiled run; later rules
   are unreachable in the userspace engine. Any other rule stops the run with
   no default.
2. For each collected `IpCidr`, check for overlap with earlier collected
   prefixes of the same family. On overlap, stop before that rule; do not
   compile it or any later rule. Prefixes of different families do not
   overlap.
3. Insert each collected rule: `DIRECT` if its target is the built-in
   `DIRECT`, otherwise `PUNT`. The explicit `PUNT` entries are required only
   when a terminal `MATCH,DIRECT` supplies a `/0` default; keeping them
   unconditional makes the map self-describing and lets the loader verify the
   complete decision set.
4. If the terminal rule is `MATCH,DIRECT`, insert a `/0` `DIRECT` entry for
   each family that does not already have a compiled `/0` prefix. If a
   compiled `/0` rule exists, the terminal `MATCH` is unreachable for that
   family and must not overwrite the existing key. If the terminal rule is
   another target or there is no `MATCH`, do not insert a default; the map's
   miss result is PUNT.
5. If the resulting plan has no `DIRECT` entry and no default, do not attach
   eBPF. A classifier that always punts would add cost without benefit; a plan
   containing only `PUNT` entries is a no-op and must not be attached.
6. Bound the plan: 16,384 rules per family by default, 65,536 hard cap. A
   larger plan is rejected, not truncated; truncation would silently change
   first-match semantics. Rejection means no fast path for that reload, and
   the old map stays live.

`IP-CIDR` rules with either `no-resolve` setting are eligible. For forwarded
traffic the destination is already an IP; the userspace matcher compares
`flow.dst_ip`, so the direct decision is exact. A rule target other than the
built-in `DIRECT` is never evaluated in the kernel, even if a proxy group
would eventually select DIRECT; the kernel cannot know that statically.

The compiler lives behind the same immutable `EngineState` construction that
already validates configuration. It returns a neutral `FastPathPlan` (CIDR
list, action, rule id) or a reason why the subset is unsupported; a fast-path
limitation must not invalidate the userspace configuration by itself. The
datapath consumes the plan without learning the rule AST. Unit tests and a
property test must compare the kernel plan with the userspace first-match
result for the supported subset, including overlaps, terminal `MATCH`, and
v4/v6 interleavings.

### 5. Map ABI and update model

The ABI is versioned in one state value and uses aya's BTF map types. Names
must fit the kernel's 15-character map-name limit.

```rust
pub const ABI_VERSION: u32 = 1;
pub const DIRECT_MARK: u32 = 0x8;

pub const ACTION_PUNT: u32 = 0;
pub const ACTION_DIRECT: u32 = 1;

pub const MAX_RULES_DEFAULT: u32 = 16_384;
pub const MAX_RULES_HARD: u32 = 65_536;

#[repr(C)]
pub struct FastPathState {
    pub abi_version: u32, // ABI_VERSION
    pub enabled: u32,     // 0 or 1
    pub active_gen: u32,  // 0 or 1
    pub flags: u32,       // reserved, zero in v1
}

#[repr(C)]
pub struct RuleValue {
    pub action: u32,  // ACTION_PUNT or ACTION_DIRECT
    pub rule_id: u32, // index in the validated rule list; diagnostics only
}

pub type AddrV4 = [u8; 4];  // network order
pub type AddrV6 = [u8; 16]; // network order

// Map keys are aya::maps::lpm_trie::Key<AddrV4/AddrV6>:
// a packed u32 prefix_len followed by the address bytes.
// Sizes: v4 key 8 bytes, v6 key 20 bytes, value 8 bytes.
```

Maps:

| Map name         | Type          | Key             | Value           | Entries / flags                       |
| ---------------- | ------------- | --------------- | --------------- | ------------------------------------- |
| `XUDAO_STATE`    | array         | `u32` index 0   | `FastPathState` | 1                                     |
| `XUDAO_STATS`    | per-CPU array | `u32` index     | `u64`           | 16 fixed counters                     |
| `XUDAO_RULES_V4` | array of maps | `u32` slot 0/1  | inner v4 map    | 2 slots                               |
| `XUDAO_RULES_V6` | array of maps | `u32` slot 0/1  | inner v6 map    | 2 slots                               |
| inner v4/v6      | LPM trie      | `Key<AddrV4/6>` | `RuleValue`     | `MAX_RULES_HARD`, `BPF_F_NO_PREALLOC` |

The LPM trie must set `BPF_F_NO_PREALLOC`; the kernel rejects an LPM trie
without it. The shared ABI module defines `FastPathState`, `RuleValue`, and the
address types, and asserts the sizes above. In userspace the loader implements
`aya::Pod` for `RuleValue` and `FastPathState` with a safety comment; the
address arrays get `aya`'s blanket array `Pod` implementation. The inner map
template is sized at `MAX_RULES_HARD` so `ebpf.max_rules` can be raised without
loading a new object; `MAX_RULES_DEFAULT` is the default plan limit, not the
map's allocation limit. With `BPF_F_NO_PREALLOC`, trie nodes are allocated only
as rules are inserted.

`XUDAO_RULES_V4` and `XUDAO_RULES_V6` are separate because IPv4 and IPv6 LPM
keys have different sizes. A v4 key's address bytes are the IPv4 octets in
network order; userspace uses `Ipv4Addr::octets()`, and the program uses
`to_ne_bytes()` on the network-order `daddr` (the memory bytes are the wire
bytes). IPv6 uses `Ipv6Addr::octets()` and the packet's 16-byte destination.
`bpfel` is the only supported target, so this is little-endian-safe.

Stats indices (v1, append-only; a new ABI version is required to reorder):

| Index | Meaning                     |
| ----: | --------------------------- |
|     0 | DIRECT IPv4 packets         |
|     1 | DIRECT IPv6 packets         |
|     2 | punt: no IPv4 rule          |
|     3 | punt: no IPv6 rule          |
|     4 | punt: DNS (port 53)         |
|     5 | punt: QUIC (UDP 443)        |
|     6 | punt: IPv4 fragment         |
|     7 | punt: IPv6 extension header |
|     8 | punt: parse/malformed       |
|     9 | punt: disabled              |
|    10 | punt: missing generation    |
|    11 | punt: rule action is PUNT   |
|    12 | punt: IPv4-mapped IPv6      |
|    13 | punt: VLAN/QinQ/MPLS/PPPoE  |
|    14 | punt: other protocol        |
|    15 | reserved                    |

Generation and publication:

1. Active generation is a slot index, not a monotonic counter. Both slots are
   complete rule sets; a reader never observes a partially populated map.
2. Build a new complete inner map for IPv4 and IPv6 while the old generation
   is live. Populate it with the new plan. Never mutate a map that may still
   be read.
3. Set `STATE.enabled = 0` and publish that state. The running program punts
   from this point; no packet can observe the cross-component reload window.
4. Install the new inner maps into the inactive outer slot with
   `ArrayOfMaps::set`, then set `STATE.active_gen` to the new slot with
   `enabled` still 0.
5. Publish the new userspace `EngineState` with the existing `ArcSwap` store.
6. Set `STATE.enabled = 1`. New packets can now take the direct path under the
   new userspace snapshot.
7. On reload, a map/state failure before step 5 restores the old state
   (old active slot, enabled) and keeps the old configuration. On failure
   after step 5, log the error and leave eBPF disabled; the new configuration
   remains applied and all traffic uses TPROXY/TUN. eBPF is an optimization,
   not a correctness dependency.
8. A plan-compiler failure (unsupported, overlapping, or oversized) is not a
   userspace configuration failure by default. At startup it means no attach
   and fallback. At reload it means `STATE.enabled = 0`, keeping the nft jump
   so existing direct conntrack entries retain their decision, then publishing
   the new userspace snapshot; new flows use TPROXY/TUN. Do not leave the old
   generation enabled while the new userspace config is live. With
   `require = true`, reject the reload and keep the old config instead.
9. Close the userspace inner-map handles after publication. The kernel's
   map-in-map reference and RCU keep the published maps alive for readers; do
   not delete or reuse them.

On the first attach, the nft `jump direct` is inserted after the links are
attached and before `STATE.enabled = 1`; if the jump cannot be inserted, the
links are detached and the path falls back. During later reloads the jump is
already present and only the map state changes.

`bpf_loop` is not used in the first slice. The fast path is one state-array
lookup and at most two map lookups (outer generation, then LPM trie). Bounded
policy iteration is deferred until the subset grows. This keeps verifier
complexity low and avoids a second source of packet-path latency.

### 6. nftables and mark integration

`DIRECT_MARK = 0x8` is a new skb mark bit; it has no policy route and must not
overlap `0x1`, `0x2`, or `0x4`. The existing marks and policy tables stay
unchanged. The direct rules live in a dedicated regular chain, `direct`, with
no hook of its own:

```text
ct mark & 0x8 == 0x8 accept
meta mark & 0x8 == 0x8 ct state new ct mark set ct mark | 0x8 accept
```

The main `inet xudao` prerouting chain reaches that chain through a
`jump direct` inserted at the very top, before the TPROXY mark return, the
bypass sets, DNS/QUIC, and the UDP/TUN capture. The eBPF loader adds the jump
with `nft insert rule inet xudao prerouting jump direct` only after a
successful attach, and removes it before detach. The chain can be created with
the nft table; an unused chain has no effect. This makes activation explicit:
if attach fails, there is no jump, so a stale conntrack mark from a previous
process cannot bypass capture. The nft probe above used the two expressions
directly in the base prerouting chain; the production table reaches the same
expressions through the jump.

The matching rules use `accept`, not `return`. A `return` from a jumped regular
chain only resumes evaluation in the caller, so the packet would continue into
the TPROXY and UDP/TUN capture rules below the jump. `accept` ends evaluation
of the `prerouting` base chain, which is the intended "leave prerouting before
capture" behavior. The historical probe placed the expressions directly in the
base chain, where `return` also ended evaluation; the jump-based production
chain requires `accept`.

The first rule preserves the direct decision of an existing conntrack entry.
The mark is bidirectional, so WAN-side replies to a direct forwarded flow also
accept before the TCP/UDP capture rules; without this, a direct flow would be
accepted as a new proxied connection in the reverse direction. The second rule
activates direct only for a new flow: a rule-map change must not split an
established proxied flow by suddenly marking its later packets. A packet that
is marked mid-flow but is not `ct state new` falls through to the existing
capture path, so the flow keeps the decision it started with (the same per-flow
immutability principle as ADR 0007). The direct counter may count such a packet
even though nft keeps it on the old path; observability labels must describe
this as "kernel requested DIRECT", not "flow became DIRECT". This is
preferable to a misroute or a split TCP flow.

The nft `ct mark` probe above used the exact expressions in the base chain and
confirmed that a marked datagram was accepted before the capture drop while the
unmarked datagram hit it. The program punts DNS and QUIC before the rule lookup,
so a DIRECT entry can never bypass those two special paths. IPv4 and IPv6 use
the same `inet` rules.

The eBPF accelerator is only started when the existing capture path is present
(`tun.enable` or a transparent inbound). If neither exists, there is nothing
to accelerate; installing the direct jump would be harmless but misleading.
If the nft table cannot be installed, eBPF is not attempted. If eBPF attach
fails, the loader never inserts the jump; the chain is unreachable and stale
conntrack marks cannot keep traffic on the direct path.

### 7. Fallback and activation

Current default since ADR 0038: Linux builds ship the `ebpf` feature and default
`ebpf.enable = true` with `ebpf.require = false`; attachment still requires an
explicit ingress list. The opt-in text below records the original design.

Configuration is opt-in:

```toml
[ebpf]
enable = false
interfaces = ["lan0"]
require = false
max_rules = 16384
```

`enable = false` is the default so existing deployments are unchanged.
`require = false` means eBPF is best-effort; `require = true` is for CI and
operators who want startup to fail if the fast path is unavailable. The mihomo
YAML frontend may expose the same settings as a documented xudao extension; it
must not silently enable eBPF.

`enable`, `interfaces`, `require`, and `max_rules` are topology: changing them
requires a process restart, like `tun.enable` in ADR 0007. Only the contents of
`FastPathPlan` (the rule maps) reload in process through the generation
protocol below.

Probe and fallback order:

The table records the designed probe and fallback codes; `ebpf.link.lost` and
`ebpf.reload.publish` remain design entries and are not currently emitted.

| Condition / failure                                     | Behavior                                                                                                                                                | Log code                  |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| `enable = false`, empty interface list, no capture path | do not attempt eBPF                                                                                                                                     | `ebpf.disabled`           |
| Linux below 6.18 (non-Android profile)                  | fallback to TPROXY/TUN                                                                                                                                  | `ebpf.unavailable.kernel` |
| `/sys/kernel/btf/vmlinux` missing or unreadable         | fallback; BTF is required                                                                                                                               | `ebpf.unavailable.btf`    |
| no `CAP_BPF`/`CAP_NET_ADMIN` (or Android root helper)   | fallback; never elevate the main process                                                                                                                | `ebpf.unavailable.cap`    |
| embedded object missing/empty                           | fallback; build produced no eBPF artifact                                                                                                               | `ebpf.unavailable.object` |
| ABI/map definition mismatch                             | refuse, fallback                                                                                                                                        | `ebpf.abi.mismatch`       |
| aya load or verifier failure                            | fallback; keep a bounded verifier log                                                                                                                   | `ebpf.load.verifier`      |
| map create/update failure                               | startup: no attach/fallback; reload: restore old generation and keep old config                                                                         | `ebpf.map.update`         |
| attach failure on any interface                         | detach all, remove the direct jump and created qdiscs, fallback                                                                                         | `ebpf.attach.interface`   |
| nft direct-jump insertion/removal failure               | remove any partial jump, detach links, remove created qdiscs, fallback                                                                                  | `ebpf.nft.hook`           |
| unsupported/overlapping/oversized plan                  | startup: no attach/fallback; reload: disable fast path (`enabled=0`), keep jump for existing direct entries, apply new config; reject if `require=true` | `ebpf.plan.unsupported`   |
| link removed externally at runtime                      | traffic falls back to nft capture; report a health event                                                                                                | `ebpf.link.lost`          |
| reload publication failure before userspace swap        | restore old generation, keep old config                                                                                                                 | `ebpf.reload.publish`     |
| reload publication failure after userspace swap         | leave eBPF disabled, keep new config                                                                                                                    | `ebpf.reload.degraded`    |

Fallback is guaranteed by construction: the existing nft/TUN path is installed
first and is never removed because eBPF failed. An eBPF failure after the nft
table is installed is a no-op for traffic: the direct jump is absent, so the
existing capture rules still see every packet. A failed reload must never leave
a half-published map: the old generation is published until the new one is
complete, and `enabled = 0` is the cross-component barrier.

With `require = true`, any fallback while `enable = true` is a startup error;
with the default `false`, the daemon keeps running on TPROXY/TUN.

### 8. Lifecycle and cleanup

`EbpfServer` owns the aya object, the classifier links, the outer/inner map
handles, the state/stats map handles, the nft direct jump, and the record of
which interfaces had a `clsact` qdisc created by xudao. Drop order is explicit:
set `STATE.enabled = 0`, remove the nft `jump direct` if it was inserted,
detach links, delete only qdiscs we created, then close the aya object. Never
delete a pre-existing `clsact` qdisc or another program's filter. If the qdisc
already existed, `qdisc_add_clsact` reports `AlreadyAttached`; record
`created = false` and leave it in place on cleanup. The loader must not insert
the nft jump until attach has succeeded, and must remove it before detach so a
failed or stopped eBPF path cannot leave stale conntrack marks effective.

Startup reconciliation runs before attach on every configured interface:
remove a stale filter with the `xudao_classify` name from the ingress parent
(`qdisc_detach_program` or the equivalent netlink call), and remove a stale
`clsact` qdisc only when it contains no other filters and was left by a
previous xudao process. This covers `SIGKILL`, abort, and a crash before Drop.
No maps or links are pinned in the first slice, so closing the process fds
frees the programs and maps; only the qdisc/filter can outlive an abnormal
exit, and reconciliation handles it. The nft table itself is rebuilt by the
existing startup cleanup, so a stale direct jump cannot survive; the TC
filter/qdisc is the only cross-crash artifact that needs reconciliation.

The existing daemon already installs a `SIGTERM` handler and drops
`RunningServer`; `RunningServer` must own an `Option<EbpfServer>` and drop it
after aborting packet tasks. Rust unwinding drops the server on panic; if the
release profile aborts instead, startup reconciliation is the recovery path.
Cleanup must be tested on normal shutdown, `SIGTERM`, setup failure, attach
failure on the second interface, and a stale filter from a simulated crash.

### 9. Crate layout, build, and toolchain

```text
crates/xudao-ebpf/
  Cargo.toml          # [lib] crate-type = ["rlib", "cdylib"]
  src/lib.rs          # host stub; no_std/classifier only under target_arch = "bpf"
  src/abi.rs          # FastPathState, RuleValue, AddrV4/V6, constants
  src/classifier.rs   # #[classifier] fn xudao_classify(ctx: TcContext) -> i32
crates/xudao-datapath/src/ebpf/
  mod.rs              # public start/update/shutdown, probes, fallback
  loader.rs           # aya Ebpf load, maps, state/publication, attach
  plan.rs             # neutral RulePlan; no rule AST
  stats.rs            # per-CPU scrape and metric mapping
```

- `xudao-ebpf` is a workspace member but host-buildable: on the host it
  compiles only `abi` (and an `aya::Pod` implementation for the shared types)
  and an empty entry point. `aya-ebpf` and the classifier are behind
  `cfg(target_arch = "bpf")`, so `cargo build/clippy --workspace` on stable
  does not try to build a BPF object. The eBPF build uses the target-specific
  dependencies.
- `xudao-datapath` adds an optional `ebpf` feature with `aya 0.16` and
  `xudao-ebpf` (with its `userspace` feature), Linux-only. Default builds use
  the workspace MSRV. The host `ebpf` feature needs Rust 1.98 for Aya 0.16,
  and classifier objects use a separate nightly build. [Toolchains](../engineering.md#1-toolchain-and-repository)
- `nft.rs` gains the `direct` chain and helpers to insert/remove the
  `jump direct` and to report whether the jump is currently installed. The
  loader uses those helpers only after attach or before detach; the hot path
  never shells out to nft.
- `xudao-common` gains the plain, neutral `FastPathPlan` data type.
  `xudao-rules` grows the pure compiler for the subset above and returns that
  type; `xudao-core` invokes it while building `EngineState` and calls
  `EbpfServer::update` in the reload sequence; `xudao-datapath` consumes the
  plan without depending on the rule AST. `validate_reload_topology` must
  reject changes to `ebpf.enable`, `ebpf.interfaces`, `ebpf.require`, or
  `ebpf.max_rules`, matching the existing TUN/listener rule; rule-map contents
  reload in process.
- `xudao` gains the `ebpf` feature for release binaries and the `[ebpf]`
  configuration section. No existing datapath behavior changes when the
  feature or the config is off.

Build:

- Host: the implementation host used nightly cargo/rustc 1.102.0, a matching
  `rust-src`, `bpf-linker` 0.11.0, `llvm-readelf`, and `bpftool`. `rustup` is
  not required.
- eBPF: nightly supporting `-Z build-std=core`, plus `rust-src`, `bpf-linker`,
  and target `bpfel-unknown-none`. Build with `-C linker=bpf-linker`,
  `panic=abort`, a release profile with optimization and LTO, and no floating
  point. Use `bpfel` for x86_64 and aarch64 (both little-endian); `bpfeb` is not
  a supported target for this slice.
- Preserve `.BTF`/`.BTF.ext` and the BTF map definitions. Strip only
  `.debug_*` sections if size matters; verify the section list with
  `llvm-readelf -S` before embedding.
- `cargo xtask ebpf build` emits `target/ebpf/xudao-ebpf.o`; `cargo xtask ebpf
build --gki` emits `target/ebpf/xudao-ebpf-gki.o` with the `gki` feature.
  `cargo xtask ebpf verify` checks the object's `.BTF` section. The GKI variant
  uses only features available on GKI 6.1 (no TCX, no netkit, no
  `bpf_redirect_peer`, no `bpf_loop` dependency) even if the first source
  happens to be identical. The future Android root helper will select the GKI
  artifact.
- `xudao-datapath/build.rs` resolves `XUDAO_EBPF_OBJECT` or the conventional
  `target/ebpf/xudao-ebpf.o`, copies it into `OUT_DIR`, and generates the
  `include_bytes!` binding. If the object is absent, it generates an empty
  object binding and the runtime reports `ebpf.unavailable.object`, then falls
  back. This keeps ordinary development builds working without a nightly and
  guarantees the embedded object is the only object ever loaded.
- No generated object is committed. Release CI runs the eBPF build first, then
  the host build with `--features ebpf`, and verifies the embedded object's
  BTF/map sections and the fallback path.

The implemented toolchain path was validated on this host: `cargo xtask ebpf
build` produced `target/ebpf/xudao-ebpf.o` with `.BTF`, `.BTF.ext`, `.maps`,
and `classifier` sections; `cargo xtask ebpf build --gki` produced the GKI-named
object; `cargo xtask ebpf verify` accepted both; and a host build with
`--features ebpf` embedded the classifier. The ignored root netns e2e was run
for the first slice (section 11). The scheduled netns job now embeds the GKI
object into a separate daemon and runs the transport-rule fixture against it
(section 11), which closes the host-side loader/ABI/fixture path. It does not
test GKI 6.1 device/VM conditions, SELinux, netd, or the Android root helper,
which is not implemented; no GKI 6.1 benchmark exists yet. Fallback remains the
safety net for unsupported or unavailable kernels.

### 10. Observability

- The eBPF classifier increments per-CPU counters in `XUDAO_STATS`. The stats
  reader scrapes those counters on demand from diagnostic paths, sums them
  across CPUs, and returns the existing fast-path stats view; no periodic
  scraper or timer runs. The netns lifecycle checks and benchmark before/after
  snapshots consume these counters. The `xudao status` CLI provides a separate
  bounded capture-status snapshot for nftables, routes, and BPF attachments.
- Startup, reload, and fallback paths emit structured `tracing` events with
  stable `ebpf.*` codes. The fallback table covers the probe and loader codes.
  Plan compilation reports `ebpf.plan.unsupported`, local TCP admission reports
  `ebpf.local_tcp.plan` and `ebpf.local_tcp.publish`, and unsupported
  configuration reports `ebpf.unavailable.unsupported`. These events and codes
  provide the current fallback diagnostics.
- Prometheus-style metric names, including
  `xudao_ebpf_direct_packets_total` and `xudao_ebpf_fallback_total`, remain
  planned. No Prometheus exporter or public metric registration currently
  exposes those names. Complete fallback metric exposure remains pending, as do
  program and link IDs as public metrics.
- The observability boundary remains strict. There is no per-packet logging or
  packet content in diagnostics, and verifier diagnostics stay bounded. Stats
  are diagnostic evidence and do not determine routing.

### 11. Test and benchmark plan

Unit and property tests:

- Plan compiler: DIRECT/PUNT extraction, terminal `MATCH`, overlap stop,
  v4/v6 interleaving, unsupported rule stop, max-rule rejection, no-DIRECT
  no-attach, and a terminal `MATCH,DIRECT` with an earlier `/0` rule not
  overwriting the existing key.
- ABI: struct sizes/offsets, LPM key layout, IPv4/IPv6 byte order, `Pod`
  safety, stats index stability.
- Parser (via `aya::programs::SchedClassifier::test_run` or a libbpf test
  runner): IPv4/IPv6 TCP/UDP, DNS, QUIC, fragments, extension headers, VLAN,
  truncated headers, IPv4 options, non-TCP/UDP; every malformed input returns
  `TC_ACT_OK` and the expected punt counter.
- Compare the kernel plan against the userspace first-match result for a
  fixture corpus of supported configurations.

Network-namespace e2e (reuse the topology of
[tests/netns/udp_hybrid.sh](../../tests/netns/udp_hybrid.sh)):

Implemented coverage (2026-12-09): `tests/netns/ebpf_direct.sh`, run through
the ignored `xudao-core` `netns_ebpf` test, covers forwarded IPv4/IPv6 TCP/UDP
DIRECT bypass, proxied IPv4 TCP/UDP punts through SOCKS/TUN, a SIGHUP plan
generation change with a held direct flow, cleanup after SIGTERM, and a
`require = true` missing-interface startup failure. The remaining cases below,
coverage-guided parser fuzzing, and GKI 6.1 hardware validation are pending.

The trusted netns job also builds the ignored `xudao-ebpf` library harness with
the explicit `kernel-test` feature (`cargo test --locked -p xudao-ebpf
--features kernel-test --lib --no-run`). Its two library unit tests, not
`--test` binaries, run through Aya's `BPF_PROG_TEST_RUN` for both the generic
and GKI embedded classifiers. They cover the disabled and no-generation paths,
DIRECT IPv4 and IPv6 rules, the conditional IPv4 TCP fallback, PROXY_UDP4
delivery, pre-existing skb marks, DNS and QUIC punts, exact IPv6 rules and
stale-generation mismatches. Every case must return `TC_ACT_OK`, leave the
expected skb mark, and increment only its expected counter. The arbitrary-frame
test mutates each parseable focused sample 64 times and recomputes the expected
DIRECT or punt counter with the userspace parser. `tests/netns/run_ci.py`
builds it unprivileged, verifies the compiled `--ignored --list` names, and
runs each exact name in a `sudo -n unshare` mount/network/PID namespace, where
a zero-match exact run fails. This is a regression gate for structured frames,
not coverage-guided fuzzing or Android GKI 6.1 device validation.

The scheduled netns job added a host-side GKI closure on 2026-12-20: it builds
`target/ebpf/xudao-ebpf-gki.o`, embeds it into a separate daemon, verifies the
bytes, and runs the transport-rule fixture. This is not Android GKI 6.1
validation.
The namespace benchmark records forwarding results and outstanding measurements.
[Datapath benchmarks](../ebpf-benchmarks.md)

1. Direct forwarded IPv4 TCP: LAN client to a WAN echo; a leading
   `IP-CIDR,...,DIRECT` rule; assert echo succeeds, the DIRECT counter
   increases, no proxy connection is created, and the packet is not accepted
   by the transparent listener.
2. Direct forwarded IPv6 TCP: the same with an IPv6 prefix and a v6 client.
3. Direct forwarded UDP (non-53/443): echo succeeds without a TUN flow; no
   userspace relay.
4. DNS punt: forwarded UDP/TCP 53 still reaches the DNS listener/hijack and is
   not direct-marked.
5. QUIC punt: UDP/443 follows `block_quic` when enabled and the TUN relay when
   disabled; never direct-marked.
6. Proxied TCP/UDP: an earlier `IP-CIDR,...,PROXY` or a domain rule still
   reaches the proxy with the original destination preserved; no direct mark.
7. Local output TCP/UDP: unchanged output REDIRECT/TPROXY/TUN behavior; eBPF
   is not invoked.
8. `MATCH,DIRECT` with earlier `IP-CIDR,...,PROXY`: proxied prefixes stay
   captured, everything else is direct, including IPv6.
9. Unsupported configs (domain/ports/process/overlap/oversize) attach nothing
   and preserve the existing userspace result; a plan with only PUNT entries
   is not attached.
10. Fallback: missing BTF (bind-mount/test hook), missing capability, missing
    object, ABI mismatch, verifier rejection, missing interface, nft jump
    insertion failure, and attach failure on the second interface. Startup
    succeeds, TPROXY/TUN works, the expected error code/metric is present, and
    no direct nft jump is inserted; `require=true` turns the same failures
    into a startup error.
11. Reload: swap a direct prefix to a proxied prefix and back while new flows
    are opened. Every flow is wholly direct or wholly proxied; no TCP flow is
    split; existing direct conntrack entries keep their old decision; a valid
    plan publishes atomically. An unsupported/oversized plan disables the fast
    path and applies the new config, or is rejected when `require=true`; it
    must never leave the old enabled map deciding new flows. A change to
    `ebpf.enable`/`interfaces`/`require`/`max_rules` is rejected as
    restart-required.
12. Cleanup: after `SIGTERM`, no `clsact` qdisc, filter, map, link, or direct
    nft jump remains on the test interfaces; after a simulated `SIGKILL`, the
    next start removes the stale filter; pre-existing `clsact` qdiscs are not
    deleted.
13. Android GKI 6.1: load the `gki` object on a GKI 6.1 VM/device, verify BTF,
    SELinux, netlink attach, direct/fallback behavior, and that the app process
    never calls `bpf()`. The host-side Linux netns closure now covers build,
    embed, load, attach, transport rules, reload and cleanup; this device/VM
    case remains pending.

Fuzzing: coverage-guided `cargo fuzz` remains pending. The trusted netns gate
mutates each parseable focused sample 64 times. Every frame must return
`TC_ACT_OK`, leave the expected skb mark, and increment only the counter that
the userspace parser predicts, never panic or drop.

Benchmarks (same host, kernel, MTU, config, and netns topology; record hardware
and tool versions):

- Baseline: current TPROXY/TUN userspace path.
- Candidate: same topology with eBPF DIRECT and the same direct rule set.
- Metrics: forwarded DIRECT TCP/UDP throughput (Gbps), packets/s, CPU per
  Gbps, p99 connection/flow latency, connections/s, syscalls (`strace -c`),
  and userspace packet copies. Also measure proxied TCP/UDP throughput and
  latency to bound the extra parse/map-lookup cost.
- Expected, not claimed: direct traffic should avoid the transparent socket
  accept/relay or TUN read/write and userspace engine entirely; proxied traffic
  should stay within the project's 5% regression gate. No numeric claim is
  made until the harness produces numbers.

### 12. Implementation checklist for the first task

First-slice status (2026-12-09):

- [x] Add `crates/xudao-ebpf` with the shared ABI, host stub, `#[classifier]`
      program, `gki` feature, and target-specific `aya-ebpf` dependency.
- [x] Add the eBPF toolchain/xtask build, BTF-preserving link, object embedding
      in `xudao-datapath/build.rs`, and the empty-object fallback.
- [x] Add the pure `FastPathPlan` compiler for the leading non-overlapping
      `IP-CIDR` subset and its userspace-equivalence tests.
- [x] Add `xudao-datapath::ebpf` with probes, ABI/map validation, map-in-map
      double buffering, `enabled` barrier, attach/detach, stats scrape, and
      startup reconciliation.
- [x] Add `DIRECT_MARK`/`ct mark` nft rules, mark constants, ordering tests,
      and the ownership-aware qdisc cleanup.
- [x] Wire `xudao-core`/`RunningServer` start, reload, and shutdown, plus the
      opt-in `[ebpf]` config and mihomo YAML mapping.
- [ ] Add the remaining tests, including coverage-guided parser fuzzing, crash
      reconciliation, and the full matrix in section 11. The plan/map, netns
      e2e, parser test-run (wired into the trusted netns gate), fallback/reload,
      and cleanup tests exist.
- [ ] Add metrics with the stable fallback codes; the stable codes and
      per-event logs exist, but metric exposure does not.
- [ ] Validate the GKI 6.1 object on a device/VM, including SELinux and netd,
      and add the Android root-helper interface; the host-side Linux netns
      closure exists, but do not make unrooted Android depend on eBPF.
- [ ] Run and publish the benchmark matrix; the functional checks and netns e2e
      pass, and the English docs plus the zh-CN README are updated.

## Consequences

### Benefits

- Forwarded DIRECT TCP and UDP no longer enter TPROXY/TUN or the userspace
  relay. That removes the largest avoidable cost for traffic that never needs
  a proxy, without changing the proxied path.
- The first slice exercises the real prerequisites for Phase 3: BTF/CO-RE,
  embedded object loading, versioned maps, map-in-map publication, TC
  attach/detach, fallback, metrics, and cleanup.
- The rule compiler is exact for a well-defined subset and is tested against
  the userspace matcher; uncertain traffic is never guessed.
- The design preserves the original destination by construction: direct
  packets are not rewritten and proxied packets keep the existing TPROXY/TUN
  mechanisms. No conntrack NAT or reply synthesis is introduced.
- The `ct mark` persistence keeps existing flows on the decision they started
  with while a reload changes new-flow policy, consistent with ADR 0007.

### Costs and limitations

- The first slice is narrow: it only accelerates forwarded ingress and only
  when the leading rule run is non-overlapping `IP-CIDR` plus an optional
  terminal `MATCH`. Domain, GEOIP/GEOSITE, rule-set, port, source, process,
  UID, and logical rules stop the plan. Most real configurations will fall
  back until later slices.
- Local output is not accelerated. It needs a cgroup/skb or socket hook and
  UID-aware attribution; TC egress is too late for the output NAT/TPROXY
  decision.
- Direct traffic still traverses normal routing, netfilter conntrack, and the
  firewall. The win is removal of the userspace relay, not a zero-cost packet
  path.
- The `ct mark` rules add conntrack interaction to direct traffic. This needs
  e2e coverage on both families and with the existing policy tables.
- A reload deliberately sets `enabled = 0` while the new maps and userspace
  snapshot are published. Existing direct conntrack entries keep bypassing,
  but new flows use the userspace path during this short window. This is
  bounded, intentional, and preferable to observing a mixed rule set.
- Direct UDP decisions rely on the conntrack mark lifetime. A direct UDP flow
  that stays idle longer than its conntrack entry may be treated as a new flow
  and recaptured by TPROXY/TUN; this is consistent with UDP soft state but must
  be documented for operators.
- eBPF requires root or `CAP_BPF` + `CAP_NET_ADMIN`; the main Android app must
  not acquire them. Rooted Android needs the separate helper and SELinux
  validation.
- The aya loader raises the eBPF feature's toolchain requirement to Rust 1.98;
  default builds follow the workspace MSRV. Release binaries that embed the
  classifier enable `ebpf` and build the object with nightly and `bpf-linker`.
- The `clsact` qdisc cleanup is error-prone; `bpf_tc_hook_destroy` was observed
  to leave the qdisc in place. The loader must track ownership and delete
  explicitly, and startup reconciliation must clean stale filters.
- A mid-flow rule change can make the direct counter count a packet that nft
  keeps on the old path. This is an observability caveat, not a routing bug;
  it is preferable to splitting a flow.
- TC netlink `cls_bpf` is not the modern TCX path. TCX can be considered later
  for Linux-only deployments, but it cannot be the GKI 6.1 baseline.

### Compatibility and migration

- Existing deployments are unchanged: `ebpf.enable` defaults to false, and the
  TPROXY/TUN path remains fully functional when the feature is off,
  unavailable, unsupported, or reloaded incorrectly.
- Operators who opt in must list forwarding ingress interfaces. There is no
  automatic LAN/WAN detection in the first slice; a wrong list is a
  configuration error, not a silent fast path.
- There is no wire-format or configuration-model change for proxied traffic.
  The only new configuration is the documented `[ebpf]` section and its
  YAML extension mapping.
- Linux below 6.18 is unsupported, as before. Android GKI 6.1 uses the separate
  object and netlink attach; unrooted Android continues to use `VpnService`.
- Rollback is config-only: set `ebpf.enable = false` and restart, or build
  without the `ebpf` feature/object. Enabling, disabling, changing interfaces,
  or changing `max_rules` is a topology change, not an in-process reload. The
  direct jump is not installed, so stale conntrack marks are ignored and the
  existing datapath remains. Existing connections may be recaptured by the
  TPROXY/TUN path after the restart, as with any process restart.

### Security

- Only the embedded object is loaded; the loader never accepts a path from
  configuration or the network. The verifier log is the only diagnostic.
- The main process must not elevate itself on Android. The root helper owns
  privileged setup and cleanup; the app remains unprivileged and never closes
  descriptors it does not own.
- The classifier never drops packets. A malformed or unsupported packet is a
  punt, and the existing kernel/userspace path decides what to do.
- Interface names and plan sizes are bounded and validated. The map is
  bounded, and the loader rejects oversized plans rather than truncating.
- The direct mark is a single dedicated bit and is not given a policy route;
  it cannot accidentally route traffic to loopback or bypass the proxy's
  outbound mark.

## Alternatives

- **Full TC redirect plus `bpf_sk_assign` and TUN in the first slice.**
  Rejected. It would require a TUN device, reply-path NAT, flow state,
  original-destination preservation for a new redirect mechanism, and a new
  cleanup surface. It is the eventual Phase 3 shape, but it is too large to
  validate safely before the loader/map/reload/fallback foundations exist.
  The DIRECT-only slice delivers a measurable direct-traffic win first.
- **TCX attach.** Rejected for the first slice. TCX requires Linux 6.6+ and is
  not available on Android GKI 6.1. Netlink `cls_bpf` works on both targets and
  was verified here. Revisit TCX for Linux-only deployments after the slice is
  stable.
- **Per-flow eBPF state map instead of `ct mark`.** Deferred. A bounded LRU
  flow map with timeouts could preserve direct decisions as well, but it adds
  memory, eviction, and race surface. The nft conntrack mark is smaller and
  was verified in a namespace. If `ct mark` proves insufficient for a future
  UDP or redirect slice, add an explicit flow table with bounded timeouts.
- **`bpf_loop` over the ordered rule list.** Deferred. The leading
  non-overlapping CIDR subset is representable by LPM trie + map-in-map with
  no loops. Bounded `bpf_loop` policy evaluation is a later change when the
  subset grows to multiple conditions; it must be measured against the
  verifier and latency costs.
- **Pinned maps and TCX links for atomic replacement across restarts.**
  Deferred. No pins means a crash cannot leave a pinned stale map or link;
  startup reconciliation handles the only persistent artifact, the TC filter.
  Pinned TCX links are a later Linux-only optimization.
- **Local output via TC egress.** Rejected for the first slice. TC egress runs
  after the output NAT/TPROXY decision, so it cannot prevent local traffic from
  being captured. A cgroup/skb or socket hook is the likely follow-up; it also
  brings UID/PID attribution questions that belong in a separate decision.
- **nftables sets/rules as the direct bypass.** Rejected as the first
  implementation. A static nft interval set could return before TPROXY for
  direct prefixes, but it would not exercise the eBPF loader, ABI, map
  publication, fallback, or cleanup that Phase 3 needs, and it would be
  replaced by the eBPF path. It is a useful emergency fallback only.
- **Auto-detect interfaces or attach all interfaces.** Rejected. The
  consequence of guessing the WAN/LAN side wrong is a silent bypass of the
  operator's capture policy. The first slice requires an explicit list.
- **Compile arbitrary rule types into the kernel.** Rejected. Domain rules
  require sniffing/DNS association, process rules require socket/cgroup
  metadata, and ordered/overlapping CIDRs require a more complex decision
  structure. Guessing would violate "punt, don't guess".
- **Attach on WAN ingress.** Rejected. The first slice is for forwarded LAN
  traffic; WAN ingress includes inbound policy and host traffic, and a direct
  mark there could bypass intended firewall/capture behavior.
