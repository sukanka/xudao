# Linux eBPF datapath benchmarks

The opt-in benchmark exercises the Linux capture path in private network
namespaces. It compares the candidate binary in hybrid TPROXY/TUN mode and
required eBPF mode. ABI 3 is experimental and its performance gate remains
open. The runner supports ABI 2 and ABI 3 candidates and an optional ABI 1
or ABI 2 reference. The workload and path evidence advance
the [ADR 0010 DIRECT gate](adr/0010-ebpf-fast-path.md#11-test-and-benchmark-plan)
and the [ADR 0012 PROXY gate](adr/0012-ebpf-proxied-redirect.md#benchmark-gate).
The [privileged e2e test](../tests/netns/ebpf_direct.sh) covers datapath
correctness and lifecycle cases beyond the measured workloads. See
[IPv4 transport rules](ebpf-port-rules.md) for the ABI 3 differential test
and opt-in transport workload.

## Run

Use a dedicated Linux 6.18+ host with readable kernel BTF, an accessible
`/dev/net/tun`, IPv4 and IPv6 forwarding support, and root with
`CAP_SYS_ADMIN` and `CAP_NET_ADMIN`. Install Python 3.10+, iproute2
(`ip`, `tc`), nftables, bpftool, ethtool, util-linux (`unshare`,
`nsenter`, `taskset`), and `sysctl`. Select three distinct allowed CPUs
for the client, router, and WAN peer in that order. The first three allowed
CPUs are the default. With `--router-cpu` and no `--cpus`, the harness tries
to pick three distinct physical cores on one NUMA node from the current
process affinity and sysfs topology. It falls back to the first three allowed
CPUs when topology is missing. It also falls back when only three or fewer
logical CPUs are available, or when fewer than three distinct cores can be
identified. The fallback is recorded in metadata and reported on stderr. An
explicit `--cpus` selection is used unchanged. For measurements, choose
separate physical cores on the same NUMA node and record the machine's CPU
governor, frequency policy and background load with the results.

Build the generic eBPF object before the release binary. The object build
requires the toolchain described in [Engineering](engineering.md#1-toolchain-and-repository).

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
cargo build --release -p xudao --features ebpf

python3 tests/netns/ebpf_bench.py --smoke

sudo python3 tests/netns/ebpf_bench.py --run --candidate-abi 3 --cpus 2 4 6 \
  --router-cpu \
  --iterations 6 --sizes 64 512 1400 --seconds 2 --pps 10000 \
  > ebpf-bench.jsonl
```

`--router-cpu` additionally samples the assigned router CPU from
`/proc/stat` for each measured case. Without it, samples have no `router_cpu`
record. The fields and their limits are described under
[Evidence and output](#evidence-and-output).

The smoke command exercises pacing, echo validation, summary calculations,
and path-counter checks without privilege. Where local socket binds are
available it also runs the SOCKS mock and all three client workloads on
loopback. The smoke result explicitly reports whether that portion ran.

The original `--bin` and `--abi1-bin` invocation works with historical
binaries. By default a short, unmeasured attachment identifies the candidate
from both active trie layouts. Use `--candidate-abi 2` or `--candidate-abi 3`
to require that ABI in every measured trial. `--abi1-bin` adds an ABI 1
reference. `--abi2-bin` adds an ABI 2 reference and requires an ABI 3
candidate, as does selecting `port-direct4-tcp`. Suitable historical revisions
are `a139339` for ABI 1 and `623f6ab` or `c2679de` for ABI 2.
Build each binary with its own revision's embedded object, checkout, and
target directory. Record source revisions and build profiles alongside the
JSON. A historical comparison includes any other code changes between
revisions.

For a short privileged check, use one iteration and a few selected cases.

```sh
sudo python3 tests/netns/ebpf_bench.py --run --iterations 1 \
  --case proxy4-udp-64 --case proxy4-short-64 \
  --case direct4-udp --case punt-quic-udp \
  --seconds 0.5 --warmup 0.25 --pps 1000 --short-requests 8
```

`--help` lists the other options. Without `--run`, or when environment
prerequisites are unavailable, the benchmark reports a skip and exits with
status 77. Invalid inputs, a wrong ABI, path mismatch, and workload failures
produce a nonzero exit. Use results only when the output has a final
`complete` record and the command exits successfully.

### Scheduled CI run

`.github/workflows/ebpf-benchmark.yml` runs this benchmark weekly and by manual
dispatch on the trusted `xudao-netns` runner. It is measurement-only: the
workflow is not a `workflow_call` target and is not part of the Release
workflow's `publish` needs, so its result neither blocks nor delays nightly or
stable publishing. The job refuses any ref other than `refs/heads/master`;
pull requests and feature-branch dispatches never reach the privileged runner.

The workflow checks the same privileged prerequisites as the functional netns
job, builds and verifies the generic eBPF object, then builds a release binary
with `XUDAO_EBPF_OBJECT` pointing at that object and verifies the embedded
bytes. It does not build or run the Android GKI variant. It then runs:

```sh
sudo -n unshare --mount --pid --fork --kill-child --mount-proc \
  --propagation private -- \
  python3 -B tests/netns/ebpf_bench.py --run \
  --bin "$PWD/target/release/xudao" --candidate-abi 3 --router-cpu \
  --iterations 3 --sizes 64 512 1400 --seconds 2 --warmup 0.5 \
  --pps 10000 --short-requests 64 --drain 0.25 --timeout 0.5 \
  > ebpf-benchmark.jsonl 2> ebpf-benchmark.log
```

The private PID and mount namespace with `--kill-child` bounds a failed or
interrupted run. Leaked daemons, peers, and namespace anchors die with the
namespace. `--router-cpu` records the tick-sampled router CPU cost in the same
run.

The artifact `ebpf-benchmark-<run>-<attempt>` keeps the JSONL samples, the
stderr log, and `benchmark-env.txt` with the commit, kernel, CPU model, the
governor of every online CPU, tool versions, and binary hashes for 30 days.
The job summary repeats the environment metadata and the run result. A nonzero
exit or an exit-77 skip fails the workflow. The workflow also fails for
malformed JSON, JSONL that does not start with `metadata` or end with
`complete`, a round that omits a mode from `metadata.binaries`, a sample
sequence that does not match `metadata.cases` and `metadata.trial_order`, a
missing router CPU record while metadata enables it, a duplicate summary, or a
`complete.samples` count that differs from the actual samples. The artifact is
still uploaded so the reason stays available. The fixed profile is deliberately
short and fixed. It does not enforce a throughput target or a 5% regression
threshold. Those decisions still require the dedicated-host repeats described
under [Qualification pending](#qualification-pending).

## Fixture and workloads

Each trial creates fresh anonymous client, router, and WAN namespaces. The
runner holds their descriptors, so setup and cleanup require no named
namespace mounts. It sets forwarding and routing inside the fixture and
starts one xudao and one WAN peer. Both binaries use the same prefixes,
policy routes, proxy endpoint, TUN and veth MTU, and CPU assignments. Each
trial emits the raw IPv4 and IPv6 route and rule snapshots and offload
settings in a `topology` record. Comparison with the first trial ignores
protocol ownership tag `242` on xudao's routes and policy rules for tables
`2023` and `2024`. ABI 1 leaves that tag unset. On the router, comparison
also replaces the auto-generated IPv6 link-local host identity on the dummy
and TUN devices in the local table. Device, route type, metrics, next hops,
rule order, marks and all other route and rule attributes still take part in
comparison. The fixture disables veth GRO, GSO, TSO and exposed
UDP segmentation or forwarding offloads. It records the TUN offload
settings. Cleanup stops the fixture processes and releases the namespaces on
success, error, SIGINT, or SIGTERM.

The WAN peer supplies DIRECT echoes, decoy endpoints on the PROXY prefixes,
and a SOCKS5 mock. The mock echoes SOCKS datagrams after parsing the original
target header and counts CONNECT requests by target. The isolated runner
takes snapshots of those counters outside measurement windows.

| Case | Workload |
| --- | --- |
| `proxy4-udp-<size>` | Paced IPv4 PROXY requests over one warmed UDP tuple |
| `proxy4-short-<size>` | Sequential IPv4 PROXY requests, one datagram per fresh source port |
| `direct4-udp`, `direct6-udp` | Paced DIRECT traffic over IPv4 and IPv6 |
| `proxy6-udp` | Paced IPv6 PROXY traffic via ordinary TUN capture |
| `punt-quic-udp` | IPv4 PROXY UDP/443, a classifier punt with QUIC blocking disabled |
| `direct4-tcp`, `proxy4-tcp` | Sequential TCP connections, each with one request and reply |

Sizes are application payload bytes. The maximum selectable size fits the
IPv4 SOCKS header within the fixture's 1500-byte MTU. Sustained UDP warms the
same socket that it measures. Short cases warm with up to eight separate
tuples and then measure fresh tuples. Modes alternate per iteration. Six
iterations with ABI 1 cover all permutations of the three modes. UDP pacing
is best effort, so compare achieved offered rates as well as completions.
The Python client and peer can limit the rate. Sweep offered rates to find
the onset of loss.

## Evidence and output

The runner takes before/after counter snapshots around each measured case.
It obtains the program ID from the router's LAN ingress TC filter and
resolves the stats, state, and generation arrays from that program's map IDs.
It follows the active slot to both live LPM tries and verifies their key and
value widths. This works with both the flat and the nested program ID in
iproute2's TC JSON. ABI 2 and ABI 3
PROXY IPv4 UDP must gain TC requests with matching nftables commits, TUN
packets in both directions, and mock SOCKS traffic for the exact target.
TUN TX counts packets going from the kernel toward the daemon. TUN RX
counts packets injected back into the kernel. The samples report these
interface counters and drops alongside the client results.

Hybrid and ABI 1 proxied UDP must still traverse TUN and SOCKS, with no
request commits. eBPF CIDR DIRECT UDP requires TC DIRECT hits and zero TUN
movement. The WAN peer's observed source distinguishes kernel DIRECT
forwarding from a userspace DIRECT relay for both UDP and TCP. The punt
controls must show their expected TC action where TC is enabled, and zero
request commits. Proxied cases require SOCKS evidence and zero arrivals at
the decoy endpoints. Clients validate the expected UDP reply address and
port through connected sockets, and validate the size and contents of each
echo. A case with no valid reply, duplicate replies, or inconsistent path
counters fails.

The script writes newline-delimited JSON to standard output and progress to
standard error. Each sample includes sent and completed requests, failed
sends, loss, achieved offered and delivered rates, reply-payload Mbit/s,
p50/p99 RTT in microseconds, warmup observations, and the counter deltas.
UDP rates count application datagrams. TCP rates count fresh completed
request/connection pairs, with RTT including connection establishment.
Rates for sustained UDP use the send-window duration and count replies
collected through the bounded drain window. Short-case rates use elapsed
wall time including socket setup and timeouts. Loss uses attempted requests
as its denominator, including failures before the application send. RTT
percentiles use successful replies and the nearest-rank definition.

The sample also reports user and system CPU time from the selected daemon
PID's `/proc/PID/stat`, including total seconds and microseconds per
completed request. The sampling window starts after the warmup and path
snapshot and ends when the traffic report arrives, including the reply drain
for sustained UDP. Metadata records `SC_CLK_TCK`. A short sample can report
zero because the counters are quantized to one clock tick. These counters
cover CPU charged to the daemon process. They exclude work charged to
other processes and kernel contexts, including TC, nftables, and forwarding
work that runs outside the daemon. Full forwarding PMU cycles are pending.

With `--router-cpu`, the sample also reports a `router_cpu` object for the
assigned router CPU. It is sampled from that CPU's `/proc/stat` line in the
same measurement window. `busy_ticks` and `busy_seconds` exclude idle, iowait,
and steal. `guest` and `guest_nice` are not added again because the kernel
already counts them in `user` and `nice`. `steal_ticks` is reported separately
and is not part of the busy time. The object reports
`seconds_per_completion`, `microseconds_per_completion`, and
`cpu_seconds_per_gbit` normalized by the verified one-way reply payload
(`completed * size * 8` bits). It also reports `tick_seconds` for the local
`SC_CLK_TCK` precision. The CPU line must have the columns through `steal`.
A shorter line fails the sample. Reset detection covers only the busy counters.
Idle, iowait, guest, and steal readings may decrease without failing the
sample. This is a whole-CPU measurement. It includes every task, interrupt,
and softirq on the assigned CPU, including work unrelated to the fixture.
Softirq processing can run on a different CPU, so the figure is not a precise
per-packet cost. A tick-sampled busy time is not a PMU hardware cycle count.
`perf` cycles remain pending. Without `--router-cpu`, samples have no
`router_cpu` object. Metadata records `enabled` as false. When `--router-cpu`
is used without `--cpus`, metadata's `cpu_selection` records whether the
harness verified distinct physical cores and same-NUMA placement.

Summaries report the median, median absolute deviation, minimum, and maximum
of each per-trial metric, including daemon CPU time and, with `--router-cpu`,
the router CPU busy time and normalized cost. `paired_change_by_baseline`
compares each enabled mode to hybrid and compares the candidate to each
supplied historical ABI. Each pair uses samples from the same iteration. Loss
differences use percentage points. The other metrics use percent and omit
pairs with a zero baseline. A single-iteration check cannot show run-to-run
dispersion.

## Measured three-mode run

`target/ebpf-benchmark-six.jsonl` ended with a `complete` record and 216
samples across six interleaved iterations, three modes, and twelve cases.
Hybrid and ABI 2 used the same release binary from `623f6ab`. ABI 1 used
the release binary from `a139339`. Both builds used rustc nightly
`852931e6d`.

The shared physical host had an AMD Ryzen 7 4800H and ran Linux
`7.3.7-zen1-1-zen`. Client, router, and peer were pinned to separate
physical cores 4, 8, and 12. The host used `schedutil` with boost enabled
and left the pinned cores available to background workloads. The run used
Python 3.14.10, iproute2 7.3.0 for `ip` and `tc`, libbpf 1.8.0, nftables
1.1.7, bpftool 7.8.0, ethtool 7.2, and util-linux 2.42.4.

```sh
sudo python3 tests/netns/ebpf_bench.py --run --bin /path/to/abi2/xudao \
  --abi1-bin /path/to/abi1/xudao --cpus 4 8 12 --iterations 6 \
  --sizes 64 512 1400 --seconds 1 --warmup .25 --drain .1 \
  --pps 5000 --short-requests 32 --timeout .5
```

The veth and TUN MTU was 1500 bytes. At 64, 512, and 1400 bytes of sustained
proxied IPv4 UDP payload, ABI 2 recorded 29,995, 29,987, and 29,992 TC
requests respectively. In every sample, requests matched nftables commits,
TUN TX and RX packets, SOCKS datagrams, and validated client replies. There
were zero nftables fallthroughs and zero TUN drops in these samples. ABI 1
punted this traffic and both comparators relayed it through TUN and SOCKS
with zero request commits. In the controls, both eBPF modes recorded TC
DIRECT hits and zero TUN packets for IPv4 and IPv6 DIRECT UDP. Hybrid relayed
both through TUN. The WAN peer observed the client source for IPv4 DIRECT
TCP in both eBPF modes and the router source in hybrid. Proxied IPv6 UDP,
UDP/443, and proxied IPv4 TCP followed the expected punt paths to SOCKS
in both eBPF modes with zero request commits.

Sustained 512-byte proxied IPv4 UDP, with offered load capped at 5,000
datagrams/s. Each row summarizes six samples. MAD is the median absolute
deviation.

| Mode | Delivered datagrams/s, median (MAD) | Loss in all six samples | p99 RTT, median (MAD), µs | p99 RTT range, µs |
| --- | ---: | ---: | ---: | ---: |
| Hybrid | 5,000 (0) | 0% | 710.4 (36.5) | 599.0–1,540.1 |
| ABI 1 | 5,000 (0) | 0% | 619.0 (28.4) | 558.3–666.5 |
| ABI 2 | 4,998 (2) | 0% | 680.0 (51.1) | 605.5–2,446.2 |

Paired median ABI 2 latency increases above 5% were observed in these cases.

- **Compared with ABI 1**, sustained 512-byte UDP rose 10.3% at p50 and
  10.9% at p99. Sustained 1400-byte UDP rose 16.1% at p99. Short 64-byte UDP
  rose 32.3% at p99. Short 512- and 1400-byte UDP rose 8.4% and 10.9% at p50,
  respectively. IPv4 DIRECT UDP rose 7.9% at p99.
- **Compared with hybrid**, sustained 1400-byte UDP rose 6.2% at p50 and
  15.8% at p99. Short 1400-byte UDP rose 8.3% at p50 and 9.4% at p99.
  Proxied IPv4 TCP rose 15.0% at p50 and 14.2% at p99.

For sustained 512-byte UDP, ABI 2 exceeded ABI 1 at p50 and p99 in all
six pairs. The p99 changes ranged from +7.4% to +275.2%. The paired p99
median was 5.2% lower than hybrid, with individual pairs ranging from
−38.6% to +265.1%. The other flagged metrics had individual changes in both
directions. These are shared-host observations at a capped offered load.
Repeatability and the 5% regression decision remain open.

## Pre-release parser comparison for v0.2.5

Six rounds compared ABI 3 release builds of `1473ade` (pre-change) and the
v0.2.5 candidate on one shared AMD Ryzen 7 4800H host running Linux
`7.3.8-zen1-1-zen`. The client, router, and peer used CPUs 0, 2, and 4 on
separate physical cores of one NUMA node.
The two binaries ran in alternating order across rounds.
Sustained UDP targeted 10,000 pps for 2 s. Each short-flow case used
64 requests.
Each build ran once per round with `--iterations 1 --router-cpu`, always
`hybrid` then `candidate`. All 288 samples across 12 cases, two modes, two
builds, and six rounds had zero loss.

We paired only `candidate` samples by case and round. We computed
`median(100 * (new / old - 1))` against `1473ade`, skipping zero baselines.

| Case | Adverse paired median changes over 5% |
| --- | --- |
| `direct4-tcp` | p50 RTT +38.4%, delivered/s -17% |
| `direct4-udp` | p50 RTT +27% |
| `direct6-udp` | p50 RTT +34.45% |
| `proxy4-short-1400` | p50 RTT +31.75%, p99 RTT +7.71%, throughput -17.66% |
| `proxy4-udp-512` | Router CPU time per completion +6.23% |
| `proxy6-udp` | Router CPU time per completion +8.53% |

Every listed metric moved in both directions across rounds. With 10 ms
`/proc/stat` ticks, five of six short `direct4-tcp` baselines recorded zero
router CPU time. The shared-host runs used no physical NIC or PMU counters.
Static helper call counts matched and disassembly grew from 700 to 709 lines.
Neither the counts nor these directional results establish a performance
change. The 5% gate remains open.

## Qualification pending

`perf` PMU measurements of router cycles per delivered datagram remain
pending. The optional `--router-cpu` tick-sampled busy CPU seconds, seconds per
completion, and CPU seconds per Gbit are coarser and cover the whole assigned
CPU rather than a PMU counter. Syscall and userspace copy counts, TCP bulk
throughput, concurrent connection capacity, simultaneous mixed traffic, DNS,
and reload-load performance also remain pending. Adoption
requires a repeatable capture CPU benefit and justification for any
regression over 5%. The minimum Linux 6.18 kernel and forwarding over
physical NICs still require qualification.

The zh-CN translation is pending.
