# Forwarded IPv4 TCP rules

ABI 3 is experimental. The 5% performance regression gate remains open pending
dedicated-host measurements, forwarding CPU counters and physical NIC tests.
[Measurements and remaining qualification](#historical-smoke-and-remaining-qualification)

On Linux, an opt-in eBPF plan can use one conditional IPv4 fallback after
the leading disjoint destination CIDRs. The first rule after those prefixes
can be a literal `DST-PORT` or `NETWORK,tcp` targeting built-in `DIRECT`. The
fallback applies to ordinary IPv4 TCP. Earlier prefixes have precedence and
keep their existing TCP and UDP behavior. A `NETWORK,udp` rule ends compilation.
The ordinary hybrid path handles fallback misses and rules beyond the compiled
run. IPv6 keeps its CIDR behavior. See
[ADR 0027](adr/0027-ebpf-port-rules.md) for the eligibility and reservation
requirements.

TC checks the parsed TCP header before setting the DIRECT prediction. nftables
uses the current policy and both tuples to admit a new connection on its
initial SYN. The classifier punts fragments and reserved DNS and QUIC traffic.
Existing DIRECT conntrack entries survive reload. New UDP flows use the relay
after reload even when an earlier CIDR selects DIRECT.

## Differential test

Use the Linux 6.18+ host and tools described in the
[benchmark guide](ebpf-benchmarks.md#run). The marked-SYN probe requires kernel
support for nftables queue rules and Netfilter NFQUEUE. Build an ordinary
release binary with the current embedded eBPF object.

```sh
cargo xtask ebpf build
cargo xtask ebpf verify
cargo build --locked --release -p xudao --features ebpf

sudo python3 tests/netns/ebpf_port_rules.py --run --bin target/release/xudao
```

The same fixture is available as the ignored Cargo test
`ebpf_port_rules_netns`. With `XUDAO_NETNS_E2E=1`, missing prerequisites fail
the test. Build the test executable as your normal user. Pass the release
binary through `XUDAO_BIN` and run the executable in private mount and network
namespaces. The direct Python runner creates its own private namespaces.

```sh
netns_test=$(
  cargo test --locked -p xudao-core --features ebpf --test netns_ebpf \
    --no-run --message-format=json |
    python3 -c '
import json
import sys

for line in sys.stdin:
    row = json.loads(line)
    if row.get("executable") and row["target"]["name"] == "netns_ebpf":
        print(row["executable"])
'
)
test -x "$netns_test" &&
  sudo unshare --mount --net --propagation private -- \
    env XUDAO_NETNS_E2E=1 XUDAO_BIN="$PWD/target/release/xudao" \
    "$netns_test" --exact ebpf_port_rules_netns --ignored --nocapture
```

The test runs the same binary, rules, endpoints, and client workloads
through hybrid and required ABI 3 modes in fresh anonymous namespaces.
Client echoes check the payload and reply tuple. The peer records the
client or router source on DIRECT traffic and the exact original SOCKS
target on proxied traffic. Decoy endpoints detect accidental forwarding.
The test correlates these observations with LAN ingress TC decisions,
nftables request counters, forwarding with the conntrack DIRECT bit, and
TUN counters.

The fixture covers literal ports, both network rules, another port and
protocol on the same address, earlier rule precedence, the existing CIDR
DIRECT and IPv4 UDP PROXY actions, the IPv6 fallback, reserved UDP/443, and
native IPv6 UDP/53. A single IPv4 UDP socket sends one datagram with IP options
and then an ordinary datagram to the same port. The WAN peer drops both
replies. The fixture requires two TUN sends and two distinct payloads from
the same router source socket, with zero kernel DIRECT forwards.

An incomplete first fragment and an orphan noninitial fragment have distinct
IPv4 IDs. The fixture observes each on LAN and checks for a kernel reassembly
timeout and zero WAN copies, DIRECT forwarding, and relay activity.

The reload keeps the daemon and TC program alive while changing the active
trie and selected port. A single-slot NFQUEUE holds a real TC-marked SYN
at admission. After reload, the fixture repeats that packet through the
current rules and drops retransmitted SYNs for its tuple. The repeated SYN
reaches SOCKS and a fresh TCP connection to the new port uses kernel DIRECT.
Established TCP and UDP flows continue on their original paths. The fixture
checks graceful shutdown and releases its namespaces and processes.

## Verified correctness

The privileged differential passed on Linux `7.3.7-zen1-1-zen` in hybrid
and ABI 3 modes. The run checked TCP-only acceleration, earlier CIDR
precedence, native IPv6 DNS, both fragment reassembly timeouts, and cleanup.
The WAN peer recorded both unanswered UDP payloads on the same relay socket.
In the ABI 3 run, the queue observed SYN ID 1 with TC mark `0x8`.
`NF_REPEAT` sent that packet through the current policy to SOCKS after reload.

Both the generic and GKI-profile `xudao_classify` programs attached at TC
ingress and were JIT-compiled on the same Linux host. Each reported tag
`13fe85f8a3cd6959`, 6,120 translated bytes, and 3,643 JIT bytes.

### Attach both profiles on Linux

Build and verify the GKI 6.1 profile, then embed it in a separate release
binary. The two fixture runs load through xudao's normal loader and attach
each embedded object to a throwaway LAN veth. Use the generic release binary
built above for the first run.

```sh
cargo xtask ebpf build --gki
cargo xtask ebpf verify --gki
XUDAO_EBPF_OBJECT="$PWD/target/ebpf/xudao-ebpf-gki.o" \
  cargo build --locked --release -p xudao --features ebpf --target-dir target/gki-check

sudo python3 tests/netns/ebpf_port_rules.py --run --bin target/release/xudao
sudo python3 tests/netns/ebpf_port_rules.py --run --bin target/gki-check/release/xudao
```

## Benchmark

`port-direct4-tcp` sends one request over each fresh IPv4 TCP connection
outside all the leading CIDRs. It requires TC DIRECT hits, the original
client source at the WAN peer, and zero TUN and SOCKS traffic in ABI 3.
Hybrid relays the same traffic to the same endpoint with the router source.
ABI 2 punts this target and uses the same relay. The runner checks the
active inner map layouts from each attached TC program. In a separate
wrong-binary check, it rejected the live ABI 2 candidate after reading a
12-byte inner value where ABI 3 requires 16 bytes.

### Reproduce the measured run

The six-iteration run used the generic eBPF object and release binary from
`c1fa9ce` for both hybrid and ABI 3. ABI 2 used a fresh release build of
`c2679de` with its own generic object. Build the ABI 3 binary as above.
From the harness checkout, build the historical binary in a separate
worktree and copy it into the harness target directory.

```sh
python3 tests/netns/ebpf_bench.py --smoke

git worktree add --detach ../xudao-abi2-c2679de c2679de
(
  cd ../xudao-abi2-c2679de
  cargo xtask ebpf build
  cargo xtask ebpf verify
  cargo build --release -p xudao --features ebpf
)
cp ../xudao-abi2-c2679de/target/release/xudao target/xudao-abi2-c2679de

sudo python3 tests/netns/ebpf_bench.py --run --bin target/release/xudao \
  --abi2-bin target/xudao-abi2-c2679de --cpus 4 8 12 --iterations 6 \
  --case port-direct4-tcp --case direct4-tcp --case proxy4-tcp \
  --case direct4-udp --case proxy4-udp-512 --case punt-quic-udp \
  --seconds 1 --warmup .25 --drain .1 --pps 5000 --short-requests 256 --timeout .5 \
  > target/port-rules-six.jsonl
```

### Measured run

The run covered all six orders of the three modes on a shared AMD Ryzen 7
4800H running Linux `7.3.7-zen1-1-zen`. Client, router, and WAN peer used
distinct physical cores 4, 8, and 12. The host used `schedutil` with boost
enabled. The MTU was 1,500 bytes and `SC_CLK_TCK` was 100. The JSONL ended
with `complete` after 108 samples and zero unsuccessful requests.

| Recorded artifact | SHA-256 |
| --- | --- |
| `target/port-rules-six.jsonl` | `ccd22e8f8d991e4631e96beab77d8a09a6dcde824fa281f7c7b400f2370ed432` |
| Hybrid and ABI 3 release binary | `52903ed1a45f27244e53624f629ce409fe1124fc2a8e2d342037ec975c761092` |
| ABI 2 release binary | `2d25587f09362edc55bc2ef5110e69cb3a2b1e884c8b079e9ea3e719e9998cab` |

For `port-direct4-tcp`, each mode completed 1,536 measured connections.
The WAN peer recorded the router source for every hybrid and ABI 2
connection and the client source for every ABI 3 connection. ABI 2
recorded 9,216 no-rule punts. ABI 3 recorded 9,216 TC DIRECT requests.

Each table cell reports the median of six samples with its median absolute
deviation in parentheses.

| Mode | Connections/s | p50 RTT (µs) | p99 RTT (µs) | Daemon CPU (µs/completion) |
| --- | ---: | ---: | ---: | ---: |
| Hybrid | 2,429 (57) | 368 (7) | 707 (18) | 273 (0) |
| ABI 2 | 2,617 (234) | 369 (35) | 721 (178) | 234 (78) |
| ABI 3 | 3,704 (521) | 201 (6) | 608 (75) | 0 (0) |

The paired comparison computes the percentage change within each
iteration and then takes the median of those six changes. ABI 3 versus
ABI 2 gained **50.7%** in completed connections per second. p50 RTT fell
**43.1%** and p99 RTT rose **6.8%**. Individual paired p99 changes ranged
from −53.6% to +53.0%. The median of paired changes and the per-mode
medians summarize different quantities.

In the controls, the paired ABI 3 versus ABI 2 medians rose 15.1% at p99
for 512-byte proxied IPv4 UDP, 6.7% at p99 for CIDR DIRECT IPv4 UDP, and
5.4% at p50 for the QUIC punt. Proxied TCP p50 rose 7.4% against hybrid.

Daemon CPU is quantized to the process accounting tick. The zero ABI 3
row reflects zero daemon ticks in the sampled windows. The measure
excludes forwarding CPU, including work charged outside the daemon to
TC, nftables, and kernel forwarding.

### Historical smoke and remaining qualification

A separate live ABI 1 smoke passed with six samples across hybrid, ABI 1,
and ABI 3 for `port-direct4-tcp` and `proxy4-udp-512` using a separate
candidate build. The runner accepts one historical binary per invocation.
Use a release ABI 1 reference built with its own embedded object. The
earlier 216-sample comparison remains in
the [historical benchmark report](ebpf-benchmarks.md#measured-three-mode-run).

```sh
sudo python3 tests/netns/ebpf_bench.py --run --bin target/release/xudao \
  --abi1-bin /absolute/path/to/xudao-abi1 --cpus 4 8 12 --iterations 1 \
  --case port-direct4-tcp --case proxy4-udp-512 \
  --seconds .5 --warmup .2 --drain .1 --pps 1000 --short-requests 16 --timeout .5
```

Performance qualification still requires repeat measurements on a
dedicated host, forwarding CPU measurements with PMU counters, and
physical NIC validation. The 5% regression decision remains open.
The minimum Linux 6.18 kernel, Android GKI 6.1
hardware qualification, and the zh-CN translation are pending.
