# 0050. Inspect Linux capture with `xudao status`

- Status: proposed
- Date: 2026-12-13
- Related: [0039](0039-local-output-tcp-direct.md), [0041](0041-linux-capture-health.md),
  [0044](0044-linux-capture-policy-routing.md), [0048](0048-ebpf-udp-socket.md),
  [0049](0049-ebpf-tcp-socket.md)

## Context

Capture paths can fall back independently at startup. A firewall reload can
then remove rules while the daemon keeps running. Operators need to see what
remains in the kernel even when the controller is unavailable.

## Decision

On Linux, `xudao status [--json]` prints the same read-only snapshot as text
or JSON in the caller's network namespace. It reads no configuration files,
secrets or logs, contacts no HTTP API, never invokes `sudo` and changes no state.

Use `nft -j -a -t list table inet xudao`. Report `absent` only on confirmed
table absence. Report `foreign` unless the **table** comment exactly matches
`xudao-datapath pid=<pid> tun=<name>` under the [owner parser](../../crates/xudao-datapath/src/nft/health.rs).
Expose the recorded PID and TUN name. An empty name is valid for TCP-only or
UDP socket capture. Chain and rule comments cannot establish ownership.

For an owned table, `dormant` takes precedence. Report each core chain and
classify the table as `incomplete` if `prerouting` or `output_nat` is missing
or empty. Also require `output_udp` when a TUN is named or UDP socket rules
are visible. Otherwise report `active-looking`.

Report each path independently. Read packet and byte counters only from owned
rules. Distinguish zero from `unknown`.

- For local TCP DIRECT, check both `output_nat` jumps and the private
  `local_tcp_direct` chain's single `xt_bpf` match, counter and accept verdict.
- Report TCP and UDP socket rules and counters separately. Both have
  assignment and TPROXY fallback counters. TCP also counts established
  packets and drops. UDP also counts forwarded packets.
- Use optional `bpftool -j net show` to identify `xudao_tcp_sock` and
  `xudao_udp_sock` TCX ingress links on `lo` and list forwarded LAN ingress
  attachments of `xudao_classify` by interface.
- For owned capture, check IPv4 and IPv6 `ip rule` and default routes per
  ADR 0044. Match protocol 242, priority 100 and `0x1/0x1` for table `2023`
  (local via `lo`). With a named TUN also check priority 110 and `0x2/0x2`
  for table `2024` (unicast via that TUN). Report each family separately.

Bound query time, output and diagnostics. Missing tools, denied access,
malformed or truncated responses and timeouts yield `unknown` for affected
observations only. Missing `bpftool` leaves attachment status unknown.
Emit short, sanitized reasons without raw nftables dumps or tool stderr.

## Consequences

The snapshot can race with changes. It cannot establish daemon health, the
active configuration or rule plan, routing precedence, successful traffic
delivery or any individual flow's outcome.
