# 0050. Inspect Linux capture with `xudao status`

- Status: accepted
- Date: 2026-12-13
- Related: [0010](0010-ebpf-fast-path.md), [0039](0039-local-output-tcp-direct.md),
  [0041](0041-linux-capture-health.md),
  [0044](0044-linux-capture-policy-routing.md), [0048](0048-ebpf-udp-socket.md),
  [0049](0049-ebpf-tcp-socket.md)

## Context

Capture paths can fall back independently at startup. A firewall reload can
then remove rules while the daemon keeps running. Operators need to see what
remains in the kernel even when the controller is unavailable.

## Decision

The Linux [CLI](../../crates/xudao/src/main.rs) prints one read-only
[`capture_status()` snapshot](../../crates/xudao-datapath/src/nft/status.rs)
as text or JSON in the caller's network namespace. Both the lean and eBPF
builds recognize the same kernel state. `xudao status [--json]` reads no
daemon configuration, credentials or logs, contacts no controller, invokes
no `sudo` and attempts no repair.

The [inspection runner](../../crates/xudao-datapath/src/nft/health.rs) clears
the child environment, sets `LC_ALL=C` and searches `/usr/sbin:/usr/bin:/sbin:/bin`.
Queries share a three-second deadline. Each command has a 16 KiB stderr limit.
The stdout limits are 16 MiB for `nft` and 256 KiB each for `ip` and `bpftool`.
Tool failures, timeouts, oversized output and invalid responses leave the
affected observations unknown. Diagnostics omit raw dumps and tool stderr.

### Table and paths

- `nft -j -a -t list table inet xudao` must confirm a missing table for
  `absent`. An indeterminate main query produces `unknown`, prints the
  snapshot and exits 1 with `status-nft`. All other capture states and failures
  of optional observations allow exit 0. Output errors can also fail the CLI.
- Only the [table owner parser](../../crates/xudao-datapath/src/nft/health.rs)
  recognizes `xudao-datapath pid=<pid> tun=<name>`. A different or missing
  table comment means `foreign`. Chain and rule comments cannot claim the
  table. The PID is recorded metadata. An empty TUN name becomes JSON `null`
  and is valid for standalone TCP and UDP socket capture.
- For owned tables `dormant` takes precedence. The [rule parser](../../crates/xudao-datapath/src/nft/status/rules.rs)
  checks the type, hook, priority and presence of rules in `prerouting`
  and `output_nat`. A named TUN or surviving UDP socket evidence also requires
  `output_udp` at the [backend's priority](../../crates/xudao-datapath/src/nft.rs)
  of -150 for a TUN or -149 for sockets. A required chain that is absent,
  empty or on the wrong hook means `incomplete`. Otherwise the table is
  `active-looking`. Optional path results remain independent.

For each path, `rules` distinguishes `present`, `incomplete`, `absent` and
`unknown`. The snapshot counts only recognizable rules in the owned table.
Text reports packets/bytes, including `0/0`, for present or incomplete paths.
Missing, malformed, duplicate or overflowing counter groups produce JSON
`null` without discarding other readable groups.

- [Local TCP DIRECT](../../crates/xudao-datapath/src/nft/local_tcp.rs) requires
  both family jumps, a single private `xt_bpf` match with counter and `accept`,
  and a terminal TCP REDIRECT. Before ADR 0049 the jumps immediately preceded
  REDIRECT. Socket selectors can now intervene. The `stale_tcp` restart guard
  alone never implies TCP socket delivery.
- [TCP sockets](../../crates/xudao-datapath/src/nft/tcp_socket.rs) require the
  label write and verification, marked route OUTPUT, matching per-family
  TPROXY lookups and listener guards, owner checks and both drop counters.
  The snapshot separates `assigned`, `fallback`, `established` and `drop`.
- [UDP sockets](../../crates/xudao-datapath/src/nft/udp_socket.rs) require the
  request mark, loopback assignment, fallback and forwarded deliveries, and
  matching guards. The `fallback` and `forwarded` totals cover IPv4 alone or
  both families according to the surviving rules. `assigned` counts once.

### Attachments and policy routing

The optional `bpftool -j net show` query runs independently of table ownership.
[Socket links](../../crates/xudao-datapath/src/ebpf/socket.rs) use `tcx/ingress`
on `lo`. A matching `xudao_tcp_sock` or `xudao_udp_sock` name yields `attached`.
A row with only `prog_id` cannot identify either program. The service UID can
see such rows where root sees names. Keep each unresolved program `unknown`
even when matching nft rules are present. A complete listing without a match
yields `absent`.

[Aya's forwarded classifier](../../crates/xudao-datapath/src/ebpf/attach.rs)
uses a classic netlink filter on `clsact` ingress. `lan_interfaces` lists
non-loopback `xudao_classify` filters reported as `clsact/ingress` or `ingress`.
It holds up to 128 sorted, unique interface names. `[]` means no matching
filters were listed. JSON `null` means
incomplete or unavailable evidence, including an oversized list. A nameless
loopback filter cannot obscure a LAN result. Names alone cannot verify the
reserved filter priority and handle, program identity or daemon ownership.

For owned tables, separate numeric, detailed `ip` queries check each IPv4 and
IPv6 rule and exact default against the [ADR 0044 matchers](../../crates/xudao-datapath/src/nft/policy.rs).
Both objects require protocol 242. Table `2023` uses priority 100, mark/mask
`0x1/0x1` and a local default via `lo`. A recorded TUN adds table `2024`,
priority 110, `0x2/0x2` and a unicast default via that device. Losing a table
leaves its rule observable. An absent family may be disabled by configuration.

## Verification and limits

The [status tests](../../crates/xudao-datapath/src/nft/status/tests.rs) passed
in both builds. `netns_generated_capture_rules` installed generated tables in
private user and network namespaces on Linux 7.3.8 and read them back with
nftables 1.1.7. It checked standalone TCP and hybrid rules. The eBPF build
also checked UDP rules without TCP selection, single-family and dual-stack
TCP socket rules, and loss of the IPv6 TCP lookup with UDP intact. This test
does not attach programs or send traffic.

Both CLI builds reported the four dual-stack rule/default pairs in an isolated
namespace, retained the rule after removal of an IPv6 default and left the nft
listing unchanged. Dropping `CAP_NET_ADMIN` produced `unknown` and exit 1.
`bpftool` denied the namespace query in this run. Offline tests cover named
and nameless TCX rows and classic LAN filters. The service-UID observation
comes from a separate comparison with root.

The snapshot can race with changes. It checks selected rule shapes and cannot
compare installation handles with the running [capture guard](../../crates/xudao-datapath/src/nft.rs).
It cannot establish daemon health, the active configuration or rule plan,
routing precedence, successful delivery or an individual flow's outcome.
