# 0048. Deliver Linux transparent UDP to sockets without a TUN

- Status: accepted
- Date: 2026-12-12
- Related: [0002](0002-hybrid-linux-datapath.md), [0012](0012-ebpf-proxied-redirect.md),
  [0039](0039-local-output-tcp-direct.md), [0041](0041-linux-capture-health.md),
  [0044](0044-linux-capture-policy-routing.md)

## Context

The Linux hybrid needs a TUN only for UDP. TPROXY cannot run in the output
hook, and UDP REDIRECT loses the original destination port. Routing selected
local datagrams through loopback gives them an ingress hook without rewriting
headers. This decision specifies a Linux 6.18+ option pending implementation
and namespace validation.

## Decision

Keep `tun.enable` as the transparent capture switch. With `ebpf.enable = true`,
opt in with the boolean `ebpf.udp_socket` (default `false`, alias `udp-socket`
in TOML and mihomo YAML). Socket delivery works with `interfaces = []` and
needs no CIDR plan or eligible `ebpf.local_tcp` rules. Keep optional local TCP
DIRECT admission, nftables REDIRECT for remaining captured local TCP and
TPROXY for captured forwarded TCP. Leave Android and its GKI object unchanged.

### Packet path

1. In the nftables `type route hook output` chain, preserve mark exemptions,
   local DNS handling, bypass sets, route exclusions and configured QUIC drops
   before marking eligible local UDP with exactly `0x21`. Its low bit selects
   the existing `fwmark 0x1/0x1 lookup 2023` local default on `lo` for each
   enabled family. Create no TUN, `0x2` rule or table 2024 route. Disable the
   TUN-specific `PROXY_UDP4` shortcut while retaining LAN DIRECT precedence.
2. Attach a dedicated TCX ingress program to `lo` using Aya and the trusted
   embedded Linux object. Keep the LAN classifier off `lo`. For ordinary
   IPv4/IPv6 UDP with exact mark `0x21`, use `bpf_sk_assign` with the daemon's
   transparent UDP socket for that family. Only success changes the mark to
   `0x1`. Leave uncertain parses and failed assignments untouched. Continue
   to subsequent TCX programs and firewall hooks in every case.
3. In nftables prerouting, count assigned loopback UDP before the `0x1` return
   to avoid a second delivery. Handle remaining `lo` requests marked `0x21`
   and eligible forwarded UDP with transparent UDP TPROXY to the same sockets.
   Count these paths separately and set `0x1` on delivery. Preserve forwarded
   DNS hijack by family, exclusions and QUIC policy. Never use UDP REDIRECT
   for transparent delivery or turn a miss into DIRECT.
4. Read the client and `IP_ORIGDSTADDR` or `IPV6_ORIGDSTADDR` via `recvmsg`.
   Drop missing, truncated or inconsistent metadata. Feed the existing bounded
   UDP relay keyed by client and original destination, including ports. Preserve
   `IN-NAME` and `IN-PORT` from the transparent inbound and its TCP listen port.
   Send replies from the original destination address and port to the client.
   Mark reply and outbound sockets `0x4` to prevent recapture.

### Security and lifecycle

Reserve `0x21` for this namespace's local handoff. Reject conflicts, restrict
assignment to daemon-owned sockets and prevent direct access to the internal
listener. Bound reply socket state and stay within the packaged capabilities.
Mark collisions, low source ports and socket exhaustion can break delivery.
Never substitute a different source tuple or elevate privileges on failure.

Prepare sockets, routing and the TCX link before activating capture. Roll back
partial setup on failure. With `ebpf.require = false`, report the reason and
start the hybrid. With `ebpf.require = true`, fail startup. Changing the option
requires a restart. Rule reloads retain the topology and live sessions, and a
rejected reload keeps the old snapshot.

Check listener and link health alongside the installed nftables rules and
per-family table 2023 policy. Skip TUN and table 2024 checks in socket mode.
Report lost assignment separately from lost capture. If capture cannot be
verified, follow the existing nonzero exit path. On rollback or shutdown,
stop new capture before releasing sockets and remove only owned state.

## Acceptance criteria

- In dual-stack Linux network namespaces, start with empty interfaces and no
  eligible DIRECT plan. Verify no TUN or table 2024 setup. Correlate counters
  for assignment, forced misses and forwarding with observed proxy targets
  and client reply tuples. Check single delivery and later firewall drops.
- Compare TCP, inbound rules, DNS hijack, exclusions, QUIC and marked replies
  with the hybrid. Exercise low ports, malformed metadata and relay limits.
- Check optional fallback, required failure, live and rejected reloads, loss
  of capture and cleanup after partial startup and SIGTERM. Preserve foreign
  links and routes. Measure performance separately before claiming a gain.
