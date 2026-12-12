# 0049. Deliver local Linux TCP to transparent sockets with eBPF

- Status: accepted
- Date: 2026-12-13
- Related: [0005](0005-ipv6-tcp-transparent.md), [0039](0039-local-output-tcp-direct.md),
  [0041](0041-linux-capture-health.md), [0044](0044-linux-capture-policy-routing.md),
  [0048](0048-ebpf-udp-socket.md)

## Context

Local TCP normally uses OUTPUT REDIRECT after optional DIRECT admission.
Routing selected connections through `lo` lets the proxy accept the original
client and destination addresses without destination NAT. Linux owns the TCP
state, including handshake retries, established sockets and teardown.

## Decision

On Linux 6.18+, [`ebpf.tcp_socket`](../config.md#tcp-socket-datapath) defaults
to `false`. TOML and mihomo YAML also accept `tcp-socket`. An explicit TOML
value, including `false`, overrides included YAML. The option is inert with
`ebpf.enable` off and requires `tun.enable` when requested with eBPF enabled.

TCP socket delivery works with `interfaces = []` and no compiled DIRECT plan.
Forwarded TCP keeps TPROXY. UDP still uses the hybrid TUN unless `udp_socket`
starts successfully, in which case capture needs neither a TUN nor table `2024`.

### Selection and delivery

1. In [`output_nat`](../../crates/xudao-datapath/src/nft/tcp_socket.rs), bypass,
   DNS, address family, route exclusions and optional `local_tcp` DIRECT
   admission precede socket selection. Select only original-direction initial
   SYNs for new, unconfirmed, untranslated unicast connections with zero skb
   and conntrack marks. Exclude ports 0 and 53. IPv4 options, fragments and
   IPv6 extension headers fail selection. Unselected traffic still subject to
   capture falls through to REDIRECT.
2. Before skipping REDIRECT, set and read back **all** reserved conntrack label
   bits ([`TCP_LABELS`](../../crates/xudao-datapath/src/nft.rs) indices
   `47, 55, 63, 72, 79, 86, 93, 100, 104, 108, 115, 119`). A failed readback
   leaves REDIRECT in place. After verification, set `ct mark 0x40` for
   diagnostics only. A foreign mark or partial signature cannot claim a flow,
   and clearing the mark on a reply does not release it. Reserve these bits
   across restarts because another writer could reproduce the full signature.
3. NAT sees only the first packet. Route OUTPUT (`output_tcp`, priority `-99`)
   checks the full masked label signature and sets the exact skb mark `0x41`
   on original-direction TCP packets. It drops preexisting `0x41` requests.
   `fwmark 0x1/0x1 lookup 2023` routes selected packets to `lo`. Replies never
   inherit the request. Private listeners carry `SO_MARK = 0x4` before the
   SYN-ACK. Accepted sockets and proxy outbounds use the same bypass mark.
4. On `lo` TCX ingress, [`xudao_tcp_sock`](../../crates/xudao-ebpf/src/tcp_socket.rs)
   considers only exact `0x41` requests. For an ordinary data-free SYN it
   calls `bpf_skc_lookup_tcp` on the original tuple. Only a miss permits
   `bpf_sk_assign` to the family's private transparent listener. Success sets
   `0x1`. Every path returns `TCX_NEXT`. The embedded `xudao_tcp_elf` has its
   own ABI 1 `XUDAO_TCP_SOCKS` map (IPv4 slot 0, IPv6 slot 1), independent of
   UDP and the ABI 3 classifier. Android GKI remains classifier-only.
5. Prerouting verifies `lo`, direction, labels and absence of NAT. Remaining
   `0x41` requests in conntrack state `new` or `established` use TPROXY. This
   includes wildcard listener collisions, SYNs with data or unfamiliar TCP
   options, assignment failures and established traffic. Linux resolves
   existing sockets, including request sockets (`reqsk`) and `TIME_WAIT`.
6. Both SYN paths require `meta skuid` equal to the daemon's effective UID.
   A known foreign UID always fails. A child before `accept()` or a `TIME_WAIT`
   socket can lack file credentials. Only a non-SYN in `ct state established`
   after a successful TPROXY lookup may proceed without `skuid`. Prerouting
   marks accepted TPROXY packets `0x1` and drops failed TPROXY lookups and
   rejected requests. INPUT blocks direct access to private listeners, and
   postrouting blocks selected traffic leaving `lo`. Later OUTPUT and INPUT
   filters still apply.

The [accept path](../../crates/xudao-datapath/src/tproxy.rs) uses the peer and
local addresses for the original tuple and client process/UID lookup. TCX and
TPROXY delivery to private listeners both report `IN-TYPE` as `Redir` and keep
the configured `IN-NAME` and `IN-PORT`, even on a destination port collision.

## Consequences

The [capture guard](../../crates/xudao-datapath/src/nft.rs) reserves a dormant
`inet xudao` table, installs routes and attaches the requested links before
activation. [Conflict checks](../../crates/xudao-datapath/src/nft/socket.rs)
run at startup, again before activation and every 10 seconds during capture.
TCP socket mode rejects active legacy xtables, foreign skb and conntrack mark
writers, conntrack label writers, possible tuple rewrites and conflicting
policy rules or routes. The guard verifies the table owner and handle, then
compares base rule handles and stateless expressions with the installation
transaction. It also checks routes and links. The daemon monitors listeners
and accept tasks. Failure to verify capture causes a nonzero exit. These
snapshots can race with firewall or routing changes.

With `require = false`, [startup](../../crates/xudao-datapath/src/tun.rs) rolls
back a failed attempt and retries viable paths independently. After shared
contention it tries UDP sockets with TCP REDIRECT first, then TCP sockets with
a UDP TUN, then the hybrid. Unavailable DIRECT admission leaves capture in
place. With `require = true`, any requested failure aborts startup and rolls
back owned state. Shutdown stops capture before detaching links and removing
owned routes. Stopping an accept loop cancels its handlers. Rule reloads keep
links, listeners and streams. A rejected reload keeps the old policy.
Changing `tcp_socket` requires a restart.

A confirmed SYN can retain an empty NAT binding across restart and skip
`output_nat` on retry. Capture without TCP sockets, including optional fallback
and builds without eBPF, installs `stale_tcp` in OUTPUT. It reads the full
label signature without modifying conntrack and drops matching original TCP
packets. Only explicit kernel rejection of the read-only label test as
unsupported permits retry without the guard. A replacement TCP socket listener
can take a pending retry. There is no protection while the service is stopped.

## Verification

Both [namespace profiles](../../tests/netns/ebpf_tcp_socket.py) passed with
IPv4 and IPv6 on Linux 7.3.8 in isolated network namespaces under the service
capabilities. `no-plan` used a UDP TUN with local DIRECT off. `combined` used
UDP sockets and local TCP DIRECT without a TUN. These tests establish
functional behavior only and make no performance claim.

The `xudao tcp socket` counters distinguished `assigned` (TCX SYN), `fallback`
(TPROXY SYN on a wildcard port collision) and `established` (TPROXY non-SYN).
The fixture checked positive deltas, zero unexpected `drop` packets, one peer
delivery and the original metadata. It also exercised REDIRECT, DNS, exclusions,
later filters, SYN retry, data and half-close, accepted and rejected reloads,
independent fallback, required rollback, TCX link loss and cleanup alongside
foreign state. [Additional namespace tests](../../crates/xudao-datapath/src/nft/tcp_socket/tests.rs)
cover positive `drop` counts for foreign owners and missing listeners, partial
labels, mark loss, late conflicts and pending SYNs across legacy restart.
