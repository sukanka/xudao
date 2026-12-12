# 0049. Deliver local Linux TCP to transparent sockets with eBPF

- Status: proposed
- Date: 2026-12-13
- Related: [0005](0005-ipv6-tcp-transparent.md), [0039](0039-local-output-tcp-direct.md),
  [0041](0041-linux-capture-health.md), [0044](0044-linux-capture-policy-routing.md),
  [0048](0048-ebpf-udp-socket.md)

## Context

On a Linux desktop, `local_tcp` can admit literal DIRECT connections. Other
local TCP still uses REDIRECT even when ADR 0048 delivers UDP without a TUN.
Routing TCP through `lo` would let eBPF deliver the original tuple to the
proxy while Linux retains TCP state. The exact hooks and socket lookup
behavior still need implementation and kernel validation.

## Decision

Add the Linux `[ebpf]` boolean `tcp_socket`, default `false`. TOML and mihomo
YAML also accept `tcp-socket`. An explicit TOML value, including `false`,
overrides included YAML. With `ebpf.enable` off the option is inert. When
requested with eBPF enabled, it requires `tun.enable` as the capture switch.

TCP socket delivery works with `interfaces = []` and no compiled DIRECT plan.
`local_tcp` remains optional. UDP uses the hybrid TUN by default. When
`udp_socket = true` succeeds, capture needs neither a TUN nor table `2024`.
Forwarded TCP keeps its existing path.

### Proposed packet path

1. In `output_nat`, run DNS, bypass, family and route exclusion checks, then
   optional `local_tcp` DIRECT admission. Verify that its jumps precede socket
   selection. Select only unmarked initial SYNs for new, untranslated unicast
   TCP connections in the original direction. Change a zero conntrack mark to
   the reserved `0x40` and skip REDIRECT. Keep REDIRECT for all other TCP
   traffic still subject to capture.
2. NAT sees only the first packet. A route OUTPUT chain after `dstnat` sets
   skb mark `0x41` on every original-direction TCP packet with `ct mark 0x40`.
   The existing `fwmark 0x1/0x1 lookup 2023` selects the local default on `lo`.
   Never reflect the request onto replies. Proxy replies and outbound sockets
   use bypass mark `0x4` to prevent recapture.
3. Attach a distinct embedded Linux program only at TCX ingress on `lo`.
   For exact `0x41` requests, use `bpf_sk_assign` only for an ordinary new SYN
   with no existing TCP state. Target a private transparent listener for its
   address family. On success set `0x1`. Return `TCX_NEXT` on every path.
   Keep the UDP program, LAN classifier and Android GKI object independent.
4. Use prerouting TPROXY for remaining `lo` requests. Let Linux resolve
   established sockets, request sockets (`reqsk`) and `TIME_WAIT`, including
   retransmissions. Never force these packets onto a listener. Drop requests
   if socket ownership is uncertain, delivery fails or routing would send them
   off `lo`. Block direct access to private listeners. Count TCX assignments,
   TPROXY deliveries and drops separately. Preserve later OUTPUT and INPUT
   filtering.
5. Read the original client and destination from the accepted socket's peer
   and local addresses. Use the original tuple for process and UID attribution.
   Both paths report `IN-TYPE` as `Redir` and retain the transparent inbound's
   `IN-NAME` and `IN-PORT`, even when destination and listener ports match.

## Consequences

Reject conflicting skb or conntrack mark writers, tuple rewrites, policy
routes and listener conflicts. Verify ownership of the dormant nftables
table, routes, listeners and links before activation.

Start requested scopes independently. With `require = false`, log and roll
back only the failed scope. TCP falls back to REDIRECT, UDP to the hybrid,
and failed DIRECT admission leaves capture in place. With `require = true`,
any requested scope failure aborts startup and rolls back all owned state.

Monitor nftables, policy routing, TCX links, listeners and accept tasks. Exit
nonzero if capture cannot be verified. Stop capture first and remove only
resources we own. Changing `tcp_socket` requires a restart. Rule reloads keep
links, sockets and established flows. A rejected reload keeps the old policy.

## Acceptance criteria

Test aliases, overlay precedence, validation and embedded object isolation.
In privileged IPv4 and IPv6 namespaces, exercise both UDP modes with DIRECT
on and off. Verify hook order, DNS and exclusions, REDIRECT, positive assignment
and forced TPROXY counters, later firewall drops, metadata, handshake retries,
stream data and close without loops or direct leaks. Cover conflicts, partial
fallback, required rollback, reload, link loss, restart and cleanup alongside
foreign state.
