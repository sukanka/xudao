# 0002: Hybrid Linux datapath — TCP TPROXY plus UDP TUN

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0005](0005-ipv6-tcp-transparent.md)

## Context

The first Linux transparent datapath captured TCP with nftables TPROXY for
forwarded traffic and an output NAT REDIRECT for locally generated TCP. UDP was
not captured because the transparent socket path does not cover local traffic:

1. `tproxy` is accepted by nftables syntax in an `output` hook but applying the
   rule fails with `Operation not supported`. Locally generated UDP therefore
   cannot use TPROXY.
2. UDP `redirect` in the output NAT hook delivers the datagram to the proxy
   socket, but ancillary `IP_ORIGDSTADDR` data and `getsockopt` report the
   redirected proxy port, not the original destination. REDIRECT cannot recover
   the original UDP destination.
3. TPROXY UDP in `prerouting` was verified with a veth pair on Linux 7.3: the
   datagram reached a transparent socket with the original destination. A
   netkit L3 pair did not deliver reliably in the same experiment, and TPROXY
   still cannot capture local traffic.

UDP capture must coexist with the existing TCP transparency and feed
`TrafficHandler::handle_udp`. It must also preserve the original destination on
replies so clients continue to see the server address and port.

## Decision

Use a hybrid datapath on Linux:

- **TCP:** keep the existing nftables TPROXY/redirect backend unchanged in
  this decision (later extended to IPv6 by ADR 0005).
- **UDP:** capture datagrams into a TUN device, relay payloads in userspace, and
  synthesize replies from the original destination in the IP header.
- **Single entry point:** `tun.enable` starts the hybrid. If a transparent
  inbound exists, its port is used for the TPROXY listener; otherwise an
  implicit transparent listener starts at `0.0.0.0:7893` (with a small port
  fallback). `tun.enable=false` starts neither.

Kernel state:

| Mark  | Owner                                         | Policy routing                                                             | Capture behavior                                                                                     |
| ----- | --------------------------------------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `0x1` | TPROXY delivery                               | `fwmark 0x1/0x1 lookup 2023`; table 2023 contains `local 0.0.0.0/0 dev lo` | Set by nftables on TPROXY-delivered packets; every capture chain returns on it                       |
| `0x2` | UDP TUN capture                               | `fwmark 0x2/0x2 lookup 2024`; table 2024 defaults to the TUN device        | Set in the route output chain for local UDP and in prerouting for forwarded UDP; TUN ingress returns |
| `0x4` | Outbound and accepted transparent TCP sockets | None                                                                       | `meta mark 0x4 return` in prerouting, output NAT, UDP output, and QUIC filter chains                 |

The marks must not overlap. The policy rule for `0x1` sends every marked packet
to the loopback table. Accepted transparent TCP sockets are marked `0x4`, not
`0x1`, because `0x1` would route their replies to loopback; the listening socket
is left unmarked. Previously, when the engine also marked outbound sockets with
`0x1`, proxy dials were routed to `lo` instead of the real interface. `0x4`
therefore only suppresses nftables capture: it has no `ip rule`, so marked
sockets follow the main table and reach the network through the normal route.
The engine passes `0x4` as the outbound mark to its `Dialer` and DNS resolver,
covering DIRECT and proxy-server dials, health probes, DNS upstreams, and the
TUN DNS relay.

The remaining kernel state is:

- `table inet xudao` marks UDP with `0x2` in a `type route` output chain
  (required for mark-triggered rerouting) and in the prerouting chain.
- Injected replies are exempted with `iifname "<tun>" return` so they cannot be
  captured again.
- Loopback, private, broadcast, DNS, QUIC-drop (when configured), and
  `tun.route-exclude-address` destinations bypass UDP capture.

Userspace:

- IPv4 and IPv6 UDP packets are parsed from the TUN fd; fragments and IPv6
  extension headers are dropped rather than reassembled.
- Flows are keyed by client and original destination, capped at 8192, and use
  the existing 60-second `UDP_IDLE_TIMEOUT` and bounded channels.
- Replies are rebuilt with correct IPv4/IPv6 and UDP checksums, TTL/hop limit
  64, source address/port equal to the original destination, and destination
  equal to the client. They are written back to the TUN.
- Local DNS uses output REDIRECT in the families where the bound DNS sockets
  accept the loopback destination. Forwarded UDP/53 is captured by the TUN
  when `tun.dns-hijack` requests UDP and the relay has a bound listener address
  for the query family. `tcp://any:53` instead selects TCP/53 connections
  accepted by the hybrid transparent listener. The accept path relays their
  byte stream over a marked local socket to the DNS service. This lets IPv4
  and IPv6 clients use the same resolver, regardless of the DNS bind family.
  DNS-over-TCP framing, connection limits, timeouts, and resolver selection
  belong to the DNS service. [ADR 0005](0005-ipv6-tcp-transparent.md)

The nft table reserves ownership with dormant hooks until the policy routes
and rules are installed. IPv6 UDP capture requires an IPv6-enabled interface
before the TUN is created. On such systems, startup requires an empty IPv6
UDP table 2024 and rejects IPv6 rules at priority 110 that could match mark
`0x2`. Disjoint rules can share the priority. Earlier rules retain their
normal precedence. A setup failure rolls back the owned state. When IPv6 is
unavailable, the UDP marking rules cover IPv4 only.

Cleanup removes the nft table, both policy rules/routes (`0x1`/2023 and
`0x2`/2024), and the TUN device on normal shutdown, `SIGTERM`, and setup failure.
No policy rule or route is installed for `0x4`.

## Consequences

- Transparent UDP works for local and forwarded clients on supported kernels,
  and replies preserve the original destination.
- Proxy-originated sockets bypass capture without being policy-routed to
  loopback, so DIRECT and proxied dials use the real network path.
- The TCP path is not replaced, so existing TPROXY behavior and tests remain
  valid.
- The userspace relay allocates one payload buffer per datagram because
  `TrafficHandler::handle_udp` and the existing UDP relay use `Vec<u8>`. This is
  a known hot-path cost to revisit with pooled buffers.
- IP fragments, IPv6 extension headers, GSO, and full-cone NAT semantics are not
  implemented. Oversized replies rely on the kernel's normal fragmentation.
- Strict reverse-path filtering (`net.ipv4.conf.all.rp_filter=1`) can drop
  replies forwarded to LAN clients. The datapath disables rp_filter on its own
  TUN interface and warns when the global setting is strict; deployments should
  use loose mode or disable it.
- `tun.stack`, `auto-route`, `auto-redirect`, and `strict-route` are
  approximated by the hybrid datapath.
- QUIC sniffing, HTTP UDP outbounds, and the local SOCKS5 UDP inbound remain
  out of scope for this decision.

## Outbound interface selection

In mihomo v1.19.34, `tun.auto-detect-interface` installs a dialer interface
finder. Without an explicit dialer or global interface, the finder checks
local interface addresses and their longest matching prefix, then falls back
to a default-interface monitor. On Linux, sing-tun v0.4.29 refreshes that
monitor after route or link notifications and selects the first default in
its main-table route listing across both families. Mihomo binds eligible
sockets with `SO_BINDTODEVICE` and rejects a detected device matching its TUN.
[Mihomo TUN finder](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/sing_tun/server.go) · [Mihomo Linux socket binding](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/dialer/bind_linux.go) · [sing-tun Linux monitor](https://github.com/metacubex/sing-tun/blob/v0.4.29/monitor_linux_default.go)

The hybrid puts its capture routes in tables selected by marks `0x1` and
`0x2`. The proxy dialer and DNS resolver set `0x4` before binding or connecting.
That mark matches neither capture route and causes the nftables capture chains
to return.

When Linux TUN interface detection is enabled, a namespace-local rtnetlink
subscription triggers read-only `ip -j route` snapshots. Each address family
has a 2 MiB output cap and a three-second timeout. The monitor coalesces
notifications for one second and periodically resyncs to recover from loss. It
publishes only the selected devices and a compact set of more-specific route
prefixes. New sockets consult the snapshot before connecting or sending.
The monitor owns one task and one notification socket for the running server.
There is no route polling on a packet or dial path.

A global pin takes precedence for eligible unicast destinations. Automatic
binding preserves existing connected and more-specific routes by leaving the
kernel lookup intact whenever a matching prefix exists in a routing table.
An IPv6 socket shares the monitored IPv4 uplink when that link also has an
IPv6 default, with a separate IPv6 default as fallback. These two choices
preserve policy routes and family reachability where mihomo can constrain the
socket to a single default interface. Only defaults with one named device are
eligible. Automatic selection excludes the capture TUN and fails a dial if
a matching specific route points to that TUN. Sockets needing a default fail
if none can be selected. Linux still applies policy routing within the bound
interface. Hysteria2 receives the dialer's selected UDP socket for each new
QUIC connection and reuses it across destination port hops. Pre-start
downloads use kernel routing. The default setting uses the kernel route
lookup for all sockets.

## Alternatives

- **TPROXY UDP as the only mechanism:** rejected because the output hook is
  unsupported, so local applications would remain uncaptured.
- **UDP REDIRECT:** rejected because the original destination is lost.
- **TPROXY for forwarded UDP plus TUN for local UDP:** viable, but it adds a
  second UDP path, a second listener, and two cleanup/lifecycle models while
  still requiring the TUN relay for replies. A single TUN path is simpler and
  behaves identically for local and forwarded clients.
- **Full TCP and UDP netstack over TUN:** deferred; the existing kernel TCP
  fast path is preserved and a userspace TCP stack is a larger change.
- **eBPF redirect:** the long-term fast path. The first DIRECT-only slice is
  implemented ([ADR 0010](0010-ebpf-fast-path.md)), but redirect is not
  available yet and is not required to make UDP correct today.
