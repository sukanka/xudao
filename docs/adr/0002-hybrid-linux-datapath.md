# 0002: Hybrid Linux datapath — TCP TPROXY plus UDP TUN

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers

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

- **TCP:** keep the existing nftables TPROXY/redirect backend unchanged.
- **UDP:** capture datagrams into a TUN device, relay payloads in userspace, and
  synthesize replies from the original destination in the IP header.
- **Single entry point:** `tun.enable` starts the hybrid. If a transparent
  inbound exists, its port is used for the TPROXY listener; otherwise an
  implicit transparent listener starts at `0.0.0.0:7893` (with a small port
  fallback). `tun.enable=false` starts neither.

Kernel state:

- `table inet xudao` marks UDP with mark `0x2` in a `type route` output chain
  (required for mark-triggered rerouting) and in the prerouting chain.
- Policy table `2024` routes mark `0x2` to the TUN device; table `2023` keeps
  the existing proxy-mark (`0x1`) local route.
- Injected replies are exempted with `iifname "<tun>" return` so they cannot be
  captured again.
- Loopback, private, broadcast, DNS, QUIC-drop (when configured), and
  `tun.route-exclude-address` destinations bypass UDP capture.
- The proxy's own sockets use mark `0x1`. DNS upstream and relay sockets are
  marked as well.

Userspace:

- IPv4 and IPv6 UDP packets are parsed from the TUN fd; fragments and IPv6
  extension headers are dropped rather than reassembled.
- Flows are keyed by client and original destination, capped at 8192, and use
  the existing 60-second `UDP_IDLE_TIMEOUT` and bounded channels.
- Replies are rebuilt with correct IPv4/IPv6 and UDP checksums, TTL/hop limit
  64, source address/port equal to the original destination, and destination
  equal to the client. They are written back to the TUN.
- Local DNS keeps the output REDIRECT to the xudao DNS listener. Forwarded
  UDP/53 is captured by the TUN when `tun.dns-hijack` requests UDP and relayed
  to the same listener. `tcp://` hijack entries are approximated by normal TCP
  proxying.

Cleanup removes the nft table, both policy rules/routes, and the TUN device on
normal shutdown, `SIGTERM`, and setup failure.

## Consequences

- Transparent UDP works for local and forwarded clients on supported kernels,
  and replies preserve the original destination.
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
- `tun.stack`, `auto-route`, `auto-redirect`, `auto-detect-interface`, and
  `strict-route` are approximated rather than implemented as separate stacks.
- QUIC sniffing, VMess/Trojan UDP outbounds, and the local SOCKS5 UDP inbound
  remain out of scope for this decision.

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
- **eBPF redirect:** the target fast path, but not available yet and not
  required to make UDP correct today.
