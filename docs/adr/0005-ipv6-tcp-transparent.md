# 0005: IPv6 TCP transparent capture

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md)

## Context

The hybrid Linux datapath (ADR 0002) captured IPv4 TCP and IPv4/IPv6 UDP but not
IPv6 TCP:

- The output NAT chain returned unconditionally for IPv6 before its TCP
  `redirect`, so locally generated IPv6 TCP was never captured.
- The implicit hybrid listener bound only `0.0.0.0:7893`. A v4 wildcard socket
  cannot receive TPROXY-delivered IPv6 traffic or an IPv6 REDIRECT.
- `original_dst` implemented only IPv4 `SO_ORIGINAL_DST` and returned an explicit
  error for IPv6 local redirects.
- The IPv6 `fwmark 0x1/0x1` policy rule and `local ::/0` route were installed
  best-effort, so startup could succeed while forwarded IPv6 TCP was silently
  left on the main routing table.
- The prerouting rule used a bare `tproxy to :port` in an `inet` table. A family
  qualifier makes the intended family explicit and avoids relying on implicit
  IPv4 behavior.

IPv6 TCP must preserve the original destination for forwarded (TPROXY) and
locally generated (output NAT REDIRECT) connections, coexist with IPv4 on the
same configured port, and leave UDP behavior unchanged. The change must stay
inside `xudao-datapath`; the core configuration model and engine are unchanged.

## Decision

Capture IPv6 TCP only when the datapath actually binds an IPv6 listener.

### Listener strategy

- `bind_transparent_pair` treats any unspecified IPv4 listener
  (`0.0.0.0:port`) this way, including the implicit hybrid listener and an
  explicitly configured wildcard. It binds the configured IPv4 socket plus a
  separate `[::]:port` listener with `IPV6_V6ONLY=1`. Family-specific sockets
  give TPROXY and REDIRECT an unambiguous match and avoid wildcard-bind
  collisions.
- A specific explicit IPv4 address captures IPv4 only. An explicit IPv6
  listener is bound exactly as configured and captures IPv6.
- The implicit listener's port fallback tries up to ten consecutive ports and
  only accepts a port when both sockets can bind. If the host genuinely lacks
  usable IPv6 (`EAFNOSUPPORT`/`EADDRNOTAVAIL`), the implicit listener logs a
  warning, stays IPv4-only, and does not install IPv6 capture rules. A bind
  conflict on `[::]:port` with fallback disabled is a startup error.
- `TproxyServer::local_addr` and `HybridServer::local_addr` keep returning the
  primary IPv4 address. The datapath log additionally records the IPv6 address.
  The core engine is not modified.

### nftables

- TPROXY is family-qualified: `tproxy ip to :port` and `tproxy ip6 to :port`.
  The IPv6 rule exists only when an IPv6 listener is bound.
- The output NAT chain no longer returns unconditionally for IPv6 when IPv6 TCP
  capture is enabled. IPv6 TCP reaches the same `redirect to :port` after the
  outbound mark, DNS rules, and IPv4/IPv6 bypass sets.
- `BYPASS_V6` (`::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`) and IPv6
  `tun.route-exclude-address` entries are applied before both the IPv6 TPROXY
  and REDIRECT rules.
- When no IPv6 listener exists, the script keeps the previous IPv4-only shape:
  `meta nfproto ipv6 return` in output NAT and no IPv6 TPROXY rule.

### Policy routing and marks

- When an IPv6 listener is bound, startup requires
  `ip -6 rule fwmark 0x1/0x1 table 2023` and
  `ip -6 route local ::/0 dev lo table 2023`. Failure aborts startup; it is not
  best-effort. The existing guard removes any state already installed.
- IPv4 policy routing is installed and verified as before.
- IPv6 UDP policy routing remains best-effort, preserving the previous TUN
  behavior so a host without usable IPv6 can still run the IPv4 UDP datapath.
- Accepted transparent TCP sockets are marked `0x4`, which only bypasses the
  capture chains. They are not marked `0x1`, whose policy rule points at the
  loopback table and would misroute replies to forwarded clients.
- The listening socket is left unmarked so accepted sockets do not inherit a
  delivery mark. The accepted socket is marked in `handle_connection` before the
  handler sees it.
- Proxy-originated outbound sockets keep the existing `0x4` mark and have no
  policy rule.

### Local original destination

- Forwarded TPROXY connections keep the original destination as the accepted
  socket's local address; `local.port() != proxy_port` distinguishes them.
- Locally redirected connections have the redirect port as the local address.
  IPv4 uses `SO_ORIGINAL_DST` at `SOL_IP`; IPv6 uses `IP6T_SO_ORIGINAL_DST`
  (80) at `SOL_IPV6`, parsed from `sockaddr_in6`. `libc` provides the constant
  on Linux and Android; its value and level are documented at the call site.
- If the local port equals the proxy port, recovery is attempted. A failed
  `getsockopt` returns an error and closes the connection; the code never falls
  back to the redirect address, so it cannot silently proxy to the wrong
  destination.

### DNS and other IPv6 traffic

- Standalone and hybrid inbounds derive local TCP and UDP DNS redirects from
  the bound DNS sockets, using the actual port even for a `:0` configuration.
  Linux OUTPUT REDIRECT targets `127.0.0.1` or `::1`. A socket must cover that
  loopback address for its family and protocol. An IPv6 wildcard covers IPv4
  only when its socket has `IPV6_V6ONLY=0`. Wildcard UDP sockets use packet
  info to reply from the translated address so conntrack restores the
  destination originally queried by the client.
- Local port 53 traffic without an eligible socket bypasses DNS capture and
  the generic TCP redirect or UDP TUN route. Marked resolver traffic bypasses
  capture before DNS redirect rules.
- Hybrid forwarded UDP/53 is independent of OUTPUT REDIRECT eligibility. With
  UDP DNS hijack enabled, the TUN relay uses a reachable bound listener
  address for the query family, including specific non-loopback addresses.
  Queries in unsupported families bypass the relay.
- Non-DNS IPv6 UDP capture is unchanged.

### Cleanup

The nft table and policy tables `2023`/`2024` are removed by the existing
`Guard` on normal shutdown and setup failure. Both transparent listeners are
owned by their accept tasks; dropping the server aborts the tasks and closes the
sockets. The netns e2e asserts that IPv6 rules, both policy tables, and the
IPv4/IPv6 listeners are gone after SIGTERM, and that a simulated IPv6 policy
failure leaves no nft, policy, or listener state behind.

## Consequences

- Local and forwarded IPv6 TCP work alongside IPv4 on the same configured port,
  with the original destination preserved in both directions.
- Forwarded IPv4 TCP replies now use `0x4` instead of a loopback policy mark, so
  they reach the remote client as well.
- IPv6 capture is opt-in by listener family. A specific explicit IPv4
  transparent inbound leaves IPv6 traffic uncaptured; an explicit `0.0.0.0`
  wildcard is IPv4 plus the v6-only sibling.
- Startup fails loudly when an IPv6 listener exists but the IPv6 policy route or
  rule cannot be installed, avoiding a silent forwarded-IPv6 regression.
- Local IPv6 REDIRECT depends on IPv6 conntrack and `IP6T_SO_ORIGINAL_DST`.
  Verified by `tests/netns/udp_hybrid.sh` on Linux 7.3.
- IPv6 DNS redirects work in standalone and hybrid mode with a DNS socket that
  accepts `::1`. IPv4 DNS redirects require a socket that accepts `127.0.0.1`.

## Limitations

- The v6 sibling is created for an unspecified IPv4 listener (implicit or
  explicit `0.0.0.0`). A specific explicit IPv4 address captures IPv4 only; an
  explicit IPv6 address captures IPv6.
- Forwarded IPv6 TCP requires IPv6 forwarding and the system policy route; the
  datapath installs the route and rule but does not change forwarding sysctls.
- Link-local, unique-local, multicast, loopback, and configured exclude ranges
  bypass IPv6 capture. There is no NAT64/464XLAT translation.
- Per-interface listener selection, Android `VpnService` IPv6 handling, and a
  userspace TCP stack over TUN remain separate work.

## Alternatives

- **One dual-stack `[::]` listener for the implicit pair:** rejected because it
  hides the family split, can collide with an IPv4 wildcard bind, and makes the
  configured IPv4 listener impossible to honor deterministically.
- **Bare `tproxy to :port` in the `inet` table:** rejected in favor of explicit
  `tproxy ip`/`tproxy ip6` rules so the captured family is visible and testable.
- **Read `SO_ORIGINAL_DST` at `SOL_IP` for IPv6:** wrong level and option; the
  kernel requires `IP6T_SO_ORIGINAL_DST` at `SOL_IPV6`.
- **Keep the `0x1` mark on accepted sockets:** rejected because its policy rule
  routes replies to loopback. `0x4` bypasses capture without policy routing.
- **Install IPv6 policy routing best-effort:** rejected because startup would
  claim IPv6 capture while forwarded IPv6 TCP silently bypassed the proxy.
- **Add a core `tcp_listen_v6` option:** rejected because the datapath can derive
  the IPv6 sibling from the existing unspecified IPv4 listener, keeping the core
  configuration model unchanged.
- **Userspace TCP stack over TUN for IPv6:** deferred; the kernel TCP fast path
  is retained.
