# 0059: Strict DNS leak protection

- Status: accepted
- Date: 2026-12-14
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md),
  [0004](0004-compact-dns-policies.md),
  [0005](0005-ipv6-tcp-transparent.md), [0019](0019-proxied-doq.md),
  [0022](0022-dns-message-sniffing.md), [0036](0036-vless-reality-client.md)
- Implementation: pending

## Context

DNS determines which address a client reaches and what a proxy dials. Today
xudao can use a direct upstream for client names, fall back from a configured
policy to direct resolvers, resolve DIRECT target names through direct DNS,
and resolve VLESS XUDP targets recursively. Linux transparent capture redirects
local port 53 only for the families covered by the bound listener; an uncovered
family reaches the original server. Forwarded UDP with source port 53 is
currently exempt from capture. `dns.respect-rules` is parsed but ignored, and
`system#selector` expansion drops the selector.

These behaviors are acceptable defaults but not predictable leak protection.
Users need an explicit mode that either uses a proxied DNS path or fails the
lookup, without changing existing configurations by default.

## Decision

### Configuration

Add `dns.strict` to native TOML and the mihomo YAML frontend. It defaults to
`false`. Both frontends map it into the same `DnsConfig` and validate reloads
before applying them. Implement `dns.respect_rules` (YAML `respect-rules`,
native `respect_rules`) with default `false`.

### Strict resolution

When `dns.strict` is true, a DNS exchange is allowed only through a non-DIRECT
outbound. This applies to client names served by the DNS listener and to target
lookups for every outbound path, including DIRECT targets and VLESS XUDP.

- Plain `system`, bare direct nameservers, `#DIRECT`, selectors that resolve to
  `DIRECT`, and the explicit infrastructure sets are not strict-eligible.
- A matched `nameserver-policy` set is terminal. Strict tries its eligible
  entries only; exhaustion returns SERVFAIL and does not continue to the normal
  or fallback lists.
- Without a policy match, only strict-eligible normal entries are tried.
  Configured fallback entries are eligible only when they are themselves
  proxied.
- `REJECT`, unknown selectors, and every failed exchange fail closed. The
  listener answers SERVFAIL; internal target resolution returns an error and
  does not dial.
- Cached answers remain keyed by upstream-set identity, so a strict query
  cannot reuse an answer obtained through an ineligible set.

### Explicit infrastructure bootstrap

Proxy node and DNS server hostnames may still be resolved directly in strict
mode, but only through explicitly configured `proxy-server-nameserver`,
`default-nameserver`, or hosts mappings. These paths are separate from client
and target DNS and are never used for them. Strict does not add implicit public
resolvers: the existing 1.1.1.1/8.8.8.8 bootstrap fallback is disabled, and a
missing explicit bootstrap fails closed.

`system#selector` keeps its selector when `system` expands to `/etc/resolv.conf`
servers. Each expanded server carries the selector. Plain `system` stays direct
and is not strict-eligible.

### Respecting rules

With `dns.respect_rules` enabled, untagged regular DNS upstreams follow normal
routing rules using the upstream endpoint, not the query name. The endpoint is
the nameserver IP or hostname and port. An explicit `#selector` overrides rule
lookup for that upstream. Resolve the endpoint route once and pin the selected
leaf for the exchange, including address retries and UDP-to-TCP fallback; do
not re-expand a select group mid-query.

Bootstrap, proxy-server, and direct-only infrastructure lookups are exempt. In
strict mode, an endpoint route that resolves to `DIRECT` is ineligible, so the
exchange fails instead of downgrading.

### VLESS XUDP

Keep the numeric address and reply-source validation on the XUDP wire path. Do
not accept domain targets there or relax source checks. A real lookup needed to
reach an XUDP target or to establish its DNS transport uses the active DNS
policy and strict rules. When XUDP carries DNS itself, resolve the DNS server
name before opening the XUDP path and pass a numeric target: never use the
connection being established as its own resolver.

### Linux transparent mode

When transparent mode requests DNS capture, bind loopback-only siblings so TCP
and UDP cover both `127.0.0.1` and `::1` on the configured port. A configured
listener that covers one family gets a sibling for the other; never create a
new wildcard listener. If a requested family cannot be covered, installation
fails closed with a diagnostic instead of redirecting that family to its
original server.

Keep mark-based bypass for resolver outbound sockets and accepted transparent
sockets ahead of DNS redirects. Keep configured LAN exclusions and
`route-exclude-address` entries ahead of DNS rules, and keep established and
related replies exempt. On the forwarded path, source port 53 alone no longer
bypasses capture: only reply direction, established state, and configured
exclusions may bypass.

### Diagnostics and tests

Runtime diagnostics report strict state, covered families and protocols, the
selected policy set or endpoint route, the bootstrap path, and the reason for a
SERVFAIL. They do not include query names, upstream URLs, headers, or
credentials.

Tests are isolated and use local fake upstreams. Resolver tests cover strict
eligibility, terminal policy sets, SERVFAIL, explicit bootstrap,
`system#selector`, `respect-rules` endpoint routing, and XUDP numeric and
source validation. Linux network-namespace e2e tests cover both families,
marked sockets, LAN exclusions, established replies, a forwarded UDP flow
spoofing source port 53, and sibling bind failure. No test depends on a public
resolver.

## Consequences

Strict mode is opt-in. Existing configurations keep their current behavior
until `dns.strict = true` is set. Operators who enable it must provide at least
one proxy-capable DNS upstream and any explicit direct bootstrap they need, or
queries fail closed.

## Non-goals

Strict mode is not a general VPN kill switch. It does not prevent applications
from using their own DNS or DoH/DoT endpoints, does not encrypt application DNS
unless a configured encrypted upstream does so, and does not eliminate queries
to configured nodes, DNS servers, or explicit bootstrap endpoints. Android
`VpnService` enforcement and direct app traffic are outside this decision.

## Alternatives

- **Enable strict by default:** rejected because it breaks existing direct and
  mixed configurations and changes lookup behavior without opt-in.
- **Treat strict as a global traffic kill switch:** rejected as broader than DNS
  policy, disruptive for intended DIRECT traffic, and not enforceable on every
  platform.
- **Route by QNAME for `respect-rules`:** rejected because it exposes query
  names to routing and makes DNS upstream selection depend on what is being
  looked up.
- **Keep implicit public bootstrap:** rejected because strict would silently
  rely on unconfigured public resolvers.
- **Bind a wildcard listener to cover both families:** rejected because it
  expands the listening surface and changes exposure.
- **Keep the source-port-53 bypass:** rejected because forwarded traffic can
  spoof that port and escape capture.
- **Relax XUDP validation or resolve inside XUDP:** rejected because it weakens
  wire checks and can recurse through the transport being established.
