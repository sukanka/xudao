# 0059: Strict DNS leak protection

- Status: accepted
- Date: 2026-12-14
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md),
  [0004](0004-compact-dns-policies.md),
  [0005](0005-ipv6-tcp-transparent.md), [0019](0019-proxied-doq.md),
  [0022](0022-dns-message-sniffing.md), [0036](0036-vless-reality-client.md)

## Context

DNS chooses client and target addresses. xudao can currently use direct
upstreams, fall back from a matched policy to direct resolvers, resolve DIRECT
and VLESS XUDP target names through direct DNS, and leave an uncovered Linux
DNS family on its original server. Forwarded UDP with source port 53 bypasses
capture, `dns.respect-rules` is ignored, and `system#selector` loses its
selector. These defaults are not predictable leak protection.

## Decision

### Configuration

Add `dns.strict` to native TOML and mihomo YAML, default `false`. Implement
`dns.respect_rules` (YAML `respect-rules`, native `respect_rules`), default
`false`. Both frontends map to the same model and validate before applying.

### Strict resolution

With `dns.strict`, a DNS exchange must use a non-DIRECT outbound for client
names and target lookups on every path, including DIRECT targets and VLESS
XUDP.

- Plain `system`, bare direct upstreams, `#DIRECT`, selectors resolving to
  DIRECT, and explicit infrastructure sets are not eligible.
- A matched `nameserver-policy` set is terminal: try only its eligible entries,
  then SERVFAIL. Do not continue to the normal or fallback lists.
- Without a policy match, try only eligible normal entries. Fallback entries
  are eligible only if proxied.
- `REJECT`, unknown selectors, and failed exchanges fail closed. The listener
  returns SERVFAIL; internal target resolution errors without dialing.
- Cache keys include upstream-set identity, so strict queries cannot reuse
  ineligible answers.

### Bootstrap and `system`

Proxy node and DNS server hostnames may resolve directly only through explicit
`proxy-server-nameserver`, `default-nameserver`, or hosts mappings. This path
never serves client or target DNS. Strict disables the implicit
1.1.1.1/8.8.8.8 bootstrap fallback and fails closed without explicit bootstrap.

`system#selector` copies the selector to each `/etc/resolv.conf` server. A
plain `system` expansion routes each actual endpoint through `respect_rules`
when enabled, otherwise direct; strict rejects any direct result.

### Respecting rules

With `dns.respect_rules`, untagged regular DNS upstreams follow normal routing
rules by actual upstream endpoint (IP or hostname and port), not by QNAME.
Explicit `#selector` overrides. Resolve the route once and pin the selected
leaf for retries and UDP-to-TCP fallback; do not re-expand a select group
mid-query. Bootstrap, proxy-server, and direct-only infrastructure lookups are
exempt. In strict mode, an endpoint route that selects DIRECT is ineligible.

### VLESS XUDP

Keep numeric address and reply-source validation on the XUDP wire path. Do not
accept domain targets or relax source checks. Real lookups needed to reach an
XUDP target or establish its DNS transport use the active DNS policy and strict
rules. When XUDP carries DNS, resolve the DNS server name before opening the
XUDP path and pass a numeric target; never use the connection being established
as its own resolver.

### Linux capture

When transparent mode requests DNS capture, try to bind loopback-only TCP and
UDP siblings covering both `127.0.0.1` and `::1` on the configured port. Never
create a new wildcard listener. A bind conflict fails startup. An unavailable
family drops that family's DNS instead of using the original server.

Keep local DNS precedence ahead of address exclusions. For forwarded traffic,
apply only intended LAN bypass and configured exclusions before capture. Keep
marked resolver sockets, accepted transparent sockets, and established or
related replies exempt. On the forwarded path, source port 53 alone no longer
bypasses capture.

### Diagnostics and validation

Runtime diagnostics report strict state, family and protocol coverage, the
selected policy set or endpoint route, bootstrap path, and SERVFAIL reason
without query names, upstream URLs, headers, or credentials.

Use isolated local fake upstreams. Resolver coverage should include strict
eligibility, terminal policy sets, SERVFAIL, explicit bootstrap,
`system#selector`, `respect-rules` endpoint routing, and XUDP numeric and
source validation. Linux namespace coverage should include both families,
marks, LAN exclusions, established replies, a forwarded source-port-53 spoof,
sibling conflict, and unavailable-family handling. No test should depend on a
public resolver.

## Consequences

`dns.strict` and `dns.respect_rules` are opt-in. Configurations that already set
`respect-rules: true` change behavior because the ignored setting is now
enforced. `system#selector` preservation and the Linux capture fixes apply
regardless of either option.

Neither `dns.strict` nor `dns.respect_rules` adds an implicit host-DNS path for
untagged provider or geo downloads. Configure an explicit route (a provider
`proxy` selector or a rule-resolvable endpoint) or expect the download to fail
closed under strict.

## Non-goals

Strict is not a general VPN kill switch. It does not stop applications from
using their own DNS or DoH/DoT, encrypt application DNS unless an encrypted
upstream is configured, or eliminate queries to configured nodes, DNS servers,
or explicit bootstrap endpoints. Android `VpnService` enforcement is outside
this decision.

## Alternatives

- **Enable strict by default:** rejected; it breaks existing direct and mixed
  configurations.
- **Treat strict as a global traffic kill switch:** rejected as broader,
  disruptive, and not enforceable everywhere.
- **Route `respect-rules` by QNAME:** rejected; it exposes query names and makes
  upstream selection depend on the query.
- **Keep implicit public bootstrap:** rejected; strict would depend on
  unconfigured public resolvers.
- **Bind a wildcard listener:** rejected; it expands exposure.
- **Keep the source-port-53 bypass:** rejected; forwarded traffic can spoof it.
- **Relax XUDP validation or resolve inside XUDP:** rejected; it weakens wire
  checks and can recurse.
