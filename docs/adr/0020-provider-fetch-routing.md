# 0020: Explicit HTTP provider download routing

- Status: accepted
- Date: 2026-12-10
- Related: [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md), [0009](0009-scheduled-rule-provider-refresh.md), [0013](0013-file-provider-refresh.md), [0014](0014-proxy-provider-health.md)

[ADR 0025](0025-provider-live-updates.md) updates the publication path for scheduled and manual refresh.
[ADR 0037](0037-deferred-http-providers.md) updates cold bootstrap and download dependency validation.

## Context

Both HTTP provider types load their cache before the engine constructs its
routing snapshot. Proxy subscriptions can themselves supply nodes to the
outbound or group a provider names. The scheduler already downloads updates and
requests one validated snapshot reload when caches change.

## Decision

Use `proxy` on an HTTP provider to select a named outbound or group, with the
same case-insensitive lookup as traffic routing. Validate explicit selectors
and their dependency graph even when refresh is disabled. Follow a select
group's configured default when it matches an expanded member, or its first
member. Follow all expanded members of health-based and load-balancing groups.
A selected provider node depends on its supplying provider. Reject unknown
selectors and dependency cycles, including cycles involving nested groups or
several proxy providers. File providers have no download selector.

On a cold CLI load, bootstrap can follow nested select groups to a built-in or
statically configured outbound. Resolve each group from its explicit members
and default. When a default might match a provider-derived member, or group
membership or selection otherwise requires unavailable provider data or health
state, require a seed. Never skip an unavailable selected member to try a
later one. This permits a select group initially set to DIRECT to offer
provider-backed alternatives even when all those caches are missing.

Use the runtime resolver and marked dialer with a startup routing table that
contains the same statically resolvable routes for DNS upstreams. DIRECT
origins use direct DNS policy, and proxy origins keep their domain while proxy
endpoint names use proxy-server DNS policy. Unavailable DNS routes fail
within the configured resolver policy. Reload keeps the existing literal-IP
DIRECT bootstrap and uses cached bodies for other explicit routes. Providers
without a selector retain their existing download path.

The scheduler resolves the selector in the snapshot that created the schedule.
It uses the existing group selection and outbound transport, including its
socket mark and proxy-server DNS policy. The provider origin stays a domain
when sent through a proxy. An explicitly chosen DIRECT route uses the direct
resolver and marked dialer. A failed selection or transport fails the fetch.
URL redirects reuse the same selected outbound.

Routed downloads use bounded HTTP/1.1 GET over the outbound stream. HTTPS
verifies the origin name and certificate using the normal public roots.
Requests have a ten-second total deadline and an 8 MiB body limit. Redirects
are limited to ten same-origin hops, so configured headers stay within the
original origin. The HTTP client owns request framing and rejects conflicting
configured headers. Fetch diagnostics omit credentials, paths, queries, and
header values.

Cache-miss downloads stay staged until the config parses and validates. The
CLI also builds the engine snapshot before publishing new seeds. Seed
publication leaves existing cache files intact.

For scheduled refreshes, replay the loaded source with one staged provider
body and existing peer files. Use the normal provider parsers, group expansion,
rule validation, and engine snapshot construction. Replay cannot fetch missing
peers. Serialize in-process validation and publication, and check for provider
files changing during validation or a prepared reload. A rejected candidate
leaves the cache and snapshot in place. A retired schedule cannot publish an
in-flight response. Atomic cache replacement applies per file, and accepted
updates in one round request one validated reload.

## Consequences

Operators can route both provider downloads through existing outbounds and
switch select groups while the server is running. A cold download that needs
a provider-derived route or a health-based selection still needs a seed. When
several providers must change together, an intermediate candidate may be
rejected. Live reload still performs platform operations such as eBPF
publication. Proxy providers remain a mihomo frontend feature. Both frontends
accept the rule-provider selector.

## Alternatives

Fetching providers recursively would require discovering node ownership and
expanded group membership during downloads. Requiring a seed for those routes
keeps cold-start selection deterministic. A local listener or environment HTTP
proxy would introduce an extra routing path outside the configured outbound
and dialer.
