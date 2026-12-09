# 0020: Explicit HTTP provider download routing

- Status: accepted
- Date: 2026-12-10
- Related: [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md), [0009](0009-scheduled-rule-provider-refresh.md), [0013](0013-file-provider-refresh.md), [0014](0014-proxy-provider-health.md)

[ADR 0025](0025-provider-live-updates.md) updates the publication path for scheduled and manual refresh.

## Context

Both HTTP provider types load their cache before the engine constructs its
routing snapshot. Proxy subscriptions can themselves supply nodes to the
outbound or group a provider names. The scheduler already downloads updates and
requests one validated snapshot reload when caches change.

## Decision

Use `proxy` on an HTTP provider to select a named outbound or group, with the
same case-insensitive lookup as traffic routing. Validate explicit selectors
and their dependency graph even when refresh is disabled. A group depends on
its member routes and the proxy providers it lists in `use`. A provider node
depends on its supplying provider. Reject unknown selectors and dependency
cycles, including cycles involving nested groups or several proxy providers.
File providers have no download selector.

The CLI may bootstrap a missing cache when the selector is explicitly
`DIRECT` and the origin is an IP literal. The transport applies the derived
socket mark and uses the same HTTP(S) policy as scheduled routed downloads.
A hostname requires the engine's direct DNS policy, which can use routes or
rules supplied by providers. Those origins and named proxies or groups need a
seed cache. The loader uses an existing cache offline. Providers without a
selector retain their existing direct download path.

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
switch select groups while the server is running. Named selectors and
hostname-based DIRECT deployments need a seed cache. When several providers
must change together, an intermediate candidate may be rejected. The live
reload still performs platform operations such as eBPF publication. Proxy
providers remain a mihomo frontend feature. Both frontends accept the
rule-provider selector.

## Alternatives

Bootstrapping a partial engine would require resolving dependencies before all
provider nodes, group memberships, and DNS policies are available. Cache
seeding gives startup and reload one verifiable configuration and routing
model. A local listener or environment HTTP proxy would introduce an extra
routing path outside the configured outbound and dialer.
