# 0020: Explicit HTTP provider download routing

- Status: accepted
- Date: 2026-12-10
- Related: [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md), [0009](0009-scheduled-rule-provider-refresh.md), [0013](0013-file-provider-refresh.md), [0014](0014-proxy-provider-health.md)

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

Require an existing cache for every explicitly routed HTTP provider during
configuration load, including providers using `DIRECT`. The loader reports
which cache and selector need bootstrapping. This permits offline startup and
keeps config checks and reloads cache-first. Seed the configured cache through
a trusted route before the first load. Providers without a selector retain the
existing direct cache-miss and scheduled download path.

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

Preserve atomic cache replacement, unchanged detection, and coalesced reloads.
A retired schedule cannot publish a cache update after its replacement starts.
Downloaded data still goes through the existing configuration validation and
snapshot swap. A malformed body can replace a cache and fail reload validation,
leaving the running snapshot live as in ADR 0009.

## Consequences

Operators can route both provider downloads through existing outbounds and
switch select groups while the server is running. New routed deployments need
a seed cache, including deployments whose selector could otherwise resolve from
static outbounds. Cross-origin redirects and encoded response bodies are
unsupported on the routed path. Proxy-provider definitions remain a mihomo
frontend feature. Both frontends accept the rule-provider selector.

## Alternatives

Bootstrapping a partial engine would require resolving dependencies before all
provider nodes, group memberships, and DNS policies are available. Cache
seeding gives startup and reload one verifiable configuration and routing
model. A local listener or environment HTTP proxy would introduce an extra
routing path outside the configured outbound and dialer.
