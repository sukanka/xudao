# 0037. Deferred HTTP provider initialization

- Status: accepted
- Related decisions: [0020](0020-provider-fetch-routing.md), [0025](0025-provider-live-updates.md)

## Context

mihomo v1.19.34 logs initialization errors in
[`loadProvider`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go#L318-L352).
The fetcher's [`Initial`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/fetcher.go#L56-L114)
tries local data first and starts the
[`pullLoop`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/fetcher.go#L177-L210)
even after a failed first fetch. The loop shortens the next interval after
failures.

mihomo returns the [group's empty fallback](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outboundgroup/groupbase.go#L215-L230)
when no members remain. The [group parser](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outboundgroup/parser.go#L74-L76)
defaults to `COMPATIBLE`, registered as [a built-in proxy](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/config/config.go#L893-L896)
with a [Direct outbound](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/direct.go#L96-L106).
Rule providers start with an [empty strategy](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/rules/provider/provider.go#L125-L168)
unless an inline fallback payload is configured.

## Decision

A cache miss with a classified transient transport failure, read timeout, or
HTTP 408, 429, 502, 503 or 504 can defer an HTTP provider at cold startup after
normal configuration validation. Log the provider namespace, name and failure
code. Keep its absence in the configuration snapshot and check the observed
missing path at publication. Live configuration reloads require complete
provider bodies so external cache removal cannot discard live data.

A deferred rule set matches no traffic and its target still needs to resolve.
A group emptied by an unavailable subscription uses its explicit concrete
outbound fallback, or REJECT when the source omits it. Available peers follow
normal expansion. If a select group's saved or configured choice is missing
while a subscription it uses is unavailable, the selected path uses REJECT
until the chosen member appears. Other members remain available for explicit
selection.

Positive refresh intervals allow quick retries with capped backoff while the
provider is deferred. A successful transaction restores the regular interval.
Zero and absent intervals leave recovery to a manual update or a fresh load.
Use the existing named update transaction for recovery and publish only
validated response bytes. Existing provider queries report the initial failure
code until a body commits. Authentication, request policy, certificate,
response syntax and content validation errors fail the load.
