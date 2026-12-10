# 0037. Deferred HTTP provider initialization

- Status: accepted
- Related decisions: [0020](0020-provider-fetch-routing.md), [0025](0025-provider-live-updates.md)

## Context

At [startup](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go#L100-L119),
mihomo v1.19.34 installs routing and initializes proxy providers before rule
providers. It logs nonfatal initialization errors in
[`loadProvider`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go#L318-L352).
The fetcher's [`Initial`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/fetcher.go#L56-L114)
tries local data first and calls `startPullLoop` even after a failed first
fetch. For HTTP providers, [`startPullLoop`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/fetcher.go#L212-L230)
starts polling only for a positive interval. The [`pullLoop`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/fetcher.go#L177-L210)
can shorten the next interval after failures.

[`HTTPVehicle.Read`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/resource/vehicle.go#L122-L143)
passes the configured proxy to the HTTP request via `WithSpecialProxy`.
[`URLTest.DialContext`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outboundgroup/urltest.go#L57-L77)
dials the member chosen by [`fast`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outboundgroup/urltest.go#L103-L149),
which uses the current members and their health and latency results.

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

A routed cold load also defers an uncached provider when its validated
selector needs live policy or unavailable subscription members. Reuse
local and staged subscription nodes for deterministic select routes. Replay
expanded routes in bounded rounds and attempt each cold transport once.
Validate selectors against the final expansion. Fixed selections must
resolve independently of the requesting provider. Health-based and
load-balancing groups need an independent branch, and pending subscriptions
can supply that branch if their own download routes can initialize. A
temporary empty fallback cannot ground a download dependency.

A deferred rule set matches no traffic and its target still needs to resolve.
A group emptied by an unavailable subscription uses its explicit concrete
outbound fallback for traffic, or REJECT when the source omits it. During a
live provider download the worker chooses once per group along the selected
path and fails if that path uses a fallback for a group awaiting members.
The same concrete outbound may serve an independent branch. Available peers
follow normal expansion. If a select group's saved or configured choice is missing
while a subscription it uses is unavailable, the selected path uses REJECT
until the chosen member appears. Other members remain available for explicit
selection.

The first live attempt for a pending selector is due at daemon startup and
uses the original selector. Positive refresh intervals allow quick retries
with capped backoff while a provider is deferred. A successful transaction
restores the regular interval. Zero and absent intervals allow one live
attempt for a pending selector, followed by manual updates. A transport
failure already attempted during cold load follows the manual-only policy
at those intervals. `check` can publish validated cold seeds and leaves live
initialization to `run`. Use the existing named update transaction and
publish only validated response bytes. Provider queries report either the cold
fetch failure code or `initializationPending: true` when bootstrap left the
route to the daemon and no body has been accepted. A failed live attempt logs
its code and leaves the pending status in place. With a zero or absent
interval, retrying then requires a manual PUT.
Authentication, request policy, certificate, response syntax and content
validation errors on a cold attempt fail the load.
