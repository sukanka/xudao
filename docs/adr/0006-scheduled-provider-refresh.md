# 0006: Scheduled HTTP proxy-provider refresh

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Later decisions added in-process reload, scheduled HTTP rule-provider refresh,
  polling of file providers, and independent proxy-provider health checks.
  [ADR 0007](0007-zero-downtime-reload.md) · [ADR 0009](0009-scheduled-rule-provider-refresh.md) · [ADR 0013](0013-file-provider-refresh.md) · [ADR 0014](0014-proxy-provider-health.md)

The reload step below is historical. Each changed provider now publishes its
own validated snapshot. [ADR 0025](0025-provider-live-updates.md)

## Context

HTTP proxy providers are subscriptions: their contents change after the daemon
starts, but the initial implementation loaded an existing cache once and only
fetched when the cache was missing. The mihomo `interval` field was stored in
the configuration model but ignored, so operators had to restart or send SIGHUP
to pick up rotated subscription contents.

Several constraints shape a safe refresh path:

- Provider fetches must stay bounded and share the startup loader's URL, header,
  redirect, timeout, and size validation.
- A failed fetch must not destroy the last good cache, and a partial write must
  never be parsed as a provider.
- The daemon already has a validated restart-based reload path. Reusing it keeps
  configuration validation and cleanup in one place.
- Rule providers do not retain the URL, path, interval, and header metadata
  needed to refetch themselves in this change, and zero-downtime reload is
  separate work.

## Decision

Refresh HTTP proxy-provider caches on a schedule:

- **Scope:** only `proxy-providers` entries with `type: http` participate. File
  proxy providers and rule providers are not scheduled; they are read during
  configuration load or reload. Rule-provider `interval` and `proxy` fields
  remain inert.
- **Intervals:** a missing or zero `interval` disables automatic refresh. Only
  positive intervals schedule a refresh, and values below 60 seconds are clamped
  to 60 seconds. The refresh task is owned by `RunningServer` and is cancelled on
  shutdown.
- **Rounds:** each round fetches every provider whose next-due time has passed
  through the existing bounded loader: HTTP(S) only, validated headers,
  redirects, 10-second connect/read timeouts, and an 8 MiB limit. Errors redact
  the URL.
- **Atomic cache update:** fetched bytes are compared with the current cache.
  Unchanged content is not rewritten. Changed content is written to a temporary
  file in the cache directory, synced, and atomically renamed over the cache with
  mode `0600`. A fetch or write failure keeps the last good cache and does not
  request a reload.
- **Reload trigger:** changes from one round are coalesced into at most one
  notification. `xudao-core` never sends signals; the CLI maps the notification
  to the same validate-then-exec restart path used for SIGHUP. A valid reload
  drops existing connections. If the refreshed cache is malformed, reload
  validation fails and the current process keeps running with the previous
  configuration.
- At the time of this decision, groups ran health checks using inherited
  provider settings. Providers gained independent schedules in ADR 0014.

## Consequences

- Rotated HTTP subscriptions become active without operator action when their
  content changes.
- A successful refresh still causes a restart-based reload, so connections drop.
  Zero-downtime reload remains required before this is seamless.
- Unchanged content and fetch failures stay quiet, so a provider that is offline
  or serving the same body does not cause reload churn.
- The 60-second floor bounds request and reload frequency for short or mistaken
  intervals.
- Rule providers and file proxy providers are not fetched on a schedule; they
  are re-read only when a configuration reload occurs. Rule-provider refresh
  needs its own metadata and scheduling design.
- One changed provider reloads the whole configuration; there is no per-provider
  hot swap.

## Alternatives

- **Refresh rule providers too:** deferred. They do not retain the metadata
  needed to refetch in this change, and adding it would mix two provider
  lifecycles in one decision.
- **Swap the configuration snapshot in place:** deferred. The existing reload
  path already validates, cleans up, and re-execs; in-place application is part
  of the separate zero-downtime work.
- **Send a signal from the core refresh task:** rejected. The core crate should
  not own process signals or re-exec policy, and a callback is easier to test.
- **Reload after every round:** rejected. Only changed content requests a reload,
  and changes from one round are coalesced.
- **No minimum interval:** rejected. Short intervals would amplify upstream load
  and restart churn.
- **Fetch during configuration validation:** rejected. Validation must not block
  on the network; the existing cache-miss fetch path remains the startup
  fallback.
