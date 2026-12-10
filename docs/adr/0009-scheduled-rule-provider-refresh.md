# 0009: Scheduled rule-provider refresh

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md)
- Status note: the exclusion of file providers is superseded by
  [0013](0013-file-provider-refresh.md). The HTTP scheduling decision below
  still applies. [0020](0020-provider-fetch-routing.md) adds download routing
  and candidate validation before cache publication. The historical text
  below describes the original behavior.

The reload step below is historical. Each changed provider now publishes its
own validated snapshot. [ADR 0025](0025-provider-live-updates.md)

## Context

[0006](0006-scheduled-provider-refresh.md) scheduled only HTTP proxy
providers. Rule providers were re-read only when the configuration was loaded
or reloaded because the configuration model did not retain the URL, cache path,
interval, and headers needed to refetch them. Their mihomo `interval` field was
therefore inert. [0007](0007-zero-downtime-reload.md) then replaced the
restart-based reload with an in-process snapshot swap, so a changed provider
cache can now be applied without dropping existing connections.

The configuration model now exposes `Config::rule_provider_caches`, a map of
HTTP and file rule providers keyed by provider name. Each entry retains the
source kind, URL, resolved cache path, interval, and request headers. The
configuration crate also exposes `refresh_rule_provider_cache`, which shares the
bounded fetch, validation, atomic write, `0600` mode, and unchanged-content
detection of `refresh_provider_cache`.

Proxy and rule providers are separate configuration namespaces and may use the
same name, so scheduling must not identify a provider by name alone. File rule
providers have a path but no URL or interval and are not fetchable.

## Decision

Extend the existing provider refresher to cover both provider classes:

- **Scope:** HTTP proxy providers (`proxy_providers`, `type: http`) and HTTP
  rule providers (`rule_provider_caches`, kind `Http`) participate. File
  providers of either class are skipped, as are providers with a missing or
  zero interval and providers with a missing or empty URL. The rule-provider
  `proxy` field remains inert: fetches are direct, matching the existing
  proxy-provider behavior and warning.
- **Sources:** every refresh spec carries a `ProviderSource` (`Proxy` or
  `Rule`) in addition to its name. Structured logs and tests report the source,
  so colliding names are distinguishable. Results from one round are keyed by
  source and name.
- **Intervals:** unchanged from 0006. Only a positive interval schedules a
  refresh; values below 60 seconds are clamped to
  `MIN_PROVIDER_REFRESH_INTERVAL_SECS`. Timing and backoff are not otherwise
  changed.
- **Dispatch:** a proxy spec calls `refresh_provider_cache` and a rule spec
  calls `refresh_rule_provider_cache`. Both use the same bounded loader:
  HTTP(S) only, validated headers, redirects, 10-second timeouts, and an 8 MiB
  limit. Fetched bytes are compared with the cache; unchanged content is not
  rewritten, and changed content is written through a temporary file, synced,
  and atomically renamed with mode `0600`. A fetch or write failure keeps the
  last good cache and does not request a reload.
- **Coalescing:** a round fetches both classes together. Changes from one round
  produce at most one `ReloadNotifier` invocation, whether the changes come
  from one proxy provider, one rule provider, or both.
- **Applying changes:** the daemon maps the notification to the
  validate-then-apply path from 0007: it reloads and validates the
  configuration, then calls `RunningServer::reload`. The new snapshot is
  published only after the refreshed rule-provider caches are successfully
  parsed, expanded, and validated. New connections use the new snapshot;
  existing connections keep the snapshot they started with and are not dropped.
  `xudao-core` never re-execs or sends a signal.
- **Malformed content:** the refresher only fetches and stores bytes. If
  refreshed content is malformed, configuration validation fails, the reload is
  rejected, and the running process keeps the previous snapshot and routes.
  The cache file may already contain the new bytes; a later valid reload (or a
  changed cache) applies it.
- **Lifecycle:** after a successful reload, the refresh task is rebuilt from
  the new configuration with the same `ReloadNotifier`, matching 0007. The task
  is cancelled on shutdown.

File providers, rule-provider `proxy` fetch routing, per-provider hot swaps,
and provider health checks remain out of scope.

## Consequences

- Rotated HTTP rule subscriptions become active without operator action and
  without restarting the process.
- Rule-provider changes no longer interrupt existing TCP connections or UDP
  flows because 0007 applies the new snapshot in process.
- A successful refresh that cannot be validated (for example, malformed YAML or
  an invalid CIDR) does not disturb the running configuration. The failure is
  logged with the reload error; the old snapshot and its routes stay live.
- Proxy and rule providers with the same name can be scheduled together without
  ambiguity in logs or tests.
- The 60-second floor and unchanged-content detection bound request and reload
  frequency.
- One changed provider still reloads the whole configuration; there is no
  per-provider swap.
- File providers are never refreshed automatically and must still be updated by
  an operator or a configuration reload.
- The scheduler does not retain rule behavior or format, so it cannot validate
  fetched rule syntax itself; validation remains part of configuration reload.

## Alternatives

- **A separate rule-provider scheduler:** rejected. Both classes need the same
  bounded loader, interval floor, atomic update, coalescing, and reload
  callback; one scheduler carrying a source kind avoids duplicated failure and
  lifecycle logic.
- **Keep rule providers unscheduled:** rejected. Their `interval` field would
  remain inert and operators would still need a restart or manual SIGHUP to
  pick up rotated rule subscriptions.
- **Validate fetched rule content inside the refresher:** rejected for this
  change. Parsing requires the behavior and format metadata that
  `RuleProviderCache` intentionally does not expose, and configuration reload
  already performs parse, expansion, and target validation. Coupling the
  refresher to the rule grammar would duplicate that logic.
- **Send a signal or re-exec on change:** rejected. 0007 makes an in-process
  snapshot swap available, and the core crate should not own process signals or
  re-exec policy.
- **Reload after every round:** rejected. Only changed content requests a
  reload, and a round's changes are coalesced into one notification.
- **Refresh file providers:** rejected. They have no remote source and are local
  operator-owned inputs; fetching does not apply.
- **Honor the rule-provider `proxy` field:** deferred. Routing provider fetches
  through proxy groups adds dependency and health-state coupling; the field is
  currently warned as ignored, matching proxy providers.
