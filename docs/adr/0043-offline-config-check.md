# 0043. Offline and strict configuration checks

- Status: accepted
- Related decisions: [0034](0034-cli-profile-persistence.md), [0035](0035-managed-mihomo-geo-data.md), [0037](0037-deferred-http-providers.md), [0042](0042-controller-and-inbound-access.md)

## Context

A package candidate needs to validate the service's configuration without
contacting subscription servers or changing the installed daemon's data. An
imported mihomo profile can also load successfully while relying on settings
that xudao ignores. A log filter can hide those warnings.

## Decision

Give `check` two independent flags. Keep the normal file parsers, data directory
resolution, profile restoration, provider expansion and engine validation.

- `--offline` permits HTTP definitions and validates their existing caches.
  Refuse a miss before either direct or routed download and before deferral.
  Android's policy continues to reject remote definitions even with a cache.
  Read local geo files and matching-source managed entries. Fail when required
  data is unavailable, including GeoSite data used only by DNS. Never start a
  transport, stage downloads, publish caches or start the profile writer.
- `--strict` rejects any warning collected in `LoadedConfig.warnings` before
  publication. Report the warnings on stderr independently of tracing filters.
  This includes parser, provider, selector snapshot and validation warnings.
  Later tracing events, such as obsolete selections or fake-IP restoration
  problems, remain diagnostics. Online preparation can still fetch and stage
  data. Combine both flags for a read-only import check.
- Warn once for nonzero top-level mihomo `routing-mark` and for
  `dns.respect-rules: true`. Keep the parsed fields and existing runtime
  behavior. Under [ADR 0042](0042-controller-and-inbound-access.md),
  `[api-secret-blank]` is a configuration warning. `[mihomo-inbound-access]`
  remains fatal in every mode. Diagnostics for missing data identify the input
  without printing URLs, headers or contents.

## Consequences

A cold install may need to supply files or deliberately seed caches with a
trusted online load first. A changed geo source needs a matching database.
A successful offline check cannot establish freshness, connectivity, write
permissions or the ability to start listeners and capture traffic. Ordinary
`check`, startup and reload retain their acquisition and publication policies.
See the [Arch upgrade procedure](../packaging-linux.md#install-upgrade-roll-back-and-remove).
