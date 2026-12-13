# 0056: Defer failed managed geo downloads at cold startup

- Status: accepted
- Date: 2026-12-13
- Related: [0035](0035-managed-mihomo-geo-data.md), [0037](0037-deferred-http-providers.md), [0043](0043-offline-config-check.md), [0047](0047-mihomo-dropin.md), [0053](0053-linux-interface-pin.md)

## Context

A cold Linux CLI `run` of a file-backed mihomo profile fetched missing
`geoip.dat`/`geosite.dat` directly before starting listeners. When the origin
was reachable only through the proxy, that attempt aborted the service even
though local or cached data covered most rules. HTTP providers already deferred
transient failures ([0037](0037-deferred-http-providers.md)). Managed geo data
did not, while strict and offline checks kept failing closed
([0043](0043-offline-config-check.md)).

## Decision

Apply this only to the Linux CLI `run` cold path in
[main.rs](../../crates/xudao/src/main.rs) for file-backed mihomo profiles,
including a mihomo YAML that native TOML includes
([0047](0047-mihomo-dropin.md)). Prefer readable local files and matching cache
entries. Android, string, and embedded loaders are unchanged.

**Cold acquisition.** In
[managed_geo.rs](../../crates/xudao-config/src/managed_geo.rs), bound each
missing database's direct attempt independently to five seconds. Defer that
database rather than failing the run on a typed transient availability failure,
meaning a transport or network error, a timeout, a failed HTTP status, or a
transient TCP/TLS transport or handshake failure. Only a cold `run` treats a
network failure this way. TLS certificate verification is still required and
its failure is fatal. Warn once per deferred database with its name and a
sanitized reason code, never the URL, credentials, headers, or body.

Invalid URLs, unreadable operator paths, malformed bodies, unknown geo codes,
cache I/O errors, redirect-policy violations, and request validation errors
remain validation failures. The verified-HTTPS and bound policies from
[0035](0035-managed-mihomo-geo-data.md) are unchanged. Ordinary direct
downloads, scheduled refresh, and `check`, including `--strict` and `--offline`,
keep their current behavior.

**Routing while pending.** A top-level rule that depends on a pending database,
directly or through `AND`, `OR`, or `NOT`, matches no flow, so it cannot invert
through `NOT`. Other rules, including `GEOIP,LAN`/`GEOIP,PRIVATE`, and the
normal fallback still apply. A dependent DNS geosite pattern is omitted,
leaving the remaining `nameserver-policy`, `fake-ip-filter`, and resolver
behavior. An explicit `DOMAIN`/`DOMAIN-SUFFIX` rule for the origin before the
fallback keeps the intended route until data arrives.

**Retry after startup.** Once listening,
[geo_refresh.rs](../../crates/xudao-core/src/geo_refresh.rs) retries each
pending database independently and immediately. The origin host name or literal
IP plus TCP port against the active mode's rule set selects the outbound and
groups, and that choice is kept across redirect hops. Never use an arbitrary
proxy or bypass `REJECT`. `DIRECT` uses the system resolver with live sockets,
as in [0053](0053-linux-interface-pin.md). Retry with capped backoff until
recovered even when `geo-auto-update` is false or the interval is zero. Validate
and publish through the existing serialized transaction in
[engine.rs](../../crates/xudao-core/src/engine.rs), restoring DNS and rules for
new flows while preserving established flows, last-good data, and provider
updates. Shutdown cancels retries cleanly. This is automatic, with no user setting.

## Consequences

A cold `run` can start with degraded routing instead of failing. Traffic that
would have matched a suspended rule can reach a later fallback, so add an
explicit origin rule to keep a different route. Misconfiguration still fails
closed, and check, offline, SIGHUP, and scheduled behavior is unchanged. The
[geo download](../../crates/xudao-proxy/src/http_download.rs) transport retains
its bounds and redirect handling.
