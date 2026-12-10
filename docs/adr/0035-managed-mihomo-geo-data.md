# 0035: Managed mihomo geo databases

- Status: accepted
- Date: 2026-12-11
- Related: [0007](0007-zero-downtime-reload.md), [0017](0017-bounded-geosite-regex.md), [0025](0025-provider-live-updates.md)
- Implementation: [acquisition policy](../../crates/xudao-config/src/managed_geo.rs), [daemon refresh](../../crates/xudao-core/src/geo_refresh.rs)

## Context

File-backed mihomo profiles can name V2Ray database sources and an update
interval. Routing and DNS must validate against the same candidate database
generation before the daemon accepts an update.

## Decision

Keep explicit paths and discovered local files operator-owned. For file-backed
mihomo profiles with `geodata-mode: true` and `geodata-loader: standard`, the
Linux CLI may bootstrap each required database from its configured `geox-url`
independently of `geo-auto-update`. Offline Linux file loaders may consume an
accepted matching-source cache read-only. String and private embedded loads
use local inputs. The daemon supplies the direct, bounded HTTP(S) transport
with verified TLS and a redirect policy that permits release asset origins.

Use a single file with separately bounded entries and freshness metadata for
each database. Hold an advisory writer lock and use a fixed staging name in a
private cache directory. The candidate passes routing, DNS, and engine
validation before one rename publishes the pair. Previously opened data
remains readable through its file descriptor across the rename.

Startup, `check`, and SIGHUP validate and reuse matching-source cache entries
regardless of age. A source change requires fetching from the new origin on a
full load. Only the running daemon refreshes overdue data when `geo-auto-update`
is enabled with a positive interval. It uses the running configuration and its
provider data under the existing generation transaction. A refresh can adopt a
same-source cache written by a concurrent CLI invocation after validating it
against the active rules. Failed preparation or publication keeps the last
accepted cache and engine generation.

## Consequences

Publishing a new bundle adds a staging step and requires a writable cache
directory. The packaged layout stages in `/var/lib/xudao`, and custom layouts
stage under the selected data directory outside `/etc`. Missing directories
are created during staging through anchored, symlink-safe opens. A profile
can supply either database locally and use automatic acquisition for the other.
