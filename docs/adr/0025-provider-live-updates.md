# 0025. Live updates for individual providers

- Status: accepted
- Date: 2026-12-10
- Related decisions: [0003](0003-compiled-rule-sets.md), [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md), [0009](0009-scheduled-rule-provider-refresh.md), [0013](0013-file-provider-refresh.md), [0014](0014-proxy-provider-health.md), [0020](0020-provider-fetch-routing.md)

## Context

The scheduler validated HTTP payloads, replaced a cache and requested a second
load of the configuration file. A failure or an intervening edit during that
second load could leave the cache ahead of the running generation. A file
change could also activate unrelated edits. Dashboards need the result of
refreshing a specific proxy or rule provider, including providers without a
schedule.

## Decision

Address each provider by namespace and name. Manual PUT and scheduled refresh
use the same bounded worker and the same transaction. Fetch through the active
snapshot using the selector policy in ADR 0020, or read the configured local
file. Use the normal provider parser, group expansion, rule validation and
engine construction. Retain enough information about configured RULE-SET uses
to replace classical expansions in order, including uses with zero entries.
Use the active definitions and compiled data for peer providers.

Serialize commit with generation reload. Check the source generation and file
observations before publication. Stage the kernel plan when it changes. Commit
the validated HTTP cache by atomic replacement before publishing the prepared
routing snapshot. Local provider files belong to the operator. Retire stale
health work, reconcile group selection and health membership, and keep existing
listeners and pinned flows. A complete configuration reload replaces the
schedule. A provider update preserves the due times of its peers.

Return 204 after a successful operation, including unchanged content. Reject
unknown names in their requested namespace and return a stable, redacted error
for failed updates. The controller applies its configured bearer secret before
submitting work.

## Consequences

A single provider must validate against its active peers. Changes requiring a
coordinated edit to several inputs can use a complete configuration reload.
HTTP caches survive process restart. Validation protects the live snapshot
when an operator supplies an invalid file. Starting a new process reads the
operator-owned file again. A provider update rebuilds DNS policy and upstream
dialers against the new routes. Both generations use the same fake-IP allocator
when the pool and lifetimes match. This preserves valid client answers and
flush reservations, including changes made during preparation. A full
configuration reload starts a new allocator. [Flush semantics](0023-fake-ip-cache-flush.md)
