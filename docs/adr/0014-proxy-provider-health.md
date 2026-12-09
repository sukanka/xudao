# 0014: Independent proxy-provider health checks

- Status: accepted
- Date: 2026-12-09
- Related: [0006](0006-scheduled-provider-refresh.md), [0007](0007-zero-downtime-reload.md), [0013](0013-file-provider-refresh.md)

## Context

Proxy providers load nodes independently of proxy groups. Their health settings
previously had an effect only when a group inherited them. A single node can
also participate in several groups with different probe requirements, while
both proxy-list endpoints expose one health history per outbound.

## Decision

An enabled provider owns the periodic health history of all its nodes. Both
proxy-list endpoints show that history. Provider and group schedules share the
same HTTP probe, dialer, and concurrency limit. Provider health follows the
validated snapshot lifecycle in ADR 0007, independently of subscription refresh.

A health-checked group without a URL still inherits unset fields from the first
enabled provider in `use`. Groups reuse provider results when the request
settings match and the provider checks at least as often as the group requests.
An eager group requires an eager provider for reuse. If the provider schedule
cannot satisfy the group, the group runs its own check for the node and uses
that result for routing. Group checks of nodes without an enabled provider
continue to use the shared outbound health history.

Lazy providers begin with an immediate round on first use, then poll at their
configured cadence. Use includes routing to a node, querying its health, and
using a health-checked group that shares the provider's results. Provider rounds
can refresh the URL-test selections of groups that share their results.

## Consequences

A provider can report node health without a group, and another group's distinct
URL or expected status cannot overwrite that provider's periodic health history.
Schedule limits bound startup work, with configuration validation rejecting
snapshots beyond the supported provider and node counts. A different group
probe policy can require a second result for the same outbound.
