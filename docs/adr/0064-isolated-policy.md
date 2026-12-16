# 0064: Path policies for isolated Linux flows

- Status: accepted
- Date: 2026-12-16
- Related: [0047](0047-mihomo-dropin.md), [0055](0055-udp-group-routing.md),
  [0057](0057-url-test-udp-443.md), [0061](0061-linux-domain-routing.md),
  [0062](0062-linux-isolated-exec.md), [0063](0063-named-linux-netns.md)

## Context

A pinned proxy gives an isolated command one exit. Some applications can use
several trusted exits within a region or budget. Linux P1 limits the choice to
those exits before using real traffic to learn which path works best.

## Decision

`xudao exec` and `xudao netns create` opt in with `--policy NAME`, mutually
exclusive with `--proxy`. P1 applies only to isolated flows. Ordinary `--proxy`,
daemon routing, Android and mihomo YAML behavior stay unchanged. General LAN
policy remains out of scope.

### Configuration

Define `[policy.NAME]` in native TOML, optionally over an unchanged mihomo YAML
profile. Here `Japan` is a node and `Auto` is a group containing `Tokyo`.

```toml
version = 1
include = "mihomo.yaml"

[policy.work]
allowed_paths = ["Japan", "Auto"]
objective = "lowest-latency"
required_region = "JP"
max_cost = 5
regions = { Japan = "JP", Tokyo = "JP" }
costs = { Japan = 3, Tokyo = 1 }
allow_direct = false
```

Validate the composed configuration before launch. Match routing names
case-insensitively, including keys in the metadata maps. `allowed_paths` must
be a nonempty list of configured node or group names. `allow_direct` defaults
to `false`. Reject `true` and unknown objectives.

The optional `required_region` and `max_cost` constrain actual proxy leaves.
The `regions` and `costs` inline maps use leaf names. Region codes must be two
ASCII letters. Costs and limits must be nonnegative `u32` values in relative
units chosen by the user. These labels neither verify location nor measure
actual charges.

### Freeze eligibility at launch

Resolve the allowlist once from the offline snapshot. Expand explicitly allowed
`url-test`, `fallback` and `load-balance` groups in configured order as candidate
lists only. Follow each `select` as in pinned `exec`, using its saved choice
when enabled or its default or first member when unset. Bound traversal depth
and total expansion. Deduplicate leaves in first-seen order.

Reject an invalid snapshot, a missing member, a stale selection, a cycle or a
limit violation. Reject `DIRECT` and `REJECT` even through aliases. Every leaf
must support isolated TCP and UDP and have a dialable literal IP and nonzero
port. Never resolve a proxy hostname or refresh the snapshot during its lifetime.

Before ranking, exclude leaves outside the required region or over the cost
limit. Missing metadata makes a leaf ineligible whenever a constraint or
`lowest-cost` needs it. Refuse to start with no eligible leaves.

### Choose once per new flow

Choose one eligible leaf for each new TCP or UDP flow, including DNS. Preserve
the original destination. Never duplicate traffic, replay payloads, migrate a
flow or fall back to a direct connection. A failure ends the affected flow and
briefly excludes that leaf from subsequent choices for the same target prefix
and transport. Refuse a new flow if all eligible leaves are cooling down.

Keep bounded, expiring observations in memory only, private to each environment.
Key them by leaf, original target prefix (IPv4 `/24` or IPv6 `/48`) and
transport. Maintain separate exponentially weighted moving averages (EWMAs)
for successful TCP proxy setup time and UDP time from first send to first reply.
Send no active test requests.

- `lowest-latency` (default) gives unobserved leaves real new flows to learn
  their timings, then prefers the lowest EWMA.
- `availability` takes the first available leaf in configured order.
- `lowest-cost` prefers the smallest declared cost.

## Consequences

Proxy negotiation and server processing can affect these timings. Neither
measures network RTT. Targets sharing a prefix can behave differently, and
sparse traffic slows learning. Each eligible proxy may see real destinations
and DNS traffic, including while the policy learns. Users must trust every
eligible exit.
