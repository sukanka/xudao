# 0060: Dashboard proxy-group order

- Status: accepted
- Date: 2026-12-15

## Context

mihomo guarantees proxy-group declaration order in the synthetic `GLOBAL.all`
member list (`config/config.go`). `/group` returns an array without that
guarantee, though dashboards expect configured order anyway.

xudao stores groups, outbounds, and the runtime group table in `BTreeMap` and
serializes `serde_json::Map` without `preserve_order`, so groups return
alphabetically and the synthetic `GLOBAL` sorts into the middle.

## Decision

Retain declared order from native TOML and the mihomo YAML frontend for the
implicit `GLOBAL.all` member list, keeping the groups-before-nodes composition.

Additionally deliver stable declaration order in `/group` and for group entries
of `/proxies` as an xudao guarantee, not a dependency on map iteration. Only
groups follow declaration; node order is unchanged. Append the synthetic
`GLOBAL` last in group listings; an explicitly configured `GLOBAL` keeps its
declared position. Cover every group without special-casing names or kinds.
With no declaration order, such as programmatic construction, use a deterministic order.

## Automatic overrides

Ordering is presentation only and does not change the default route.
`PUT /proxies/{name}` still selects `select` groups normally and stores a
validated `fixed` JSON preference for `url-test` and `fallback`.
`DELETE /proxies/{name}` resets both to automatic. `now` reports the actual
route, not the preference. Health and UDP-capability fallback still choose the
actual member. A `url-test` group keeps a fixed preference while that member
is unhealthy; a `fallback` group clears the failed preference and resumes
automatic selection. Cooldown skips the automatic preference while its member
is unavailable. Changes apply to new flows, and `profile.store-selected`
persists valid explicit preferences; `load-balance` groups are not selectable.

## Consequences

Dashboards match mihomo ordering, and URLTest and Fallback become manually
overridable. The control API must stop relying on sorted maps for group
iteration and route `DELETE` through preflight. Ordering tests change; routing
and delay tests follow the override rules.

Implementations: [engine](../../crates/xudao-core/src/engine.rs) builds runtime
groups and overrides; [controller](../../crates/xudao-api/src/lib.rs) serves
`/group` and `/proxies`.
