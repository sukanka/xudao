# 0045. Dashboard proxy selection and mode switching

- Status: accepted
- Date: 2026-12-12

## Context

MetaCubeXD v1.280.1 at `yacd.askk.cc` sends `PUT /proxies/{name}` with a
`JSON.stringify` body labeled `text/plain;charset=UTF-8`. xudao returned `415`.
mihomo v1.19.34 decodes the JSON. `PATCH /configs` with `application/json`
could return an empty `500` because the [engine](../../crates/xudao-core/src/engine.rs)
blocked mode changes whenever `fast_path_plan` existed, even after optional
eBPF fallback.

## Decision

Apply [controller](../../crates/xudao-api/src/lib.rs) authentication before
reading either body. Limit body size and decode JSON even with `text/plain`
or no `Content-Type`. Return a stable `code` and a redacted English `message`
on errors. Keep `200 {}` for successful PUT and `204` for successful PATCH.

Route `global` traffic through `GLOBAL`. Preserve any configured group or
outbound of that name. Otherwise expose a runtime-only `Selector` named
`GLOBAL` with every other group and all outbounds, including `DIRECT` and
`REJECT`. Until an explicit choice applies, prefer the first group, then the
first proxy, then `DIRECT`. Apply normal [profile](0034-cli-profile-persistence.md)
and reload rules to explicit choices.

Serialize mode changes with [reload](0007-zero-downtime-reload.md) and
[provider publication](0025-provider-live-updates.md). Reapplying the current
mode succeeds without changes. If required eBPF cannot support the requested
mode or the switch cannot be made safely, return `409 Conflict` and leave
active routing unchanged. Before leaving `rule`, quiesce all active optional
[TC](0010-ebpf-fast-path.md) and [local TCP](0039-local-output-tcp-direct.md)
fast paths. Keep them inactive outside `rule`, including during rollback.
On return to `rule`, restore an eligible plan for the current rules where feasible.

## Consequences

Userspace fallback without attachments supports mode changes. New flows
follow the selected mode. Existing flows keep their routes. Preserving the
initial `GLOBAL` route avoids an unexpected direct bypass.
