# 0047. Include one mihomo YAML file in native TOML

- Status: accepted
- Date: 2026-12-12
- Related: [0007](0007-zero-downtime-reload.md),
  [0025](0025-provider-live-updates.md),
  [0035](0035-managed-mihomo-geo-data.md),
  [0037](0037-deferred-http-providers.md),
  [0042](0042-controller-and-inbound-access.md),
  [0043](0043-offline-config-check.md)
- Implementation: [load.rs](../../crates/xudao-config/src/load.rs),
  [native.rs](../../crates/xudao-config/src/native.rs),
  [mihomo.rs](../../crates/xudao-config/src/mihomo.rs)

## Context

Native TOML is canonical and mihomo YAML is a compatibility frontend. Operators
with a mihomo profile want xudao-specific TOML settings without rewriting it.
One native file composes one local mihomo YAML file with explicit TOML values.
Composition stays predictable for scalars, lists, and named tables and keeps
atomic reload, provider replay, and private-file access.

## Decision

Native TOML version 1 accepts an optional top-level `include` key.

```toml
version = 1
include = "mihomo.yaml"
```

It names one local `.yaml` or `.yml` file. It accepts no list, glob, URL, or
second file. The included file is mihomo YAML and cannot include another file.
Resolve a relative path against the outer TOML parent. Open an absolute path
through the active private opener for private and embedded loads. Public loads
use the normal bounded reader. The existing data directory still governs
provider caches, file providers, and geo databases.

Include is path-only. `parse_native(text)` has no file context and rejects a
config that declares `include` with a stable error. Read the included file with
the same bounds as a standalone configuration and the supplied
`PrivateFileOpener`. Missing files, wrong extensions, size limits, and open
failures fail before validation or publication.

Compose before provider work and shared validation. Explicit presence comes
from the TOML document, so explicit `false`, zero, empty strings, and empty
lists survive. Explicit TOML values always win.

- `general`, `profile`, `api`, `dns`, `tun`, `ebpf`, and `sniffer` merge field
  by field. `dns.hosts` merges by host name.
- Named `inbounds`, `outbounds`, `proxy-groups`, and `rule-providers` replace a
  same-named entry as one unit and keep other included entries.
- Declared `rules` replace the included list entirely, including an empty
  array. An absent `rules` key keeps the included rules.

After composition, run shared validation, controller and inbound access checks,
and keep YAML diagnostics and stable codes. Provider selection, cold bootstrap,
and geo discovery use the composed configuration and the outer data directory.

A full reload reads both files as one snapshot. Provider-only updates replay
the accepted composed inputs through `ProviderConfigSource` and
`prepare_provider_update`, so unrelated edits wait for a full reload. Standalone
TOML and YAML loads keep their current behavior.

## Consequences

One native file can adopt a mihomo profile and layer explicit TOML settings.
Operators ship and reload the pair together. A missing or invalid include fails
before listeners, routes, or eBPF state change.

Composition needs presence-aware TOML parsing. Named unit replacement keeps
entries self-contained. Coverage belongs in compatibility tests and focused
loader tests for precedence, `parse_native` rejection, reload, and provider
replay.

## Alternatives

- **Deep merge every table.** Partial outbounds and groups would hide missing
  required fields. Unit replacement keeps each entry valid on its own.
- **Offline YAML-to-TOML conversion.** Conversion drops source paths and
  diagnostics and adds a build step for every profile update.
- **Multiple, glob, or remote includes.** These widen the trust boundary,
  complicate reload ordering, and need recursion limits.
- **List merging for `rules`.** Appending changes first-match order. Whole-list
  replacement keeps order explicit.
