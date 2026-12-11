# 0038. eBPF enabled by default on Linux distributions

- Status: accepted
- Date: 2026-12-12
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md), [0010](0010-ebpf-fast-path.md), [0012](0012-ebpf-proxied-redirect.md), [0027](0027-ebpf-port-rules.md)

## Context

eBPF was opt-in at two layers: the `ebpf` cargo feature was non-default, and
`ebpf.enable` defaulted to false in both configuration frontends. That kept
lean, library, and Android builds safe but made the Linux fast path easy to
miss. The Linux daemon distribution should ship eBPF support and a verified
embedded object, and configuration should be eligible unless explicitly opted
out. Safety comes from an explicit ingress list, not a hidden enable toggle.
Android remains separate and is never implicitly opted in.

The classifier ABI, plan eligibility, reload protocol, and fallback behavior
are unchanged; see ADRs 0010, 0012, and 0027. This ADR changes the default
posture and the packaging contract only.

## Decision

### Build and packaging

- The Linux daemon build enables the `ebpf` feature by default and embeds the
  object produced by the documented release steps: `cargo xtask ebpf build`,
  `cargo xtask ebpf verify`, then `cargo build --locked --release -p xudao`.
  Verification checks the object and its `.BTF` section; this decision does not
  require a separate pinned or checksummed workflow.
- A developer build that omits the object still compiles and falls back at
  runtime. Production packages use the verified release binary and must not
  ship an object-less build as if eBPF were included.
- Reusable libraries and all Android builds do not opt in unconditionally. The
  `xudao` CLI `--no-default-features` build remains lean, without `aya`, the
  loader, or an embedded object; it retains the workspace Rust 1.88 baseline.
  The default daemon graph needs the `aya` toolchain (Rust 1.98+), and the
  `ssh` graph needs Rust 1.89+.
- Neither build nor runtime edits host configuration or attaches outside the
  explicit interfaces below.

### Configuration defaults

- On Linux, both the canonical TOML and the mihomo YAML frontend default
  `ebpf.enable` to true and `ebpf.require` to false. Android normalization still
  rejects an enabled eBPF topology.
- A known, explicit, validated LAN ingress list is still required for
  attachment. There is no interface auto-detection. `lo`, the configured TUN
  device, WAN ingress, and local output are not candidates. Enabling eBPF does
  not change sniffing/fake-IP, routing, or forwarding on its own.
- Resolution:
  - Omitted or empty `interfaces` with `require = false`: stay enabled but
    unattached. Keep normal TPROXY/TUN capture, install no TC or nftables eBPF
    state, do not probe for interfaces, and do not emit noisy errors.
  - `require = true` with enabled but no list: reject the configuration before
    activation at startup or reload.
  - Explicit `enable = false`: opt out. A supplied list is inert and keeps the
    existing warning.
  - Omitted `enable` with a supplied list: attempt attachment automatically.
  - Unsupported compiled plans or host capabilities with `require = false`:
    stable fallback to TPROXY/TUN with the existing stable codes at normal
    severity. `require = true` enforces the existing startup and reload
    failures.

### Observability and semantics

- "Eligible" means the build supports eBPF and the configuration enables it.
  "Attached" means the loader validated the object, installed kernel state, and
  attached to the interface. Status, logs, and the API must not report attached
  for merely eligible. Per-interface attach failures are observable and fall
  back or fail according to `require`.
- Reload topology is unchanged: `[ebpf]` changes still require a restart, while
  compiled rule maps reload through the existing publication protocol.

## Consequences

- Linux packages get the fast path by default when operators list interfaces;
  an empty optional list remains a safe normal-capture configuration.
- Release steps must build and verify the object before the release binary. The
  process needs no additional pinned or checksummed object workflow beyond the
  existing verification.
- Migration: interface lists previously supplied while eBPF was disabled were
  inert and warned. Under the new default they become eligible and may attach.
  Operators relying on inert lists must set `enable = false` explicitly.
  Release notes and user docs call this out.
- Lean, library, and Android builds are unchanged; default-feature disabling
  remains supported for size- or platform-restricted builds.
- eBPF still does not promise universal attachment. Unsupported plans or hosts
  punt to userspace as before.

## Alternatives

- Keep double opt-in (feature plus configuration): rejected by the product
  decision; too easy to miss.
- Auto-detect LAN interfaces: rejected; attachment requires explicit consent
  and must not create surprising kernel state.
- Default-enable in libraries or Android: rejected; violates the lean and
  platform boundaries.
- Require a list with the new default and fail otherwise: rejected; safe normal
  capture is preferable when eBPF is optional.
- Fail at runtime when the object is absent: rejected for lean and developer
  builds; packaging selects the verified release binary.
