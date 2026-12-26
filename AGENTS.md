# AGENTS.md

Operating manual for AI coding agents working on **xudao**. Keep this file
short: project facts and non-negotiable rules only. Plans, commands, and design
details live under `docs/`.

> **Status: early development.** The userspace proxy pipeline and the Linux
> hybrid TPROXY/TUN datapath are implemented. The native Compose Android client
> and unrooted `VpnService` path are implemented. Production eBPF, rooted
> Android, device qualification, and broader protocol support remain in
> progress. See `README.md` for the current feature list.

## Project

xudao is a high-performance transparent proxy for Linux and Android, written in
Rust.

- Behavior, configuration, and API reference: mihomo (Clash.Meta).
- Performance reference: dae-class kernel fast path on Linux.
- Platforms: Linux and Android. Android must work without root through
  `VpnService`; rooted Android uses eBPF for performance.
- Correctness before speed: when the fast path cannot decide confidently, punt
  to userspace; never silently misroute.

### Locked decisions

| Topic          | Decision                                                                                                                        |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| License        | GPL-3.0-only; see `LICENSE` and `docs/licensing.md`                                                                             |
| Config         | Native TOML is canonical; a mihomo-compatible YAML frontend maps into the same model                                            |
| Linux kernel   | Linux 6.18+; lower versions are unsupported. Use modern networking features such as netkit, `bpf_redirect_peer`, and `bpf_loop` |
| Android        | Low `minSdk`; no kernel gate for `VpnService`; newer APIs are runtime-guarded                                                   |
| Rooted Android | eBPF is the primary datapath via a minimal root helper; TPROXY is the fallback                                                  |
| Language       | English canonical; `README.zh-CN.md` and `docs/i18n/` are translations                                                          |

## Non-negotiable rules

1. **Language and commits.** Commits, code identifiers, comments, issues, and
   English docs are English. Use Conventional Commits, imperative subject, one
   logical change per commit. Commit at coherent, tested checkpoints; do not leave
   a large change uncommitted. Add a body when motivation, tradeoffs, compatibility,
   or validation are not obvious. Every commit must end with an `Assisted-by:`
   trailer naming the AI model used for the change, separated from the body by
   one blank line, for example `Assisted-by: DeepSeek V4.1 Flash 1017`. Use the
   exact model identifier reported by the runtime. Preserve or update the
   trailer when amending, squashing, or rewriting history. Chinese only in
   `README.zh-CN.md`, `docs/i18n/zh-CN/`, and Android `values-zh-rCN/`.
2. **Quality gates.** `cargo fmt`, `cargo clippy -D warnings`, and relevant tests
   must pass. Datapath changes need a network-namespace e2e test.
3. **Unsafe.** `#![forbid(unsafe_code)]` except `xudao-ebpf`, `xudao-datapath`,
   `xudao-netstack`, and `xudao-android`. Every block needs a `// SAFETY:`
   comment. No unwinding across FFI/JNI; wrap callbacks in `catch_unwind`.
4. **Errors.** No `unwrap()`/`expect()` on runtime paths. Untrusted input must not
   panic. Libraries use `thiserror`; binaries use `anyhow`; errors include context
   without secrets.
5. **Hot path.** No allocation, contended locks, blocking I/O, `/proc` scans,
   formatted logging, DNS, or rule-provider I/O per packet or byte. Use bounded
   queues and explicit limits. Measure before optimizing.
6. **Boundaries.** `xudao-proxy` must not depend on `xudao-datapath`; the datapath
   must not depend on protocol implementations. Preserve the original destination.
   Unsupported fast-path rules punt to userspace.
7. **eBPF.** `aya` + CO-RE, BTF required, compiled object embedded in the binary.
   Never load an untrusted object. Version map ABIs, update rules atomically, and
   clean up TC filters, routes, and TUN devices on all exits. Build a compatible
   variant for Android GKI 6.1 and fall back to TPROXY when eBPF is unavailable.
8. **Android.** The main app never assumes root. Kotlin owns the `VpnService`
   lifecycle and TUN fd; Rust must not close descriptors it does not own.
   `protect()` every outbound socket. Rooted eBPF goes through a separate root
   helper. Native libraries must be 16 KB page compatible.
9. **Config.** Native TOML is canonical; the mihomo YAML frontend maps to the same
   model. Validate before applying; reload atomically; an invalid reload keeps the
   old config. Unknown keys warn; security-sensitive keys fail closed. Bound file
   size, nesting depth, and alias expansion.
10. **Docs.** User-facing changes update English docs and the `zh-CN` translation,
    or explicitly mark it pending. Use stable error codes plus English messages.
11. **Agent workflow.** The main agent only decomposes work, dispatches it, and
    reviews the result; it does not edit files itself. All development actions —
    code, tests, docs, configuration — are performed by subagents, each in its
    own `git worktree` (for example `.worktrees/<task>`, Git-ignored) on a
    dedicated branch. Give every subagent a disjoint write scope and the full
    context it needs; never run two subagents in the same worktree. The main
    agent validates each diff (format, lint, tests, docs) before accepting and
    merging it, then removes the worktree and branch.

## Team startup

For team restoration, new development or resumed work, the root agent first
reads the [team guide](docs/team/README.md) and its three linked records.
Answer ordinary questions and status requests without dispatching work.
Subagents never start another team.

## Where to look

- `docs/architecture.md` — platform/kernel policy, datapath, Android, roadmap.
- `docs/engineering.md` — commands, engineering rules, tests, benchmarks.
- `docs/config.md` — TOML schema and mihomo YAML compatibility.
- `docs/i18n.md` — translation workflow.
- `docs/licensing.md` — GPL-3.0 and third-party policy.
- `docs/adr/` — architecture decisions.

## Agent checklist

- **Every task:** the main agent decomposes, dispatches, and reviews; subagents
  perform all edits in separate worktrees (rule 11).
- **Before:** read this file, `docs/architecture.md`, and relevant ADRs; verify
  that planned crates actually exist; write an ADR first for cross-cutting work.
- **During:** keep changes focused, add tests with the code, respect platform gates.
- **After:** run focused checks then the broader suite; update docs; report what
  ran and what did not; use an English Conventional Commits message ending with
  the `Assisted-by:` model trailer.
