# Engineering

Status: draft. Commands and targets here are plans until the workspace is
bootstrapped. `AGENTS.md` contains the rules that must not change.

## 1. Toolchain and repository

- Rust edition 2024.
- Pin the stable toolchain in `rust-toolchain.toml`.
- The eBPF crate may use a separate pinned nightly toolchain and is excluded from
  MSRV checks.
- Commit `Cargo.lock`; this is an application.
- Keep generated code, binaries, secrets, and large geo databases out of Git.

## 2. Commands

Until the workspace exists, use `cargo build`. The target workflow:

```sh
cargo xtask fmt --check
cargo xtask lint
cargo xtask test
cargo xtask test-e2e --backend tproxy
cargo xtask bench --baseline
cargo xtask ebpf build --release
cargo xtask android build --release
cargo xtask compat --suite mihomo
cargo deny check
cargo audit
```

Raw equivalents:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
cargo test --doc --workspace
```

Do not run `--all-features` blindly: platform-specific and eBPF features are not
compatible with every target. Use the CI feature matrix.

eBPF build (toolchain may be nightly):

```sh
cargo xtask ebpf build --release
```

Android build:

```sh
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o android/app/src/main/jniLibs build -p xudao-android --release
./gradlew :app:assembleRelease
```

Verify 16 KB page alignment with the NDK's `llvm-readelf -l`.

## 3. Rust and `unsafe`

- `#![forbid(unsafe_code)]` in every crate except `xudao-ebpf`,
  `xudao-datapath`, `xudao-netstack`, and `xudao-android`.
- Every `unsafe` block needs a `// SAFETY:` comment explaining the invariant.
- No unwinding across FFI/JNI; wrap callbacks in `catch_unwind`.
- Prefer `rustix`, `socket2`, and `nix` over raw libc.
- lwIP is vendored C: keep bindings in `xudao-netstack`, minimize the exposed
  surface, and document ownership for every pointer and buffer.

## 4. Hot path

The per-packet/per-byte path must not:

- allocate after warm-up;
- take a contended lock;
- perform blocking I/O;
- scan `/proc`;
- format log messages;
- perform DNS or rule-provider I/O.

Use preallocated buffer pools, `bytes`/`BytesMut`, `splice` for relay where
appropriate, `SO_REUSEPORT` for listeners, and `ArcSwap` or generation-tagged
snapshots for configuration. Measure before optimizing.

## 5. Async, blocking work, and backpressure

- Tokio multi-thread runtime by default.
- `io_uring` may be added for Linux behind a feature flag; Android uses epoll.
- Never hold a lock across `.await`.
- Use bounded channels and explicit connection/session limits.
- Apply timeouts to every network operation.
- Blocking work runs in `spawn_blocking` or a dedicated thread.
- lwIP runs on its own thread with bounded queues and no Tokio executor inside.
- Support graceful shutdown and cancellation-safe futures.

## 6. Errors and panics

- `thiserror` in libraries, `anyhow` in binaries.
- No `unwrap()`/`expect()` on runtime paths. `expect()` is allowed only for proven
  invariants with a useful message.
- Untrusted input must never cause a panic; parsers return contextual errors and
  are fuzzed.
- User-visible failures use stable error codes plus English messages.

## 7. Configuration and secrets

- Treat configuration as immutable after validation.
- Reload builds a new snapshot and swaps atomically; existing connections keep the
  old snapshot.
- Invalid reload keeps the old config and reports the error.
- Secrets use `secrecy`/`zeroize`, are redacted from logs/API, and are never
  world-readable.
- Generated state files are created with restrictive permissions.
- Parsing is bounded: file size, nesting depth, alias expansion, regex size.

## 8. Observability

- Structured `tracing` logs with stable event names and typed fields.
- No per-packet logs; rate-limit or sample high-volume events.
- Prometheus metrics behind a feature: connections, bytes, errors, rule hits, DNS
  latency, datapath drops.
- `tokio-console` and `pprof` are debug features, not release defaults.

## 9. Dependencies and features

- `cargo-deny` enforces licenses and advisories.
- Avoid OpenSSL; use `rustls` with `aws-lc-rs` or `ring`.
- License policy is in `docs/licensing.md`; GPL-3.0-only project, no AGPL.
- Feature flags are additive and must not silently change wire behavior.
- New dependencies need a one-line justification in the PR.

## 10. eBPF

- `aya` + CO-RE; no kernel headers at runtime.
- BTF is required for the Linux fast path and CO-RE features; if unavailable,
  log clearly and fall back to TPROXY.
- Build separate profiles when necessary:
  - modern Linux: netkit/`bpf_redirect_peer` when the kernel has the relevant
    fixes;
  - Android GKI 6.1: packet-only/6.1-compatible program; no netkit.
- Embed compiled objects in the binary; never load an object from an untrusted
  path at runtime.
- Verifier constraints: bounded loops (`bpf_loop`), stack under 512 bytes, no
  floating point, explicit endianness.
- Version the map ABI. Use generation-tagged double buffering for rule updates;
  never expose a mixed rule set.
- Clean up TC filters, routes, rules, and TUN devices on exit, including
  `SIGTERM` and panic paths.
- Test load/attach and data-path behavior in a network namespace on real kernels;
  compile-only tests are insufficient.
- On rooted Android, the root helper loads eBPF; the app process does not.

## 11. Android and JNI

- Keep the JNI surface tiny: start, stop, update config, stats, event callbacks.
- Kotlin owns the `VpnService` lifecycle and the TUN fd; Rust must not close a
  descriptor it does not own.
- Every outbound socket is protected before use.
- Rooted mode is explicit and uses a root helper; the main app never assumes root.
- `minSdk` is low (24 provisional); guard newer APIs with
  `Build.VERSION.SDK_INT` instead of raising the floor.
- Build with NDK r27+, arm64-v8a primary; support armeabi-v7a and x86_64 where
  practical.
- Keep the foreground service notification and wake-lock policy honest.

## 12. Testing

- **Unit:** rule matching, config validation, address parsing, buffers.
- **Property tests:** rule-compiler equivalence, DNS cache TTL, framing.
- **Integration:** protocol peers over in-memory duplex streams.
- **E2E:** network namespaces with TUN/TPROXY/eBPF; direct, proxied, rejected, DNS,
  UDP, IPv6, reload.
- **Android:** instrumentation tests for VPN lifecycle, per-app routing, socket
  protection.
- **Compatibility:** mihomo config corpus and wire-level interop.
- **Fuzzing:** YAML/TOML, DNS, SOCKS5, SS, VMess, VLESS, Trojan, transport framing,
  and the netstack packet path.
- **Allocation guard:** assert zero allocations after warm-up on the hot path.

## 13. CI matrix

- Linux x86_64: fmt, clippy, unit tests, doctests, `cargo-deny`.
- Linux aarch64 and musl static cross-builds.
- Android: arm64-v8a, armeabi-v7a, x86_64 cross-build; Kotlin tests; emulator
  instrumentation.
- eBPF: build with the pinned toolchain; load/attach tests on privileged runners
  with the supported Linux kernel and with a GKI 6.1 VM/device where possible.
- Compatibility: parse a mihomo config corpus; run selected configs against
  reference peers in Docker.
- Fuzzing: nightly.
- Performance: nightly on a fixed machine; regressions above 5% need justification.

## 14. Performance methodology

Record hardware, kernel, config, MTU, and tool versions. Measure:

- direct forwarding throughput and CPU per Gbps;
- proxied TCP/UDP throughput;
- connection setup rate and p99 latency;
- idle RSS and memory per 10k connections;
- syscall and allocation behavior on the hot path.

Tools: `iperf3`, `h2load`/`wrk`, `criterion`, `perf`, flamegraphs. Initial targets
(to be refined after the harness exists):

- direct forwarding within 5% of plain kernel routing at line rate on 10 Gbps, with
  no userspace packets;
- proxied AEAD throughput at least 5 Gbps per modern x86 core;
- idle RSS under 64 MiB excluding geo databases;
- no regression above 5% without an explicit note.

## 15. Security and privileges

- Threat model: untrusted network input, malicious configuration, local users on
  the control API.
- Prefer capabilities over root: `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW` only
  where needed; `CAP_SYS_ADMIN` requires an ADR.
- Drop unnecessary privileges after setup when possible.
- Use a dedicated routing table or network namespace; restore state on exit.
- Validate all config before applying kernel state.
- API binds loopback by default and requires a secret off-loopback.
- No telemetry.
- Never build shell commands from untrusted input; pass args via `Command`.
- Bound regex size/complexity; avoid ReDoS in rules.
- Validate TLS by default; `allow_insecure` must be explicit.

## 16. Git, PRs, and ADRs

- English Conventional Commits: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`,
  `build`, `ci`, `chore`, `revert`.
- Scope is a crate or area: `proxy/vless`, `datapath/ebpf`, `dns`, `android`,
  `config`.
- Subject imperative, at most 72 characters, no trailing period.
- One logical change per commit; no mixed refactors.
- Commit at coherent, tested checkpoints; do not leave a large change uncommitted.
- Add a body when motivation, tradeoffs, migration, or validation are not obvious.
- PR description: problem, approach, test plan, risk/rollback; benchmarks for hot
  path changes; screenshots for Android UI.
- Cross-crate changes, new datapath backends, config schema breaks, and
  security-sensitive dependencies need an ADR in `docs/adr/`.

## 17. Definition of done

- [ ] unit/integration tests; e2e for datapath changes;
- [ ] English docs updated; `zh-CN` updated or marked pending;
- [ ] config schema, example config, compatibility tests updated if applicable;
- [ ] `cargo fmt`, `cargo clippy -D warnings`, relevant tests pass;
- [ ] Linux musl and Android cross-builds pass for affected crates;
- [ ] no AGPL dependency; `cargo deny` passes;
- [ ] hot-path changes include benchmark numbers;
- [ ] no secrets, no per-packet logging, no unbounded queues;
- [ ] English Conventional Commits message.
