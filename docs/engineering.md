# Engineering

Status: draft. Some commands and targets here are still plans; `AGENTS.md`
contains the rules that must not change.

## 1. Toolchain and repository

- The workspace baseline is Rust edition 2024 and Rust 1.88 for libraries and
  the lean `xudao --no-default-features` graph. The `msrv` CI job checks that
  lean graph on Rust 1.88.0. General CI and packaging use the nightly pinned in
  `.github/actions/rust-nightly/action.yml`, currently `nightly-2026-12-10`.
  Clippy reads the workspace minimum from `Cargo.toml`.
- The default `xudao` daemon graph enables eBPF and needs Rust 1.98+ for `aya`
  0.16. A developer build without the embedded object still falls back at
  runtime.
- The opt-in `ssh` feature requires Rust 1.89 because of russh. The `ssh` CI job
  checks the enabled graph and runs the SSH tests on Rust 1.89.0.
- The eBPF object build requires nightly Cargo and rustc with matching
  `rust-src` and `bpf-linker`.
- Commit `Cargo.lock`; this is an application.
- Keep generated code, binaries, secrets, and large geo databases out of Git.

## 2. Commands

Run the workspace checks from the repository root.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench --workspace --all-targets --no-run
cargo xtask compat --suite mihomo
cargo deny check
cargo audit
```

`cargo xtask bench` runs `cargo bench --workspace` for the criterion
microbenchmarks under `crates/xudao-rules/benches/`,
`crates/xudao-config/benches/`, and `crates/xudao-proxy/benches/`. They cover
rule matching, fast-path compilation, native and mihomo configuration parsing,
and the relay primitives. Setup is deterministic and the benchmarks need no
network, root, or kernel features. `cargo xtask bench --no-run` compiles the
benchmark targets without executing them. CI runs
`cargo bench --workspace --all-targets --no-run` to widen the compile check to
integration tests and every benchmark target.

`cargo deny check` reads `deny.toml` and checks advisories, licenses, bans, and
sources; `cargo audit` is the complementary RustSec scan. Both fetch the
advisory database on a cold cache and therefore need network access. They run
as the separate `deny` and `audit` CI jobs.

`cargo xtask compat --suite mihomo` loads each scenario's `config.yaml` through
`xudao-config` and checks its normalized behavior. The fixtures include HTTP
provider caches and a small GeoSite database. The core reload test uses the
companion `reload-invalid.yaml` to check snapshot rejection. The corpus runs
offline and unprivileged. CI runs it in the `compat` job and the reload test
in the workspace suite.

Do not run `--all-features` blindly: platform-specific and eBPF features are not
compatible with every target. Use the CI feature matrix.

Build and verify the generic Linux object before building the daemon. Use
`--gki` for the separate Android GKI 6.1 object.

```sh
cargo xtask ebpf build         # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify        # checks all three ELF section tables
cargo xtask ebpf build --gki   # target/ebpf/xudao-ebpf-gki.o
cargo xtask ebpf verify --gki
cargo build --release -p xudao # default features include eBPF
cargo build --release -p xudao --no-default-features  # lean, no aya
```

- The object build requires a nightly cargo/rustc with a matching `rust-src`
  component, plus `bpf-linker`. `rustup` is not required: the xtask selects
  `cargo`/`rustc` from `PATH`, `CARGO`, or `RUSTC`, and `bpf-linker` from
  `CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER`, `PATH`, or `~/.cargo/bin`.
  `crates/xudao-ebpf/build-ebpf.sh` is the equivalent script for the generic
  object and also honors `BPF_LINKER`.
- The generic build takes three passes. The first two build the UDP and TCP
  socket ELFs separately. The final pass embeds them in the classifier as
  `xudao_udp_elf` and `xudao_tcp_elf`. `cargo xtask ebpf verify` checks all
  three ELFs for the expected programs, maps, BTF bounds and ABI versions,
  including the local TCP `socket` program in the outer object.
  `verify --gki` expects only the LAN classifier and rejects the local TCP and
  nested UDP/TCP sections.
- A legacy four-map ABI 3 object still works for classification. Generic
  verification requires the nested ELFs. Rebuild the object and then the daemon
  for UDP or TCP socket support. [Object layout](../crates/xudao-ebpf/README.md#ebpf-object)
- The build uses `bpfel-unknown-none`, `-Z build-std=core`, `panic=abort`,
  `opt-level=3`, LTO, and one codegen unit. `xtask` sets `RUSTFLAGS` to
  `-C debuginfo=2 -C link-arg=--btf`. The output is a relocatable object with
  `.BTF`, `.BTF.ext`, `.maps`, and the `classifier` section.
- The object is not committed. `xudao-datapath/build.rs` embeds
  `XUDAO_EBPF_OBJECT` when set, otherwise `target/ebpf/xudao-ebpf.o`. A missing
  conventional object produces a zero-length fallback so developer builds still
  link; an explicitly configured missing path fails the build. The default
  `xudao` daemon enables eBPF; `--no-default-features` drops `aya` and the
  loader.
- The embedded object is the only eBPF bytecode ever loaded. Do not load objects
  from runtime paths.

Embed the GKI object into a separate target directory when checking the host-side
loader/ABI closure without replacing the generic object or daemon:

```sh
XUDAO_EBPF_OBJECT=target/ebpf/xudao-ebpf-gki.o cargo build --locked -p xudao --target-dir target/gki
sh packaging/common/verify-ebpf-object.sh embedded target/ebpf/xudao-ebpf-gki.o target/gki/debug/xudao
```

Build the Android TCP/UDP/DNS forwarder with `cargo ndk --platform 34` and
`--features jni`. Check 16 KB `PT_LOAD` alignment for each ABI before bundling
the libraries into the Kotlin `:vpn` release AAR. JVM tests cover the service
lifecycle. CI exercises the debug APK on an API 34 x86_64 emulator. Physical
devices and 16 KB page loading still need separate validation.
[Service AAR](android-service.md#bundle-the-native-libraries) · [Native build and verification](android-native.md#build-and-verify)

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

- `cargo-deny` enforces licenses, advisories, bans, and sources through
  `deny.toml`.
- `cargo-audit` is a second advisory check in CI. It fails on vulnerabilities
  and reports unmaintained crates as warnings.
- The `deny.toml` allowlist covers GPL-3.0-only, the permissive licenses listed
  in `docs/licensing.md`, and the permissive CDLA data license used by
  `webpki-roots`. AGPL, SSPL, Commons Clause, GPL-2.0-only, and unknown or
  missing licenses are rejected.
- Internal workspace dependencies are versionless path dependencies, which
  cargo-deny reports as wildcard warnings. External wildcard requirements are
  also reported as warnings.
- Avoid OpenSSL; use `rustls` with `aws-lc-rs` or `ring`.
- License policy is in `docs/licensing.md`; GPL-3.0-only project, no AGPL.
- Feature flags are additive and must not silently change wire behavior.
- New dependencies need a one-line justification in the PR.

## 10. eBPF

- `aya` + CO-RE; no kernel headers at runtime.
- BTF is required for Linux eBPF. Log unavailable paths and apply the
  [configured fallback policy](config.md#41-ebpf-fast-path).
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

The Linux TC ingress classifier uses experimental ABI 3. Both inner
LPM tries use 16-byte rule values with an operand for the conditional IPv4
TCP fallback.
The loader checks ELF version metadata, BTF map shapes and inner templates
before attaching. The single publication word selects a slot by parity. An
entry tag and a second state read protect against slot reuse. Check stats
index 16 for TC requests, 17 for proxy
eligibility punts and 18 for generation mismatches. The nft `ebpf_udp4` chain
reports committed deliveries and guard fallthroughs separately.

During reload, prepare both maps, close new DIRECT admissions, suspend TC,
wait for old nft readers with a Linux global `membarrier`, then publish the
userspace snapshot and enable the candidate generation. Use the current plan
to validate delayed DIRECT marks. Keep existing conntrack marks and the UDP
request consumer reachable through the transition. The transport fallback
also reserves netfilter ingress and prerouting to protect the tuple checked
at admission. [ADR 0012](adr/0012-ebpf-proxied-redirect.md) · [ADR 0027](adr/0027-ebpf-port-rules.md)

Only `ebpf.udp_socket` loads `xudao_udp_elf`. The `XUDAO_UDP_SOCKS` sockmap
has its own ABI version in `xudao_udp_abi`. Reserve nftables and
policy routing before attaching TCX ingress on `lo`. Keep both the link and
sockets alive across rule reloads. [ADR 0048](adr/0048-ebpf-udp-socket.md)

Only `ebpf.tcp_socket` loads `xudao_tcp_elf`, independent of the UDP ELF, and
attaches its own TCX ingress program to `lo`. nftables checks the full
`TCP_LABELS` signature before skipping REDIRECT. `ct mark 0x40` is diagnostic.
For exact skb mark `0x41`, TCX assigns an ordinary SYN only if
`bpf_skc_lookup_tcp` finds no socket. Prerouting TPROXY handles wildcard
listener collisions, other misses and established segments.
The Android GKI object is unchanged and remains classifier-only. Rebuild the
generic object with `cargo xtask ebpf build` and check both nested ELFs with
`cargo xtask ebpf verify`. [ADR 0049](adr/0049-ebpf-tcp-socket.md)

## 11. Android and JNI

- Keep the JNI surface tiny: start, stop, update config, stats, event callbacks.
- Kotlin owns the `VpnService` lifecycle and the TUN fd; Rust must not close a
  descriptor it does not own.
- Every outbound socket is protected before use.
- The unrooted `VpnService` has no extra kernel version requirement. The
  separate rooted Android design uses a minimal root helper, a GKI 6.1 eBPF
  baseline and a TPROXY fallback. The main app never assumes root.
- Require Android 14 (API 34) or later. Both `:app` and `:vpn` use `minSdk = 34`
  and `compileSdk = 36`. The app uses `targetSdk = 36`. Guard APIs introduced
  after API 34 with `Build.VERSION.SDK_INT`. [ADR 0077](adr/0077-android-14-minimum.md)
- Build JNI libraries with NDK r27+ and `cargo ndk --platform 34` for `arm64-v8a`,
  `armeabi-v7a` and `x86_64`. Keep 16 KB page compatibility.
  [Native build](android-native.md#build-and-verify)
- Keep the foreground service notification and wake-lock policy honest.

## 12. Testing

- **Unit:** rule matching, config validation, address parsing, buffers.
- **Benchmarks:** criterion microbenchmarks in `crates/xudao-rules/benches/`,
  `crates/xudao-config/benches/`, and `crates/xudao-proxy/benches/` cover rule
  matching, fast-path compilation, configuration parsing, and relay buffering.
  Run `cargo xtask bench` (or `--no-run` to compile only). They are
  deterministic, need no network or root, and CI compiles them on every run.
  Section 14 covers the separate network-namespace datapath benchmark.
- **Property tests:** rule-compiler equivalence, DNS cache TTL, framing.
- **Integration:** protocol peers over in-memory duplex streams.
- The trusted Linux E2E suite runs in the reusable
  `.github/workflows/netns.yml` workflow. It runs weekly on the default branch,
  after nightly merges, and by manual dispatch; pull requests never reach the
  self-hosted runner. To reproduce it, use a trusted checkout on a dedicated
  runner meeting the [CI requirements](#13-ci-matrix). Run these commands as an
  ordinary user from the repository root.

  ```sh
  cargo xtask ebpf build
  cargo xtask ebpf verify
  cargo xtask ebpf build --gki
  cargo xtask ebpf verify --gki
  cargo build --locked -p xudao --target-dir target
  sh packaging/common/verify-ebpf-object.sh embedded target/ebpf/xudao-ebpf.o target/debug/xudao
  cargo test --locked -p xudao-core --features ebpf --test process_uid
  python3 tests/netns/run_ci.py
  ```

  The helper checks for an available TUN and dual-stack `UDP_SEGMENT` and
  `UDP_GRO` support in a private namespace. It builds the ignored tests with
  `cargo test --no-run`, checks their names and runs them serially with
  `XUDAO_NETNS_E2E=1` and `XUDAO_BIN` pointing at the verified daemon. Before
  building, it verifies that every `#[ignore]` fixture in the curated netns
  test sources is listed in `TESTS`; `--check-manifest` runs that guard alone.
  User namespaces cover hybrid TCP/UDP and DNS, standalone TPROXY DNS,
  live SIGHUP reload and `capture_health_netns`
  (loss of nftables rules, policy rules or defaults, failure exit and cleanup
  that preserves foreign entries). The `netns_process`, `netns_ebpf` and
  `ebpf_netns` targets use `sudo -n` in private namespaces. The UID fixture
  checks local attribution and forwarded traffic without a local socket.
  The separate `process_uid` tests cover unprivileged SOCKS clients.

  The helper also builds the ignored `xudao-ebpf` library harness with the
  explicit `kernel-test` feature and `--lib`
  (`cargo test --locked -p xudao-ebpf --features kernel-test --lib --no-run`)
  after the generic and GKI objects exist. These are library unit tests, not
  `--test` integration binaries, so the runner is selected by `profile.test`
  and the `xudao_ebpf` target name rather than `kind == ["test"]`. It verifies
  the compiled `--ignored --list` names and runs each module-qualified name
  with `sudo -n unshare`. A zero-match exact run fails.

  Both embedded classifiers run the same coverage. The focused test checks the
  disabled and no-generation paths, DIRECT IPv4 and IPv6 rules, the conditional
  IPv4 TCP fallback, PROXY_UDP4 delivery, pre-existing skb marks, DNS and QUIC
  punts, exact IPv6 rules and stale-generation mismatches. Every case must
  return `TC_ACT_OK`, leave the expected skb mark, and increment only its
  expected counter. The arbitrary-frame test mutates each parseable focused
  sample 64 times and recomputes the expected DIRECT or punt counter with the
  userspace parser. This is a regression gate for structured frames, not
  coverage-guided fuzzing or Android GKI 6.1 device validation.

  The eBPF suite covers the `ebpf_netns` lifecycle, IPv4/IPv6 DIRECT, forwarded
  IPv4 UDP delivery through the guarded TUN route, TCP/DNS/QUIC punts,
  delayed marks across slot reuse, missing delivery prerequisites, and
  cleanup of owned state.
  The `ebpf_port_rules_netns` test in the same Cargo target also requires
  the benchmark tools and kernel NFQUEUE support. It runs hybrid and ABI 3
  on the same topology and holds a marked SYN across reload.
  [Transport rule validation](ebpf-port-rules.md#differential-test) · [Linux 6.18.y guest qualification](linux-618.md)

  The local-output service boundary has a dedicated profile:

  ```sh
  sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
  ```

  It runs the daemon as UID/GID 65534 with exactly `CAP_BPF`, `CAP_NET_ADMIN`,
  `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE` (`0x8000003400`), `NoNewPrivileges`, no
  file capabilities, and an 8 MiB memlock limit. Root-only netns runs do not
  cover this profile. Under these caps, a load or verifier rejection is bounded
  `ebpf.load.verifier` (4 KiB tail), not `ebpf.unavailable.cap`; only a
  permission failure with no verifier log maps to the latter. Do not add
  capabilities, raise memlock, or weaken the unit.

  The trusted netns job runs the `no-plan`, `combined` and `gso`
  [UDP socket profiles](../tests/netns/ebpf_udp_socket.py).
  For a standalone run, use Python 3.12+ with `os.setns` and `os.CLONE_NEWNET`,
  a TCX-aware `bpftool` and an absolute path to the trusted Linux daemon built
  above. The kernel needs TCX, `bpf_sk_assign`, veth and nftables TPROXY and FIB
  support. Have `nft_compat` and `xt_bpf` available before the combined run.

  ```sh
  sudo -n python3 -B tests/netns/ebpf_udp_socket.py --run --bin /absolute/path/to/xudao
  sudo -n python3 -B tests/netns/ebpf_udp_socket.py --run --profile combined --bin /absolute/path/to/xudao
  ```

  The default `no-plan` profile checks dual-stack assignment, TPROXY delivery
  of TCX misses and forwarded UDP, reply tuples, reload, required startup
  failure and cleanup. It tests hybrid fallback when TUN is already available.
  `combined` tests local TCP DIRECT alongside UDP delivery and checks that
  losing the owned TCX link causes a nonzero exit. Both use an empty LAN list.

  The [TCP socket fixture](../tests/netns/ebpf_tcp_socket.py) also needs
  conntrack labels and `bpf_skc_lookup_tcp`. `no-plan` requires a TUN for UDP.
  `combined` uses UDP sockets and local TCP DIRECT without a TUN.

  ```sh
  sudo -n python3 -B tests/netns/ebpf_tcp_socket.py --run --bin /absolute/path/to/xudao
  sudo -n python3 -B tests/netns/ebpf_tcp_socket.py --run --profile combined --bin /absolute/path/to/xudao
  ```

  Both profiles passed in isolated IPv4/IPv6 namespaces on Linux 7.3.8.
  They distinguish TCX assignment, TPROXY SYN fallback and established
  delivery from OUTPUT REDIRECT, and check peer and tuple metadata, reload,
  independent fallback, required rollback and cleanup. `combined` also tests
  TCX link loss. [Functional results](adr/0049-ebpf-tcp-socket.md#verification)

- Linux host tests cover Android descriptor ownership, cancellable I/O, UDP/DNS
  dispatch, and pre-bind socket approval and revocation. Explicitly run the
  `tun_netns`, `udp_netns`, `tcp_netns`, and `forwarder` ignored fixtures for
  real Linux TUN coverage, including mixed TCP/UDP and DNS on one interface.
  Kotlin JVM tests cover per-app routing and service lifecycle. Forwarding through a real
  Android VPN requires device instrumentation. [Service tests](android-service.md#build-and-validation) · [Native tests](android-native.md#build-and-verify)
- The rootless isolated exec fixtures need no network access or sudo. They
  build a debug `xudao` and run as an ordinary user. Prerequisites are
  util-linux, iproute2, unprivileged user namespaces, network and mount
  namespaces, Python 3.12+ and `/dev/net/tun`.

  ```sh
  cargo build -p xudao
  python3 -B tests/netns/isolated_exec.py
  python3 -B tests/netns/named_exec.py
  python3 -B tests/netns/isolated_policy.py
  ```

  The named fixture checks create, join, list, delete, shared loopback and
  supervisor loss. The policy fixture checks constrained selection, no probes,
  cooldowns and limits.
  [Linux isolation architecture](architecture.md#6-datapath-backends)

- **Compatibility:** the self-contained mihomo configuration corpus in
  `tests/compat/mihomo/` runs through `crates/xudao-config/tests/mihomo_corpus.rs`
  with semantic assertions and no network, root, or eBPF requirements:
  `cargo xtask compat --suite mihomo`. Run `tests/interop/run-mihomo.sh` for
  live wire coverage, including all four VMess/VLESS/Trojan gRPC configurations
  and Trojan clean close. Mihomo implements HTTP/2 PUT only as a client.
  `crates/xudao-proxy/src/http2/tests.rs` exercises PUT in process. The
  separate Go peer checks VLESS and VMess PUT on the wire.

### Opt-in Linux tests

Use the verified build above on a trusted [namespace runner](#13-ci-matrix)
with Python 3.12+. All peers run in disposable network namespaces. The trusted
`tests/netns/run_ci.py` job includes admission, interface pinning and UDP GSO.
Run them individually as shown below. The capacity checks, the two Rust tests
below and [HTTP/3](#http3-and-udp-pressure) are separate.

```sh
sudo -n python3 -B tests/netns/linux_admission.py --run --bin "$PWD/target/debug/xudao"
sudo -n unshare -n -- python3 -B tests/netns/linux_interface_pin.py --run --bin "$PWD/target/debug/xudao"
sudo -n python3 -B tests/netns/ebpf_udp_socket.py --run --profile gso --bin "$PWD/target/debug/xudao"
sudo -n python3 -B tests/netns/linux_capacity.py --run --bin "$PWD/target/debug/xudao" \
  --profile both --clients 128 --burst 16 --seconds 12
```

- [Admission](../tests/netns/linux_admission.py) shares two TCP slots across
  mixed, forwarded and private listeners. It checks deadlines, DNS and API
  access at capacity, reload, slot reuse and the `RLIMIT_NOFILE` cap.
- [Interface pinning](../tests/netns/linux_interface_pin.py) checks TCP, UDP
  and DNS across two uplinks, link loss and live pin changes. Hybrid cases
  skip when `/dev/net/tun` is unavailable.
- The [GSO profile](../tests/netns/ebpf_udp_socket.py) requires a TUN. It sends
  pairs of 1200-byte `UDP_SEGMENT` payloads to UDP/443 with `block_quic = false`
  and client `UDP_GRO` off and on. It checks IPv4/IPv6 DIRECT and SOCKS5
  datagram boundaries and reply tuples through TPROXY fallback in socket mode
  and through the hybrid TUN.
- [Capacity](../tests/netns/linux_capacity.py) holds TCP streams across a
  SOCKS5-to-DIRECT reload. The command shows the defaults. `--profile` accepts
  `socket`, `hybrid` (requires a TUN) or `both`. Use `--clients` 4–2048 with
  `--allow-large` above 256, `--burst` 1–32 and `--seconds` at least 2 per
  profile, up to 3600 seconds total. The runner needs a soft `RLIMIT_NOFILE`
  of at least `2 × clients + 64`. Each profile emits JSON with path counters,
  connect and echo timings, RSS, sampled descriptors and recovery after close.

Run each ignored Rust test in its own process. The first limits descriptors
for that process. The second needs a private network namespace and nftables.

```sh
cargo test --locked -p xudao-proxy --lib \
  --config 'target."cfg(unix)".runner = "prlimit --nofile=64:64 --"' \
  -- --ignored --exact inbound::tests::descriptor_exhaustion_backs_off_and_recovers_the_queued_client
cargo test --locked -p xudao-datapath --lib \
  --config 'target."cfg(unix)".runner = "sudo -n unshare -n -- env XUDAO_TCP_SOCKET_NETNS=1"' \
  -- --ignored --exact tproxy::socket::tests::netns_tcp_admission_is_shared_across_delivery_paths
```

The Linux 7.3.8 run recorded in `ed65da9` passed the six checks above,
workspace Clippy, the workspace tests and the lean CLI build. Both default
TCP capacity profiles held 128 active clients across reload and recovered to
zero tracked flows.

Local TCP capacity runs used the release build at `f424002`, before
[ADR 0054](adr/0054-linux-udp-memory.md), with 1,024 and 2,048 concurrent
clients. At 2,048 clients, the `socket` and `hybrid` profiles each ran for
about 365 seconds, handled 2,096 connections including replacements at reload
and completed 737,280 steady-state echoes with no timeouts. Three seconds after
close, open file descriptor counts matched idle values (23 for `socket`, 16 for
`hybrid`). RSS stayed above idle on both paths. These results cover TCP
continuity under this load. Dedicated-host comparisons remain pending.

#### HTTP/3 and UDP pressure

These optional checks use the same trusted daemon and namespace runner.
[HTTP/3](../tests/netns/http3.py) requires an available TUN and `curl` with
`HTTP3` in `curl --version`. Build the private origin as an ordinary user.
Replace the example `XUDAO_HTTP3_PEER` with the absolute path of the test
executable Cargo prints. The fixture verifies new IPv4/IPv6 HTTP/3 requests
over DIRECT and SOCKS5 before and after restarting each capture backend. The
cold `url-test` group `AUTO` must recover from a silent first SOCKS5 member
within one curl request. A separate `AFFINITY` group checks that UDP/443 uses
the first SOCKS5 member while both its probe and the second member's Hysteria2
handshake are pending. The same commands cover every case.

```sh
cargo test --locked -p xudao-proxy --test netns_http3 --no-run
sudo -n env XUDAO_HTTP3_PEER=/absolute/path/to/netns_http3-HASH \
  python3 -B tests/netns/http3.py --run --bin "$PWD/target/debug/xudao"
```

[UDP pressure](../tests/netns/linux_udp_capacity.py) stalls selected SOCKS5
handshakes across reload, checks [queue counters](config.md#58-control-api-compatibility)
and verifies numbered echoes, original endpoints and recovery after drain.
The first command fills per-flow slots. The second targets the 32 MiB ingress
budget, which requires at least 128 clients and 1,200-byte payloads.

```sh
sudo -n python3 -B tests/netns/linux_udp_capacity.py --run --bin "$PWD/target/debug/xudao" \
  --profile both --clients 64 --payload-size 1200
sudo -n python3 -B tests/netns/linux_udp_capacity.py --run --bin "$PWD/target/debug/xudao" \
  --profile both --clients 128 --payload-size 1200
```

Use `--profile socket`, `hybrid` (needs TUN) or `both`, `--payload-size` 64 or
1200 and `--clients` 1–4096. Above 256 clients add `--allow-large`. The runner
needs a soft `RLIMIT_NOFILE` of at least `2 × clients + 192`. Both commands
require `udpQueues` in `/connections`. Add `--baseline` only for a reference
build without that object. Each profile emits JSON separating echoes from
deliberately unanswered traffic. The [paired release
measurements](adr/0054-linux-udp-memory.md#pending-measurements) remain pending.

#### Host-side GKI closure

The trusted netns job also builds `cargo xtask ebpf build --gki`, embeds
`target/ebpf/xudao-ebpf-gki.o` into `target/gki/debug/xudao` with
`XUDAO_EBPF_OBJECT`, verifies the exact bytes with
`packaging/common/verify-ebpf-object.sh embedded`, and runs the existing
transport-rule fixture against that daemon:

```sh
sudo -n python3 -B tests/netns/ebpf_port_rules.py --run --bin "$PWD/target/gki/debug/xudao"
```

This proves the classifier-only GKI object loads, attaches, applies DIRECT and
PUNT transport rules, reloads and cleans up on the Linux runner. It is a
host-side loader/ABI/fixture closure only; it does not validate Android GKI 6.1,
SELinux, netd, or the root helper.

### Independent HTTP/2 PUT reference peer

`tests/interop/run-h2-go-peer.sh` builds `tests/interop/h2-go-peer`, a
hand-written Go stdlib `net/http` HTTP/2 server, and runs
`crates/xudao-proxy/tests/h2_go_peer.rs`. The fixture is deliberately
independent: it is not xray, v2ray, mihomo, or another upstream proxy, and it
does not cover mihomo's gRPC transport, which stays with `run-mihomo.sh`. It
checks the wire this client emits for the PUT transport: TLS ALPN `h2`,
`:method PUT`, the configured `:authority` and `:path`, the Go user agent and
identity encoding, the exact plaintext VLESS request header, an authenticated
VMess request header, first-write-before-response ordering, bidirectional
relay, and client half-close followed by a closed response. The peer writes a
line-oriented report that the Rust test asserts against. Both sides stay on
loopback; the fixture binds `127.0.0.1:0` so it uses a bounded ephemeral port.
The test skips unless the script sets `XUDAO_H2_GO_PEER=1`, keeping default
`cargo test` hermetic. No genuine xray/v2ray H2 inbound was available, so this
is an independent fixture, not an upstream-product cross-check.

- **Fuzzing:** YAML/TOML, DNS, SOCKS5, SS, VMess, VLESS, Trojan, transport framing,
  and the netstack packet path.
- **Allocation guard:** assert zero allocations after warm-up on the hot path.

## 13. CI matrix

`.github/workflows/nightly.yml` is the Release workflow for pushes to `master`.
For nightly channels it calls `.github/workflows/ci.yml` and
`.github/workflows/netns.yml` through `workflow_call`; packaging runs in
parallel, but publishing waits for both reusable workflows to succeed. A
`release: vX.Y.Z` tip matching the workspace version skips those reusable
checks, so stable publishing never depends on the self-hosted netns runner.
Independent workflows such as Android and Linux cross-builds may also run on a
`master` push, but Release neither waits for them nor is blocked by them.
Non-`master` pushes, tags, pull requests and manual CI dispatch still run
`.github/workflows/ci.yml` directly.

- `check` (GitHub-hosted): `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and
  `cargo bench --workspace --all-targets --no-run`.
  On pushes and pull requests it also runs `bash -n packaging/arch/PKGBUILD`,
  `sh packaging/arch/build-arch.test.sh` and
  `sh packaging/common/verify-ebpf-object.test.sh`. The staging test uses
  stand-ins for Cargo and `makepkg`. These checks need neither root nor Linux 6.18.
- `msrv`: checks the Rust 1.88.0 baseline with the committed lockfile for the
  workspace crates and the lean CLI. The default `xudao` daemon graph needs Rust
  1.98+ because of `aya`.
- The `ssh` job checks workspace targets with `xudao/ssh` and `xudao-android/ssh`
  on Rust 1.89.0. It tests SSH configuration, pinned loopback forwarding, and
  the dashboard type names for SSH and TUIC.
- `compat`: the separate `compat` job runs
  `cargo xtask compat --suite mihomo` on the committed corpus; reference-peer
  interop remains outside the default CI matrix.
- `protocol-interop`: the independent `.github/workflows/protocol-interop.yml`
  workflow runs on a GitHub-hosted runner by schedule or manual dispatch only.
  It verifies the pinned mihomo `v1.19.34` release asset with SHA256
  `223fab877e5795ce780ba39902e5f0b1113c1256ae244a7160f1165e017e9ccc`, then
  runs the existing focused VMess, VLESS and Trojan TCP, TLS, WebSocket and
  gRPC cases. Each case must exit zero and report a libtest summary of exactly
  one passed test with the expected name. A zero-match or ignored libtest run
  fails the workflow even though libtest itself exits zero. Logs and version
  metadata are uploaded even when a case fails.
  A failure only fails this workflow and never gates nightly or stable
  publishing. There is no same-name zh-CN engineering document, so the Chinese
  translation of this workflow status is pending.
- `deny`: `cargo deny check` using `deny.toml` (advisories, licenses, bans,
  sources). It needs network access for the advisory database.
- `audit`: `cargo audit`; vulnerabilities fail the job, unmaintained-crate
  warnings are reported without failing.
- `ebpf` (GitHub-hosted, nightly): installs `rust-src` and `bpf-linker`, then
  runs `cargo xtask ebpf build`/`verify` and the `--gki` variants.
- `netns` is a reusable and scheduled workflow, not a pull-request job. It runs
  weekly on the default branch (`schedule`), on manual `workflow_dispatch`, and
  after each nightly merge through Release. Manual CI dispatch can still opt in
  with the declared `workflow_call`/`workflow_dispatch` input `netns`. The
  caller job is `if: inputs.netns`, and the netns job itself refuses any ref
  other than `refs/heads/master`; pull requests, tag pushes and feature-branch
  dispatches therefore never reach the self-hosted runner. Restrict the runner
  group to trusted branches and callers as well: a workflow condition cannot
  protect a runner exposed to fork pull requests.
  The job writes a `Linux netns verification` step summary with the commit,
  result, run URL and log artifact name, and uploads
  `netns-verification-log-<run>-<attempt>` for 14 days. The artifact also carries
  `netns-ebpf-gki.log` from the GKI transport-rule run. Failure blocks nightly
  publishing because `publish` needs both `ci` and `netns`; skipped nightly-only
  gates are allowed for stable releases. If the `xudao-netns` runner is offline,
  nightly artifacts wait for it, while stable releases continue. The job also
  builds the GKI object, embeds it in a separate `target/gki` daemon, verifies
  the embedded bytes, and runs the transport-rule fixture against that daemon.
  This host-side closure does not establish Android GKI 6.1 device behavior,
  SELinux, netd, or the root helper.
  The `xudao-netns` self-hosted Linux x64 runner needs a
  non-root account with passwordless sudo, Linux 6.18+ with BTF, IPv6, TUN, TCX,
  `bpf_sk_assign`, dual-stack `UDP_SEGMENT` and `UDP_GRO`, unprivileged user
  namespaces, nftables with TPROXY and NFQUEUE, and preloaded `nft_compat`
  and `xt_bpf`. Provide at least three available CPUs, iproute2, TCX-aware
  `bpftool`, `ethtool`, Python 3.12+ with `os.setns` and `os.CLONE_NEWNET`
  on the namespace `PATH`, util-linux,
  `sysctl`, `timeout` and a local `nobody` account. UID 65534 must be able to
  execute the built daemon for the service profile. Missing prerequisites or
  ignored tests fail the job.
  The same job runs the ignored `xudao-ebpf` `kernel-test` library unit tests
  through `run_ci.py` under `sudo -n unshare`. Those are library unit tests,
  not `--test` binaries, and cover both embedded classifiers. They check the
  focused rule, mark and counter matrix plus 64 mutations of each parseable
  focused sample. This is a regression gate for structured frames, not
  coverage-guided fuzzing or Android GKI 6.1 device validation.
  The unprivileged `check` job runs
  `python3 tests/netns/run_ci.py --check-manifest`; the guard compares the
  curated sources in `SOURCES` with the `#[ignore]` fixtures in `TESTS` and
  discovers conventional `netns_*.rs` files in `xudao-core` and `*_netns.rs`
  in `xudao-datapath`, so a new fixture cannot silently miss `TESTS` without
  flagging unrelated ignored tests. It also parses
  `crates/xudao-ebpf/src/test_run.rs`, requires `lib.rs` to declare the
  `test_run` module, and compares its module-qualified ignored tests with
  `LIB_TESTS`. That check needs no compilation and no privileges.
  The zh-CN translation of the Arch, namespace CI and GKI host-closure updates
  is pending.
- `linux-cross` (`.github/workflows/linux-cross.yml`, GitHub-hosted): builds the
  lean `xudao --no-default-features` release binary for
  `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` on Rust 1.88.0
  with the committed lockfile. It installs `gcc-aarch64-linux-gnu` or
  `musl-tools`, checks that the lean graph has no `aya` or `xudao-ebpf`,
  verifies the `AArch64` or `X86-64` ELF machine type, and requires the musl
  binary to have no `PT_INTERP` segment or `DT_NEEDED` entry. The lean graph
  excludes the default `ebpf` feature, so these binaries do not embed an eBPF
  object and are not release-package inputs. The workflow has no
  `workflow_call` trigger and is not part of Release, so it does not gate
  nightly or stable publishing. It runs on relevant pushes and pull requests,
  or by manual dispatch. The zh-CN translation of this cross-build matrix entry
  is pending.
- The [Android workflow](android-app.md#continuous-integration) builds all three
  JNI libraries, runs the Kotlin/JVM tests and verifies the debug APK's minimum
  and target SDKs, signature, packaged libraries and 16 KB ELF and ZIP alignment.
  Smoke and instrumentation tests run only on the API 34 x86_64 emulator.
  The instrumentation script grants `ACTIVATE_VPN` and `START_FOREGROUND` to
  the test target. Broader Android coverage and nightly fuzzing remain planned.
  Simplified Chinese translation of the Android build and CI guidance is pending.
- Performance: criterion microbenchmarks are compile-checked in CI. The
  independent `.github/workflows/ebpf-benchmark.yml` workflow runs a fixed ABI 3
  benchmark profile weekly and by manual dispatch on the trusted `xudao-netns`
  runner. It has no pull-request trigger, refuses any ref other than
  `refs/heads/master`, and is neither a `workflow_call` target nor a dependency
  of the Release workflow's `publish` job, so it never gates nightly or stable
  artifacts. Each run builds and verifies the generic eBPF object and a release
  binary with that object embedded, then uploads the newline-delimited JSON
  samples, stderr log and environment metadata for 30 days. Benchmark errors,
  including an exit-77 skip, fail the workflow instead of reporting success.
  These runs are measurement-only evidence for the dedicated-host repeat and
  the 5% regression decision; the fixed-host throughput gate and full
  forwarding CPU measurements remain pending. Regressions above 5% need
  justification.
  The zh-CN translation of this CI matrix update is pending.

## 14. Performance methodology

Record hardware, kernel, config, MTU, and tool versions. Measure:

- direct forwarding throughput and CPU per Gbps;
- proxied TCP/UDP throughput;
- connection setup rate and p99 latency;
- idle RSS and memory per 10k connections;
- syscall and allocation behavior on the hot path.

Microbenchmarks run through criterion with `cargo xtask bench`; record the CPU,
toolchain, and filter alongside any numbers. They measure userspace components
only and are not a substitute for a datapath throughput run.

Measurement tools include `iperf3`, `h2load`/`wrk`, Criterion, `perf`, and
flamegraphs. The project has the following performance targets.

- direct forwarding within 5% of plain kernel routing at line rate on 10 Gbps, with
  no userspace packets;
- proxied AEAD throughput at least 5 Gbps per modern x86 core;
- idle RSS under 64 MiB excluding geo databases;
- no regression above 5% without an explicit note.

`tests/netns/ebpf_bench.py` compares hybrid TPROXY/TUN and ABI 3 eBPF on the
same namespace topology. It can also run an ABI 1 or ABI 2 reference binary. Use
`python3 tests/netns/ebpf_bench.py --smoke` to check the harness locally.
The privileged `--run` mode records packet rates, loss, latency, daemon CPU
time, and path counters. The benchmark report documents the six-iteration
historical ABI 2 comparison. The ABI 3 performance gate remains open pending
forwarding CPU measurements and dedicated-host repeats. [Historical comparison](ebpf-benchmarks.md) · [ABI 3 measurements](ebpf-port-rules.md#benchmark)

## 15. Security and privileges

- Threat model: untrusted network input, malicious configuration, local users on
  the control API.
- Prefer capabilities over root: `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW` only
  where needed; `CAP_SYS_ADMIN` requires an ADR.
- Drop unnecessary privileges after setup when possible.
- Use a dedicated routing table or network namespace; restore state on exit.
- Validate all config before applying kernel state.
- The API binds to loopback by default. Outside loopback, a missing, empty or
  whitespace-only secret triggers the `[api-secret-blank]` configuration warning.
  Preserve the bind address and credentials. [ADR 0042](adr/0042-controller-and-inbound-access.md)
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
