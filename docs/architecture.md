# Architecture

Status: draft. Plans and version numbers in this document may change; decisions
that become hard constraints are promoted to `AGENTS.md` and recorded as ADRs.

## 1. Goals

xudao is a transparent proxy for Linux and Android with:

- mihomo-compatible configuration, API, and wire behavior for supported features;
- dae-class Linux performance: direct traffic bypasses userspace;
- no-root Android operation through `VpnService`;
- eBPF as the performance path on rooted Android;
- a native TOML configuration format alongside a mihomo YAML compatibility
  frontend.

Non-goals: Windows/macOS/iOS, a native desktop GUI, a Clash scripting runtime, and
telemetry.

## 2. Kernel and platform policy

### 2.1 Linux

Linux requires **6.18 or newer**; older kernels are unsupported and untested.

- Use modern networking features directly: netkit + `bpf_redirect_peer`,
  `bpf_loop`, `bpf_sk_assign`, BTF, ring buffers, and LPM tries. Linux 6.18
  includes the relevant redirect fixes.
- Features are still probed at runtime for distro/vendor variants; the Android
  GKI 6.1 eBPF profile is a separate target.
- Do not add compatibility code for Linux kernels below 6.18.
- eBPF requires BTF and a privileged loader. If eBPF cannot load, fall back to
  TPROXY, then TUN, and log the reason.
- Do not hard-code a kernel-version check when a feature probe is possible.

### 2.2 Android

- Unrooted devices use `VpnService`; this path has no kernel-version gate beyond
  what Android itself requires.
- Keep `minSdk` low (24 provisional) and guard newer APIs with
  `Build.VERSION.SDK_INT`. Do not raise `minSdk` merely to simplify code.
- Rooted devices use eBPF as the primary datapath. GKI 6.1 is the baseline for the
  eBPF variant; validate BTF and SELinux policy on real devices.
- Build a separate eBPF object/profile for GKI 6.1 when modern Linux features
  (netkit, peer redirect) are unavailable.
- Rooted eBPF is delivered by a minimal root helper; the main app never runs as
  root and never assumes root is available.
- Native libraries must be 16 KB page compatible for Android 15+.
- `io_uring` is not used on Android by default because availability and SELinux
  policy vary.

## 3. Layers

```mermaid
flowchart LR
    subgraph Kernel
        TC[TC eBPF classifier]
        FWD[Kernel forwarding]
        TS[Transparent sockets]
    end
    subgraph Userspace
        DP[Datapath]
        CORE[Proxy core]
        RULES[Rules and DNS]
        OUT[Outbounds]
    end
    APP[Apps and LAN] --> TC
    TC -->|direct| FWD
    TC -->|proxy| DP
    DP --> TS
    TS --> CORE
    CORE --> RULES
    CORE --> OUT
    OUT --> NET[Internet]
    FWD --> NET
```

1. **Control plane:** configuration loading/validation, rule compilation, DNS
   policy, groups, subscriptions, API, metrics. Publishes immutable snapshots and
   swaps them atomically on reload.
2. **Proxy engine:** inbounds, sniffing, connection tracking, outbound selection,
   transports, multiplexing, protocol implementations. It must not know which
   datapath delivered the traffic.
3. **Datapath:** eBPF, TPROXY, TUN, and local mixed/SOCKS/HTTP listeners. Converts
   packets or streams into `TrafficHandler` calls with original-destination
   metadata.
4. **Platform layer:** Linux capabilities/systemd, Android `VpnService`/JNI, root
   helper, packaging.

## 4. Linux fast path

The fast path follows the dae pattern: classify at TC, redirect proxied flows into
a dedicated TUN-style device, and keep direct flows in the kernel.

Implementation status: the first Linux slice is implemented as an opt-in TC
`cls_bpf` ingress classifier on explicitly configured LAN interfaces. It sets
`DIRECT_MARK` (`0x8`) for forwarded IPv4/IPv6 TCP and UDP destinations covered
by a leading non-overlapping `IP-CIDR`/`IP-CIDR6` run plus an optional terminal
`MATCH`; the nftables `direct` chain uses `accept` to stop prerouting before
TPROXY/TUN capture, and the jump is installed only after a successful attach.
DNS and UDP 443 always punt, and local output and WAN ingress are not attached.
TC redirect/`bpf_sk_assign`, flow and UDP NAT state, the full rule subset,
Android GKI 6.1/root-helper support, and benchmarks remain
([ADR 0010](adr/0010-ebpf-fast-path.md)).

1. Attach TC programs to WAN egress and, when configured, LAN ingress/egress.
2. Build a flow key from L3/L4 headers plus metadata: UID, process, interface,
   mark, and DNS-derived domain-to-IP associations.
3. Evaluate the compiled rule set in eBPF:
   - **DIRECT:** let the packet continue (`TC_ACT_OK`, with a mark when required).
     The kernel routes/forwards it with no userspace copy.
   - **REJECT:** drop, or use a userspace path when a TCP reset is required.
   - **PROXY:** preserve addresses/ports, redirect into the dedicated device, set
     the policy mark, and deliver SYN/UDP packets to the transparent listener with
     `bpf_sk_assign`.
   - **PUNT:** redirect to userspace for a full decision when the kernel rule
     subset cannot decide confidently.
4. The userspace listener obtains the original destination, sniffs TLS/HTTP/QUIC
   when configured, applies domain rules, and dials the outbound.
5. Replies take the reverse path. Flow state and UDP NAT state use bounded
   timeouts and garbage collection.
6. Proxy outbound sockets are marked and excluded from capture. Proxy server
   addresses are treated as `must_direct` unless the user explicitly accepts the
   loop risk.

**Punt, don't guess.** Domain rules cannot be fully evaluated in the kernel unless
the domain-to-IP association is known from intercepted DNS or userspace sniffing.
If a rule could match but the domain is unknown, punt to userspace. Document the
behavior per backend and rule type.

## 5. Android paths

### 5.1 Unrooted: VpnService

```mermaid
flowchart LR
    APP[Android apps] --> VPN[VpnService TUN]
    VPN --> NS[Userspace netstack]
    NS --> CORE[Proxy core]
    CORE --> OUT[Outbounds]
    OUT --> NET[Internet]
```

1. Kotlin creates a `VpnService` TUN interface and passes the fd to Rust over JNI.
2. Rust runs the userspace TCP/IP stack over the fd, terminates TCP and relays UDP,
   and forwards payloads to the proxy core.
3. Per-app routing uses `addAllowedApplication` / `addDisallowedApplication`; UID is
   available as metadata.
4. DNS is captured through the VPN DNS configuration and/or fake-IP; every upstream
   socket is protected.
5. The service runs in the foreground with an ongoing notification and supports
   always-on VPN and quick settings tiles.

### 5.2 Rooted: eBPF

A minimal root helper performs privileged setup:

- probe BTF/SELinux/kernel features;
- load the appropriate eBPF object variant (modern Linux or GKI 6.1);
- attach TC programs and set up policy routing;
- create the TUN device and pass its fd to the app over a Unix socket;
- clean up TC filters, routes, rules, and the TUN device on all exits.

The app process remains unprivileged and runs the proxy core. If BTF, SELinux, or
the kernel configuration prevents eBPF, fall back to TPROXY and report the reason.
Running the whole app as root is not acceptable.

### 5.3 TUN netstack decision

The netstack is behind a `NetStack` trait so implementations are swappable.

| Option          | Strengths                                                                  | Weaknesses                                                 | Role                                           |
| --------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------- | ---------------------------------------------- |
| `smoltcp`       | Pure Rust, safe, easy to embed                                             | Minimal TCP feature set, single-threaded, lower throughput | bring-up and tests                             |
| lwIP            | Mature C stack, high throughput, proven in Android tun2socks, BSD-3-Clause | FFI/`unsafe`, C memory model, needs fuzzing                | recommended production path                    |
| gVisor netstack | Complete, production-grade TCP/IP, used by mihomo                          | Go runtime/build integration, larger binary                | evaluation if lwIP benchmarks are insufficient |

Recommendation: lwIP for production, with a small safe Rust wrapper and a dedicated
thread with bounded queues. Keep `smoltcp` as a test/bring-up implementation, not
the performance path. Benchmark against gVisor before locking the choice.

## 6. Datapath backends

| Backend  | Platform              | Requires                                                      | Role                                                                                         |
| -------- | --------------------- | ------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `ebpf`   | Linux, rooted Android | kernel features above, BTF, root or `CAP_BPF`/`CAP_NET_ADMIN` | current Linux DIRECT bypass slice; eventual primary performance path and rooted Android path |
| `tproxy` | Linux, rooted Android | nftables + policy routing + `CAP_NET_ADMIN`                   | Linux transparent TCP path; UDP uses the TUN capture; fallback when eBPF is unavailable      |
| `tun`    | Linux, Android        | TUN device; `CAP_NET_ADMIN` or `VpnService`                   | Linux transparent UDP capture; unrooted Android default; portable fallback                   |
| `mixed`  | Linux, Android        | none                                                          | local SOCKS5/HTTP listener for apps and tests                                                |

The current Linux `ebpf` backend is the opt-in DIRECT bypass slice described in
section 4. It does not yet redirect proxied flows, accelerate local output, or
maintain per-flow UDP NAT state.

All backends implement:

- `TrafficHandler::on_tcp(stream, original_dst, meta)`
- `TrafficHandler::on_udp(session, original_dst, meta)`

Metadata includes source/destination, protocol, inbound interface, UID, process
name when available, and datapath capabilities. Unsupported metadata or rule types
degrade to userspace evaluation explicitly, never silently.

## 7. Original destination

Original-destination fidelity is a hard requirement.

- TPROXY: the accepted TCP socket's local address is the original destination.
  Locally redirected TCP uses `SO_ORIGINAL_DST` (IPv4) or
  `IP6T_SO_ORIGINAL_DST` (IPv6, `SOL_IPV6`). UDP uses
  `IP_ORIGDSTADDR`/`IPV6_RECVORIGDSTADDR` ancillary data.
- TUN/netstack: destination from the IP header. The Linux UDP hybrid marks
  datagrams into a TUN device and rebuilds replies from the original destination.
- eBPF redirect: preserve the IP packet and use transparent sockets; do not depend
  on conntrack state that may be absent.

Hide the mechanism behind a small platform API; the proxy engine only sees a
`SocketAddr`.

## 8. Rule evaluation split

One canonical rule model lives in `xudao-rules`; it compiles to:

- a userspace matcher for full evaluation;
- an optional eBPF representation for the fast-path subset.

The eBPF subset initially covers CIDR, ports, L4 protocol, IP version, UID,
interface, mark, and domain-to-IP associations. Other rule types cause a punt. Test
both representations against the same fixture corpus; never let them diverge
silently.

## 9. Configuration and compatibility

### 9.1 Configuration

- Native TOML is canonical for new deployments.
- The mihomo YAML frontend maps supported mihomo keys into the same canonical
  model. "Compatible subset" means the documented set of supported fields; active
  unsupported features fail with a clear error.
- Unknown keys warn; security-sensitive keys fail closed.
- Validate before applying. Build and validate the complete new engine snapshot,
  then publish it atomically. An invalid reload keeps the old snapshot. SIGHUP
  and provider-refresh notifications use the same path. Rules, outbounds,
  groups, DNS nameservers and policies on the same listen address, sniffer
  settings, mode, geo data, and provider definitions apply in process. New flows
  use the new snapshot while established TCP connections and UDP flows keep the
  snapshot they started with. See
  [ADR 0007](adr/0007-zero-downtime-reload.md).
- Changes that need new kernel state are rejected with an explicit
  restart-required error and the old snapshot stays live: the set, names,
  addresses, or protocols of non-transparent inbounds; the set, names, listen
  addresses, or `block_quic` of transparent inbounds; any `tun` change; any
  `ebpf` topology change (`enable`, `interfaces`, `require`, `max_rules`);
  enabling or disabling the DNS listener or changing its listen address; and
  changes to the derived outbound socket mark. API listen-address/secret changes
  are rejected before reload, and the tracing log-level filter is installed
  once and changes only after a restart.
- HTTP provider caches and file providers refresh on their configured positive
  interval; values below 60 seconds are clamped to 60, and missing or zero
  intervals are not scheduled. HTTP fetches share the bounded loader: HTTP(S) only, validated
  headers, 10-second timeouts, an 8 MiB limit, unchanged-content detection, and
  atomic `0600` replacement. A failed fetch keeps the last good cache and does
  not reload. File providers poll modification time and length; the scheduler
  never rewrites them, bounds watched files and metadata checks per iteration,
  and keeps the last good snapshot when a changed file fails validation. Changes
  from one round coalesce into one reload. Provider `proxy` fetch routing is not
  implemented. See [ADR 0006](adr/0006-scheduled-provider-refresh.md),
  [ADR 0009](adr/0009-scheduled-rule-provider-refresh.md), and
  [ADR 0013](adr/0013-file-provider-refresh.md).
- Process/UID metadata is attributed for Linux-local TCP connections and TUN UDP
  flows through `NETLINK_SOCK_DIAG`, with a bounded `/proc` scan only when
  process rules need it. Forwarded and container flows have no local socket in
  the proxy namespace and cannot match process/UID conditions; the connection
  continues. Android `VpnService` UID lookup and eBPF process attribution are
  pending. The first eBPF DIRECT fast path is implemented; see
  [ADR 0010](adr/0010-ebpf-fast-path.md) and
  [ADR 0008](adr/0008-process-metadata.md).
- Bound file size, nesting depth, and alias expansion.
- See `docs/config.md`.

### 9.2 Control API

Target Clash-compatible endpoints first: `/version`, `/configs`, `/proxies`,
`/rules`, `/connections`, `/traffic`, `/logs`. Mutating endpoints follow once the
model is stable. WebSocket streams must work with existing dashboards. Document
deviations; do not claim compatibility without a test.

### 9.3 Protocols

Implement from public specifications and validate against reference peers
(mihomo/sing-box in containers or a dedicated test server). Do not copy AGPL code.

## 10. Workspace and dependency direction

Start with the minimum number of crates; split only for an independent API,
feature set, or platform boundary.

```text
crates/
  xudao/            CLI binary and daemon composition root
  xudao-core/       orchestration, connections, groups, lifecycle
  xudao-config/     TOML schema, mihomo YAML frontend, validation, migration
  xudao-rules/      rule AST, matchers, geo data, eBPF rule compiler
  xudao-dns/        resolver, fake-IP, DNS policy
  xudao-proxy/      inbounds, outbounds, transports, mux, sniffing
  xudao-netstack/   NetStack trait and lwIP wrapper
  xudao-datapath/   TUN, TPROXY, eBPF loader, routing setup
  xudao-ebpf/       aya eBPF programs, no_std, separate toolchain
  xudao-api/        HTTP/WebSocket control API
  xudao-common/     errors, logging, metrics, buffer pools
  xudao-android/    cdylib and JNI bindings
android/            Kotlin app and Gradle project
third_party/lwip/   vendored lwIP source, BSD-3-Clause
docs/               architecture, engineering, config, i18n, licensing, ADRs
tests/              network-namespace and compatibility tests
benches/            micro and end-to-end benchmarks
xtask/              repository automation
```

Dependency direction:

```text
xudao (bin) -> xudao-core -> {config, rules, dns, proxy, datapath, api}
xudao-proxy -> {common, netstack, tls}
xudao-datapath -> {common, netstack, ebpf-loader}
xudao-ebpf -> common-no_std subset only
xudao-android -> core + datapath (tun only) + jni
```

`xudao-proxy` must not depend on `xudao-datapath`; the datapath must not depend on
protocol implementations. This keeps protocols testable with in-memory streams and
platform code contained.

## 11. Roadmap

Plans are directional and may change. Current implementation status is
summarized in `README.md`: process/UID matching is Linux-local today
([ADR 0008](adr/0008-process-metadata.md)), and the first Linux
forwarded-ingress DIRECT eBPF slice is implemented
([ADR 0010](adr/0010-ebpf-fast-path.md)). TC redirect, local output, the full
rule subset, flow/NAT state, Android GKI 6.1/root-helper support, and
benchmarks remain.

### Phase 0 — Bootstrap

Workspace, pinned toolchains, CI, `xtask`, error/logging/metrics foundations,
TOML schema v0 and mihomo YAML frontend, rule model, SOCKS5/HTTP inbound,
DIRECT/REJECT/SOCKS5/HTTP outbound, read-only Clash API skeleton, benchmark harness,
English `README.md` and `README.zh-CN.md`.

Exit: a TCP connection can be proxied through SOCKS5 inbound and HTTP outbound;
config reload is atomic; CI is green.

### Phase 1 — Transparent vertical slice

TPROXY and TUN backends on Linux, Android `VpnService` vertical slice, lwIP
netstack, SS-2022 outbound, DNS interception/fake-IP, original-destination
fidelity, UDP relay, basic rules and groups. eBPF DIRECT slice with a documented
result.

Exit: LAN and local traffic are transparently proxied on a supported Linux kernel;
Android proxies device traffic without root; netns e2e covers TCP, UDP, DNS, IPv6.

### Phase 2 — Protocol and configuration parity

VMess, VLESS, Trojan, WebSocket, HTTP/2, gRPC, multiplexing, TLS; GEOIP/GEOSITE,
rule sets, logical rules, process/UID matching; subscriptions; DoH/DoT; sniffing;
fallback/load-balance groups; mihomo config corpus.

Exit: curated mihomo configs load with documented deviations; wire interop passes
against reference peers.

### Phase 3 — eBPF production path

TC redirect, kernel rule subset, real-direct bypass, DNS/domain association,
process matching, full-cone UDP NAT, atomic rule-map reload, capability/cleanup
hardening, Android GKI 6.1 variant and root helper.

Exit: direct forwarding stays in the kernel on Linux; rooted Android uses eBPF;
fallback to TPROXY is automatic and observable.

### Phase 4 — Breadth, performance, packaging

Hysteria2, TUIC v5, WireGuard, SSH, Reality/uTLS, SS plugins; fuzzing and security
review; Android productization; deb/rpm/Arch/APK packaging; final tuning.

## 12. Open decisions

1. Android `minSdk`, application ID, and UI stack.
2. Rooted Android delivery: helper binary vs Magisk module; SELinux policy and
   device validation matrix.
3. TUN netstack: lwIP vs gVisor after benchmarks; `smoltcp` remains bring-up only.
4. Final TOML schema and mihomo YAML compatibility coverage.
5. Control API compatibility level: read-only first vs full dashboard parity.
6. Process matching on Android: UID/per-app only, or command-line matching where
   SELinux permits.
7. `io_uring` adoption on Linux.
8. GPL-3.0-only vs GPL-3.0-or-later (currently assumed only).

## 13. References

- mihomo: <https://github.com/MetaCubeX/mihomo>
- dae: <https://github.com/daeuniverse/dae>
- sing-box: <https://github.com/SagerNet/sing-box>
- aya: <https://aya-rs.dev>
- smoltcp: <https://github.com/smoltcp-rs/smoltcp>
- lwIP: <https://savannah.nongnu.org/projects/lwip/>
- gVisor: <https://gvisor.dev>
- quinn: <https://github.com/quinn-rs/quinn>
- rustls: <https://github.com/rustls/rustls>
- hickory-dns: <https://github.com/hickory-dns/hickory-dns>
- RFC 1928 (SOCKS5), RFC 9110/9112 (HTTP), RFC 9000 (QUIC)
