# Architecture

Status: draft. Plans and version numbers in this document may change; decisions
that become hard constraints are promoted to `AGENTS.md` and recorded as ADRs.

Simplified Chinese translation pending (2026-12-30).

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
- eBPF requires BTF and a privileged loader. Log failures and fall back per
  requested path. With `ebpf.require = true`, all requested paths must start.
- Do not hard-code a kernel-version check when a feature probe is possible.

### 2.2 Android

- The app and VPN library require **Android 14 (API 34) or later**. Both use
  `minSdk = 34` and `compileSdk = 36`. The app uses `targetSdk = 36`. Guard
  APIs introduced after API 34 with `Build.VERSION.SDK_INT`.
  [ADR 0077](adr/0077-android-14-minimum.md)
- Unrooted devices use `VpnService` without an additional kernel version requirement.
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

Linux daemon builds enable eBPF by default. Only the forwarded TC classifier
requires an explicit LAN interface list.
TC classifies a bounded leading CIDR plan with an optional IPv4 TCP fallback,
then requests one of the following actions.
[ADR 0010](adr/0010-ebpf-fast-path.md) · [ADR 0012](adr/0012-ebpf-proxied-redirect.md) · [ADR 0027](adr/0027-ebpf-port-rules.md)

- **DIRECT** uses `0x8`. nftables admits new eligible flows and retains the
  conntrack mark in both directions. The conditional fallback admits only
  ordinary IPv4 TCP based on the initial SYN. Earlier CIDRs keep precedence.
- **PROXY_UDP4** uses exact request mark `0x10`. nftables clears it at entry,
  gives established DIRECT precedence, and verifies the ingress, tracked
  original direction, untranslated tuple, bypass set and ordinary UDP ports.
  An accepted request gets `0x2` and follows the standard IPv4 TUN route.
- **PUNT** leaves delivery to the active capture path and full rule evaluation.

Forwarded TC, local-output TCP, UDP sockets and TCP sockets are independent
paths.

| Path         | Hook                                          | Scope                         | Activation              |
| ------------ | --------------------------------------------- | ----------------------------- | ----------------------- |
| Forwarded TC | LAN `clsact` ingress                          | forwarded traffic             | configured `interfaces` |
| Local TCP    | `output_nat` before socket selection/REDIRECT | locally generated initial SYN | `ebpf.local_tcp`        |
| UDP sockets  | TCX ingress on `lo` and nftables prerouting   | local and forwarded UDP       | `ebpf.udp_socket`       |
| TCP sockets  | TCX ingress on `lo` and nftables prerouting   | locally generated TCP         | `ebpf.tcp_socket`       |

The local-output admission (ADR 0039) is implemented and is not a TC
attachment. While installed, its hook creates a private `local_tcp_direct`
chain and two jumps in `output_nat`. Misses continue to TCP socket selection
or REDIRECT. It runs a mark-free `SOCKET_FILTER` from the trusted embedded object
through `nft_compat` `xt_bpf` revision 1 (`FD_ELF`). It accepts only ordinary
initial IPv4/IPv6 SYNs whose literal destination action is unconditional
DIRECT. IPv6 extension headers, IPv4-mapped/malformed IPv6, port 53, UDP,
fake-IP, sniffing, global mode changes, conditional/translated/unknown rules,
and first-rule barriers punt. It sets no `SO_MARK` or skb mark and changes no
policy or default route. The key defaults to false (the Linux `enable` default
does not turn it on) and works with an empty interface list; `require` is scoped
to the requested consumers. It requires `nft_compat`/`xt_bpf` but no new daemon
capability and makes no performance claim. TC and local output load separate
map/state instances; no single map id is authoritative. On reload local output
stages the inactive slot, then zeroes/drains its publication word before the
userspace swap and resumes after it; a clean validation rejection should leave
the active scope unchanged, while uncertain state zeroes/drains and punts. A
privileged netns fixture (`0f514800`, fixture `2fb59c9`) passed on this kernel
with IPv4/IPv6 DIRECT, misses, TCP/UDP/53, a policy-swapping reload,
later-filter visibility, and cleanup. [ADR 0039](adr/0039-local-output-tcp-direct.md)

The experimental ABI 3 classifier tags both address families with one
generation. A zero publication word suspends TC decisions during reload. nftables closes new DIRECT admissions
before the snapshot swap and rechecks delayed marks against the current plan.
Userspace retains existing relayed sessions and decides new sessions, including
late IPv4 UDP requests. The existing relay owns bounded UDP flow state.

`tun.enable` starts transparent capture. By default UDP uses a TUN. The optional
`ebpf.udp_socket` path needs no compiled rule plan. Requesting it disables
`PROXY_UDP4` even if setup falls back to the hybrid.
In socket mode, mark `0x21` routes eligible local UDP through table `2023` to
`lo`. TCX uses `bpf_sk_assign` and changes the mark to `0x1` on success.
Prerouting TPROXY handles misses and eligible forwarded UDP. Both paths reach
`INPUT` and the same bounded relay. Socket mode creates no TUN or table `2024`
route. TCP and forwarded DIRECT retain their precedence.
[Startup checks and fallback](config.md#udp-socket-datapath) · [ADR 0048](adr/0048-ebpf-udp-socket.md)

The optional `ebpf.tcp_socket` path needs no compiled rule plan. If `local_tcp`
is off or misses, `output_nat` selects eligible local SYNs by setting and
verifying the full `TCP_LABELS` conntrack label signature before skipping REDIRECT.
`ct mark 0x40` is diagnostic. Route OUTPUT tags original-direction packets
`0x41` for table `2023`. On `lo`, TCX requires this exact mark and a vacant
TCP tuple before assigning a SYN to the private listener. Prerouting TPROXY
handles wildcard listener collisions, other misses and established segments.
IPv4 options and IPv6 extension headers fall through to REDIRECT in OUTPUT.
Both socket paths preserve the original tuple and report `IN-TYPE` as `Redir`.

With `require = false`, TCP and UDP sockets can fall back independently to
REDIRECT and the UDP TUN. Both check for firewall and policy routing conflicts
at startup and during capture. Without TCP sockets, `stale_tcp` reads the
label signature to drop original-direction retries that could skip REDIRECT
after restart. This guard requires conntrack label support and provides no
coverage while xudao is stopped.
[Startup checks and fallback](config.md#tcp-socket-datapath) · [ADR 0049](adr/0049-ebpf-tcp-socket.md)

`cargo xtask ebpf verify` checks the generic Linux object and both nested ELFs,
`xudao_udp_elf` and `xudao_tcp_elf`, for three ELFs total. Only the matching
socket mode loads each nested ELF. The Android GKI object stays classifier-only.
The scheduled netns job builds that GKI object, embeds it into a separate
`target/gki` daemon, verifies the bytes, and runs the transport-rule fixture
against it. This host-side closure covers the loader, ABI, attach, DIRECT/PUNT,
reload and cleanup on Linux. It does not establish Android GKI 6.1 device
behavior, SELinux, netd, or the root helper.
Run the [namespace tests](engineering.md#12-testing) with Python 3.12+
(`os.setns`). The [UDP fixture](../tests/netns/ebpf_udp_socket.py) also tests
local TCP DIRECT and TCX link loss with `--profile combined`. The
[TCP fixture](../tests/netns/ebpf_tcp_socket.py) covers both UDP backends.

The namespace benchmark measures forwarded traffic on hybrid and eBPF paths.
Dedicated-host repeatability, forwarding CPU cost and the 5% regression gate
remain open. Local-output TCP DIRECT and TCP socket delivery are implemented and
covered by the privileged fixtures. WAN ingress, raw TC redirect, kernel UDP NAT,
and rooted Android support remain future work.
[Benchmark results](ebpf-benchmarks.md)

## 5. Android paths

### 5.1 Unrooted: VpnService

The native Compose client (`io.xudao.android`) uses the Kotlin `:vpn` library
for consent, per-app policy and foreground service lifecycle. It lends the
nonblocking TUN to the JNI owner after registering socket protection and optional
UID lookup. One Rust worker forwards TCP, UDP and DNS using an app-private
profile. With DNS enabled, protected TCP and UDP sockets carry port 53 traffic to
the embedded loopback listener. Reload, stats and terminal events belong to one
service generation. CI runs traffic smoke and service instrumentation tests only
on the API 34 x86_64 emulator. Broader emulator coverage, physical devices,
arm64 execution, 16 KB page loading, battery use and throughput remain unverified.
[Packet forwarder](android-forwarder.md) · [Private VPN configuration](android-private-config.md) · [TCP adapter](android-tcp.md) · [Service library](android-service.md) · [TUN ownership](android-native.md) · [UDP and DNS](android-udp.md) · [Socket protection](android-socket-protection.md)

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
3. Per-app routing uses `addAllowedApplication` / `addDisallowedApplication`.
   On all supported Android versions, the TCP and UDP adapters can attach the
   local socket owner's UID to an eligible flow. If lookup fails, ordinary
   routing continues. [Android UID lookup](android-owner-uid.md)
4. DNS is captured through the VPN DNS configuration and/or fake-IP; every upstream
   socket is protected.
5. The service runs in the foreground with an ongoing notification. Its manifest
   opts out of always-on VPN. Quick settings tiles are planned.

### 5.2 Rooted: eBPF

Host-side closure of the classifier-only GKI object is covered by the scheduled
Linux netns job. Real GKI 6.1 device/VM validation, SELinux policy, netd
integration and the root helper remain pending; this section is the target
design.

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

The current qualification slice first makes the Android profile's TCP flow cap
explicit and verifies its bounded behavior on the host. [ADR 0072](adr/0072-android-netstack-qualification.md)
records that boundary and leaves the production-netstack choice open until a
repeatable arm64 benchmark covers throughput and resource use.

## 6. Datapath backends

Linux has three ingress modes. With **explicit** proxying, applications use a
[SOCKS5 or HTTP listener](config.md#controller-and-proxy-access). With **isolated**
proxying, [`xudao exec`](cli.md#isolated-exec-and-named-networks-linux-experimental)
runs a command in a private network namespace through a pinned proxy or a
constrained [path policy](config.md#isolated-path-policies). Named environments
keep that namespace and its TUN across commands
([ADR 0062](adr/0062-linux-isolated-exec.md),
[ADR 0063](adr/0063-named-linux-netns.md),
[ADR 0064](adr/0064-isolated-policy.md)). **Transparent** capture handles
local or forwarded traffic and is the only mode that uses eBPF. In Rule mode,
the daemon applies [Linux domain routing](config.md#linux-domain-routing)
([ADR 0061](adr/0061-linux-domain-routing.md)) to explicit and transparent flows.

| Backend  | Platform              | Requires                                                      | Role                                                                                                  |
| -------- | --------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `ebpf`   | Linux, rooted Android | kernel features above, BTF, root or `CAP_BPF`/`CAP_NET_ADMIN` | Linux forwarded DIRECT, guarded IPv4 UDP TUN delivery, local TCP DIRECT and TCP/UDP socket assignment |
| `tproxy` | Linux, rooted Android | nftables + policy routing + `CAP_NET_ADMIN`                   | Linux transparent TCP and, in UDP socket mode, forwarded UDP and loopback assignment misses           |
| `tun`    | Linux, Android        | TUN device; `CAP_NET_ADMIN` or `VpnService`                   | Default Linux UDP capture, unrooted Android default and portable fallback                             |
| `mixed`  | Linux, Android        | none                                                          | local SOCKS5/HTTP listener for apps and tests                                                         |

The userspace paths dispatch connections through `TrafficHandler`.

- `handle_tcp(target, stream, meta)` accepts a boxed `PeekableStream`.
- `handle_udp(flow, packets, replies)` relays datagrams through bounded channels.

Metadata includes source/destination, protocol, inbound interface, UID, process
name when available, and datapath capabilities. Unsupported metadata or rule types
degrade to userspace evaluation explicitly, never silently.

The Linux daemon keeps a [shared TCP limit](config.md#linux-tcp-admission)
on `Engine` across reloads. Mixed and transparent listeners acquire a slot
before spawning each handler and release it when the handler exits. DNS UDP
requests, DNS TCP sessions and controller WebSockets have independent limits.
[ADR 0051](adr/0051-linux-admission.md)

Linux TUN and transparent UDP sockets share one relay implementation. The
daemon's `Engine` implements `QueuedUdpHandler` and owns the byte budgets
outside the reloadable snapshot.
The [queue limits](config.md#linux-transparent-udp-queues) cover 32 MiB of
ingress and 16 MiB of replies, including captured DNS. Each reply keeps its
reservation through writer handoff. Plain per-flow channels remain available
for other handlers. [ADR 0054](adr/0054-linux-udp-memory.md)

## 7. Original destination

Original-destination fidelity is a hard requirement.

- TPROXY and TCP socket delivery use the accepted socket's local address as
  the original destination.
  Locally redirected TCP uses `SO_ORIGINAL_DST` (IPv4) or
  `IP6T_SO_ORIGINAL_DST` (IPv6, `SOL_IPV6`).
- TUN/netstack: destination from the IP header. The Linux UDP hybrid marks
  datagrams into a TUN device and rebuilds replies from the original destination.
- `PROXY_UDP4` keeps the IP and UDP headers intact through the
  existing TUN route. The relay reads the destination directly from the packet.
- With UDP sockets, `recvmsg` supplies the client address. `IP_ORIGDSTADDR` or
  `IPV6_ORIGDSTADDR` supplies the original destination. One unbound raw socket
  per family uses that address and port as the reply source. It needs
  `CAP_NET_RAW` and uses `SO_MARK = 0x4`. Both Linux UDP paths report `Tun`.

The datapath passes the original address and port to `TrafficHandler`. For a
[Hysteria2 Fake-IP UDP/443 session](config.md#hysteria2-fake-ip-udp443-addresses),
the engine can select a numeric destination after routing. Only the outbound
session uses that address. Tracking and client replies keep the original tuple.

## 8. Rule evaluation split

One canonical rule model lives in `xudao-rules`; it compiles to:

- a userspace matcher for full evaluation;
- an optional eBPF representation for the fast-path subset.

The eBPF subset compiles literal destination prefixes for DIRECT or fixed IPv4
UDP proxy targets. The first rule after those prefixes can supply a single
IPv4 TCP fallback when `DST-PORT` or `NETWORK,tcp` selects built-in DIRECT.
Punt entries preserve first-match exceptions. Modes that bypass rule evaluation
and features that rewrite the target use the userspace matcher. Compiler tests
compare kernel plans with userspace first match.

## 9. Configuration and compatibility

### 9.1 Configuration

- Native TOML is canonical for new deployments.
- The mihomo YAML frontend maps supported mihomo keys into the same canonical
  model. "Compatible subset" means the documented set of supported fields; active
  unsupported features fail with a clear error.
- Unknown keys warn. Security-sensitive keys fail closed. A missing or blank
  [controller secret](config.md#controller-and-proxy-access) is allowed and
  triggers the `[api-secret-blank]` configuration warning outside loopback.
- Validate before applying. Build and validate the complete new engine snapshot,
  then publish it atomically. An invalid reload keeps the old snapshot. SIGHUP
  reloads the configuration file. Named provider updates serialize with reload.
  Rules, outbounds,
  groups, DNS nameservers and policies on the same listen address, sniffer
  settings, mode, geo data, and provider definitions apply in process. New flows
  use the new snapshot while established TCP connections and UDP flows keep the
  snapshot they started with. See
  [ADR 0007](adr/0007-zero-downtime-reload.md).
- Each DNS request holds its resolver and routing snapshot through upstream
  fallback and UDP-to-TCP retries. The listener acquires the snapshot before
  dispatching a datagram or after reading a complete TCP message. An idle TCP
  connection retains no previous snapshot. Dashboard queries use
  `Engine::enabled_dns_snapshot()` for the same lifetime. The resolver's dialer
  keeps a weak reference to the engine state to avoid a cycle.
- After publication checks, a Linux daemon reload transfers eligible fake-IP
  mappings, the cursor and live address reservations between resolvers using the
  same IPv4 network and prefix length, independently of disk persistence.
  The new routing snapshot sees the reverse map before the DNS listener switches.
  Retired snapshots share unchanged reverse-index pages and cannot allocate.
  [ADR 0052](adr/0052-fake-ip-reload.md)
- Each snapshot carries the explicit Linux outbound interface pin. The dialer
  and resolver apply it to eligible new sockets independently of TUN detection.
  The live capture device and optional route monitor survive pin changes.
  SIGHUP uses the published socket policy for permitted literal-IP `DIRECT`
  seeds and managed geo downloads. Scheduled geo refreshes use the same policy.
  [Strict DNS](config.md#strict-dns) requires local or cached managed geo data
  at load time. Live direct geo downloads then resolve origins and redirects
  through the engine rather than the system resolver.
  [Cold-start exceptions](config.md#linux-outbound-interface) · [ADR 0053](adr/0053-linux-interface-pin.md)
- Linux rejects changes to `max_tcp_connections` on reload. Restart to add,
  remove, rename or rebind inbounds, change their protocols or `block_quic`,
  modify any `tun` or `ebpf` setting, enable, disable or rebind DNS, or change
  the derived outbound socket mark. API listen-address/secret changes
  are rejected before reload, and the tracing log-level filter is installed
  once and changes only after a restart.
- Scheduled and on-demand refresh share a per-provider transaction. A changed
  file or HTTP response is staged against active providers. Group expansion,
  rule-set uses, health plans and the engine snapshot are validated before
  cache and generation publication. Provider-only updates preserve listener
  sockets, peer polling deadlines, valid fake-IP mappings and flush reservations.
  An HTTP `proxy` selector uses the active engine's outbound transport. [Live provider updates](provider-live-updates.md) ·
  [ADR 0020](adr/0020-provider-fetch-routing.md) · [ADR 0025](adr/0025-provider-live-updates.md)
- Linux attributes process/UID metadata to local TCP and transparent UDP
  flows through `NETLINK_SOCK_DIAG`. An evaluated process condition or `always`
  requests a bounded executable lookup. The packaged service uses an unprivileged
  login-user observer for cross-UID lookup. Forwarded flows continue with empty
  process fields. On Android, the native adapters can look up the UID of
  an established TCP connection or an admitted UDP flow using the original
  local VPN tuple. eBPF process attribution remains pending. For the forwarded
  eBPF fast path and Linux process matching, see
  [ADR 0012](adr/0012-ebpf-proxied-redirect.md),
  [ADR 0008](adr/0008-process-metadata.md) and [Linux process attribution](linux-process.md).
- Bound file size, nesting depth, and alias expansion.
- See `docs/config.md`.

### 9.2 Control API

Target Clash-compatible endpoints first: `/version`, `/configs`, `/proxies`,
`/rules`, `/connections`, `/traffic`, `/logs`. PUT on either named provider
endpoint waits for the update to commit. WebSocket streams must work with existing dashboards. Document
deviations; do not claim compatibility without a test.

### 9.3 Protocols

Implement from public specifications and validate against reference peers
(mihomo/sing-box in containers or a dedicated test server). Do not copy AGPL code.

## 10. Workspace and dependency direction

Start with the minimum number of crates; split only for an independent API,
feature set, or platform boundary. The `xudao-android` crate uses
`xudao-netstack` for userspace TCP, `xudao-common` for socket protection and
`xudao-proxy` for the traffic-handler interface. Host integration tests run
the adapter against the embedded core.

```text
crates/
  xudao/            CLI binary and daemon composition root
  xudao-core/       orchestration, connections, groups, lifecycle
  xudao-config/     TOML schema, mihomo YAML frontend, validation, migration
  xudao-rules/      rule AST, matchers, geo data, eBPF rule compiler
  xudao-dns/        resolver, fake-IP, DNS policy
  xudao-proxy/      inbounds, outbounds, transports, mux, sniffing
  xudao-netstack/   NetStack trait and smoltcp TCP adapter
  xudao-datapath/   TUN, TPROXY, eBPF loader, routing setup
  xudao-ebpf/       aya eBPF programs, no_std, separate toolchain
  xudao-api/        HTTP/WebSocket control API
  xudao-common/     errors, logging, metrics, buffer pools
  xudao-android/    cdylib and JNI bindings
android/            Kotlin :app client and :vpn service library
third_party/        vendored rsteria2 transport and protocol references
docs/               architecture, engineering, config, i18n, licensing, ADRs
tests/              network-namespace tests, compatibility fixtures and benchmarks
xtask/              repository automation
```

Each arrow shows a direct production dependency within the workspace. Library
names omit the `xudao-` prefix.

```text
xudao (Linux CLI) -> api, common, config, core, datapath
api               -> common, config, core
android           -> common, config, core, netstack, proxy
core              -> common, config, datapath, dns, proxy, rules
config            -> common, rules
dns               -> common, rules
rules             -> common
proxy             -> common
datapath          -> proxy, netstack (Linux), common and ebpf (Linux eBPF)
```

`xudao-datapath` uses the traffic-handler, metadata and relay interfaces in
`xudao-proxy`. The core selects the outbound protocol. `xudao-proxy` has no
dependency on `xudao-datapath`. Android runs the embedded core and its own
`VpnService` adapter. The Linux capture modules are gated to Linux builds.

## 11. Roadmap

Plans are directional and may change. Current implementation status is
summarized in `README.md`. Linux supports local process and UID attribution,
and the Android TCP and UDP adapters can supply a local socket owner's UID.
[Linux attribution](adr/0008-process-metadata.md) · [Android UID lookup](android-owner-uid.md)

Linux per-command isolation takes priority over expanding the eBPF rule set.
The first Linux forwarded-ingress eBPF DIRECT and guarded IPv4 UDP TUN slices
are implemented, with a conditional IPv4 TCP fallback for DIRECT. Local-output
TCP DIRECT is implemented in ADR 0039 and exercised by the privileged local
fixture. An opt-in eBPF UDP socket datapath delivers captured UDP without a TUN
(ADR 0048). TC redirect, the full rule subset, flow/NAT state, Android GKI 6.1
device and root-helper support, and forwarding CPU qualification remain.
The unrooted Android `VpnService` path and native Compose client are implemented.
CI runs smoke and instrumentation tests on the API 34 x86_64 emulator only.
Broader Android emulator and device testing, including 16 KB page loading,
battery use and throughput measurements, remains pending.
[ADR 0012](adr/0012-ebpf-proxied-redirect.md) · [ADR 0027](adr/0027-ebpf-port-rules.md) · [ADR 0039](adr/0039-local-output-tcp-direct.md)

### Phase 0 — Bootstrap

Workspace, pinned toolchains, CI, `xtask`, error/logging/metrics foundations,
TOML schema v0 and mihomo YAML frontend, rule model, SOCKS5/HTTP inbound,
DIRECT/REJECT/SOCKS5/HTTP outbound, read-only Clash API skeleton, benchmark harness,
English `README.md` and `README.zh-CN.md`.

Exit: a TCP connection can be proxied through SOCKS5 inbound and HTTP outbound;
config reload is atomic; CI is green.

### Phase 1 — Transparent vertical slice

Implemented baseline: TPROXY and TUN backends on Linux, the Android
`VpnService` vertical slice, native Compose client, SS-2022 outbound,
DNS interception/fake-IP, original-destination fidelity, UDP relay, basic rules
and groups, and the initial eBPF DIRECT slices. Android currently uses `smoltcp`
for bring-up. The production netstack choice remains open.

Current status: LAN and local traffic are transparently proxied on a supported
Linux kernel, and Android proxies device traffic without root. The Linux netns
e2e suite and API 34 x86_64 emulator tests cover their respective
integration scopes.

### Phase 2 — Protocol and configuration parity

Implemented for the documented subset: VMess, VLESS, Trojan, WebSocket, HTTP/2,
gRPC, multiplexing, TLS, GEOIP/GEOSITE, rule sets, logical rules, process/UID
matching, subscriptions, DoH/DoT, sniffing, fallback/load-balance groups, and
mihomo configuration compatibility.

Current status: documented configurations load with documented deviations.
Broader mihomo compatibility and wire interop coverage remain.

### Phase 3 — eBPF production path

Remaining work includes TC redirect, the full kernel rule subset, real-direct
bypass, DNS/domain association, process matching, full-cone UDP NAT, atomic
rule-map reload, capability/cleanup hardening, Android GKI 6.1 device/VM
validation, the root helper, and forwarding CPU/performance qualification.

Exit: direct forwarding stays in the kernel on Linux; rooted Android uses eBPF;
fallback to TPROXY is automatic and observable.

### Phase 4 — Breadth, performance, packaging

TUIC v5 supports TCP streams and native UDP relay. [TUIC v5](tuic-v5.md)

The opt-in SSH TCP outbound requires host-key pins. [ADR 0030](adr/0030-ssh-outbound.md)

WireGuard, Reality/uTLS, SS plugins, fuzzing, security review, Android
release/distribution packaging, broader device qualification including
real-device 16 KB loading, and final performance tuning remain on the roadmap.
The CI debug APK is a test artifact and does not complete product release.
Hysteria2 is available, and Debian, Arch, and RPM recipes package a prebuilt
Linux binary.
[Linux distribution packages](packaging-linux.md)

## 12. Open decisions

1. Rooted Android delivery: helper binary vs Magisk module; SELinux policy and
   device validation matrix.
2. TUN netstack: lwIP vs gVisor after benchmarks; `smoltcp` remains bring-up only.
3. Final TOML schema and mihomo YAML compatibility coverage.
4. Control API compatibility level: read-only first vs full dashboard parity.
5. Process matching on Android: UID/per-app only, or command-line matching where
   SELinux permits.
6. `io_uring` adoption on Linux.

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
