# xudao

<img align="right" src="assets/logo.svg" width="96" height="96" alt="xudao logo">

English | [简体中文](README.zh-CN.md)

xudao, means tunnel (隧道 in Chinese), is a high-performance transparent proxy
for Linux and Android, written in Rust.

**Status: early development.** The userspace proxy pipeline, the Linux
hybrid TCP-TPROXY/UDP-TUN datapath, and the Linux eBPF forwarded-ingress fast
path work. Linux daemon builds enable eBPF by default. Only forwarded TC
requires an explicit LAN interface list. The Android app, the
full eBPF datapath, and protocol breadth are still in progress.

## What works

- Native TOML configuration and a mihomo-compatible YAML frontend for the
  documented subset, including `-d/--directory` data-directory resolution.
- Mixed inbound listener with SOCKS5 `CONNECT` and `UDP ASSOCIATE`, HTTP
  `CONNECT`, and plain HTTP forward proxying of absolute-form `http://`
  requests.
- Linux proxy listeners share a [TCP limit](docs/config.md#linux-tcp-admission)
  across mixed and transparent traffic. Set `max_tcp_connections` under
  `[general]` in TOML or `max-tcp-connections` at the top level in YAML.
  DNS limits concurrent UDP requests and TCP sessions independently to
  `min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))` each.
- Linux hybrid datapath for transparent TCP and UDP capture (root, nftables +
  iproute2): TPROXY/redirect for IPv4 and IPv6 TCP and a TUN device for UDP;
  replies preserve the original destination. See
  [Transparent mode](#transparent-mode-linux).
- Optional [UDP socket delivery](#udp-socket-datapath) captures local and
  forwarded UDP without a TUN.
- Optional [TCP socket delivery](#tcp-socket-datapath) delivers eligible local
  TCP without a compiled CIDR plan.
- Experimental ABI 3 eBPF fast path, enabled by default in Linux daemon builds,
  on an explicit LAN ingress list. Forwarded DIRECT traffic can bypass capture.
  Eligible forwarded IPv4 UDP for a fixed proxy uses a guarded shortcut to the
  existing TUN relay. Local-output TCP DIRECT is implemented as a separate
  admission ([ADR 0039](docs/adr/0039-local-output-tcp-direct.md)); it is not
  enabled by `interfaces`. See [eBPF fast path](#ebpf-fast-path-linux).
- DNS service over UDP/TCP with fake-IP, ordered nameserver policies, DoH, DoT,
  and DoQ upstreams, direct/proxy-server resolver lists, `hosts` maps, and
  real-IP-to-domain association for rules. UDP, TCP, DoT, DoH, and DoQ nameservers
  support proxy selectors. Truncated UDP responses retry over TCP through the
  same outbound. Hosts entries support exact names, whole-label wildcards,
  suffixes, and domain aliases up to 16 hops. [DNS hosts](docs/config.md#dns-hosts)
- TCP domain sniffing for bare-IP connections: HTTP/1.x `Host` and TLS
  ClientHello SNI feed domain rules and connection tracking. `parse-pure-ip`,
  `force-dns-mapping`, `override-destination`, port ranges, and `skip-domain`
  are honored; sniffing uses a bounded peek and never consumes relay bytes.
  UDP sniffing extracts SNI from QUIC v1 and v2 Initial packets on configured
  ports, preserving the original datagram and dial address. Explicit DNS ports
  enable first-question routing for plaintext UDP and TCP flows while dialing
  the original resolver. [DNS message sniffing](docs/sniff-dns.md)
- Proxy groups: select, url-test, fallback, and load-balance, with HTTP/HTTPS
  health checks, `default-selected`, `timeout`, `expected-status`,
  `max-failed-times`, lazy activation, and selector switching through the API.
- Clash-compatible API endpoints for dashboards and tooling: proxies and
  groups (including per-name reads and group delay probes), providers, rules,
  `/connections`, `/memory`, `/traffic`, and `/logs` WebSockets, selector and mode
  switching, provider updates, latency probes, DNS queries, cache flushes, and CORS.
- `GEOIP` and `GEOSITE` routing with local V2Ray databases. `GEOIP,LAN` and
  `GEOIP,PRIVATE` use built-in ranges. See [Geo data](#geo-data).
- Outbounds: `DIRECT`, `REJECT`, SOCKS5, HTTP, Shadowsocks (AEAD and 2022),
  Trojan, VLESS, VMess AEAD, Hysteria2, TUIC v5 (QUIC), and optional SSH. Build with
  Rust 1.89+ and `--features ssh` for TCP forwarding with pinned host keys.
  See [SSH configuration](docs/config.md#ssh-outbound).
  The ordinary HTTP outbound
  uses TCP CONNECT and rejects UDP flows. Trojan, ordinary VLESS, and VMess
  support TCP, WebSocket, and gRPC. Ordinary VLESS and VMess also support mihomo's
  HTTP/1.1 camouflage (`http`) and HTTP/2 (`h2`) transports. Trojan requires
  TLS. VLESS and VMess can use cleartext. VMess supports `auto`,
  `aes-128-gcm`, and `chacha20-poly1305`. Hysteria2 supports destination port
  hopping through `ports` or `mport` in both config formats. Its server
  hostname is resolved through the configured proxy-server resolver. Concurrent
  TCP and UDP opens with the same dialer share lookup and QUIC authentication.
  Trojan, ordinary VLESS TLS, VMess TLS, and unpinned Hysteria2 verify
  certificates by default and honor `skip-cert-verify` with a warning.
  Hysteria2 enforces a configured SHA-256 certificate pin for TCP and UDP even
  with `skip-cert-verify` enabled. [Certificate pinning](docs/config.md#hysteria2-certificate-pinning)
  TCP is the default transport. See the
  [transport configuration](docs/config.md#stream-transports)
  and the UDP support matrix below. VMess AEAD, ordinary VLESS, and Trojan can
  share TCP and WebSocket connections across TCP flows when `smux.enabled`
  is true.
  An omitted or empty `smux.protocol` selects `h2mux`. Select `smux` for smux v1
  or `yamux` for Yamux.
  [Multiplexing configuration](docs/config.md#outbound-tcp-multiplexing)
- VLESS TLS supports Chrome 133, Safari 26.3, and iOS 14 ClientHello profiles
  on raw TCP or HTTP/1.1 WebSocket. REALITY Vision carries TCP and XUDP over authenticated
  raw TCP with the Safari and iOS profiles. [VLESS configuration](docs/config.md#vless-tls-profiles-and-reality-vision)
- Userspace UDP relay core: `TrafficHandler::handle_udp` with bounded channels,
  60-second idle expiry, engine rule/fake-IP routing, and UDP outbound sessions.
  SOCKS-enabled inbounds expose it to local applications through `UDP ASSOCIATE`,
  and Linux feeds the same relay from a TUN or transparent UDP sockets. See
  [UDP support](#udp-support).
- Rules: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`,
  `SRC-IP-CIDR`, `SRC-IP-CIDR6`, `DST-PORT`, `SRC-PORT`, `IN-PORT`, `IN-NAME`,
  `NETWORK`, `PROCESS-NAME`, `PROCESS-PATH`, `UID`, `MATCH`, and logical
  `AND`/`OR`/`NOT` groups. `UID`, `PROCESS-NAME`, and `PROCESS-PATH` match
  Linux-local flows when attribution supplies metadata; forwarded/container
  flows have no local socket, so those conditions are false and the connection
  continues.
- Linux process/UID attribution for local TCP and transparent UDP flows. An
  exact `NETLINK_SOCK_DIAG` lookup supplies the socket UID, and a bounded
  `/proc` scan supplies `PROCESS-NAME`/`PROCESS-PATH` only when a loaded rule
  needs it. Attribution is best-effort and never fails a connection; SOCKS UDP
  has no attributable tuple.
- File and HTTP rule providers with local caches, in-place compiled `RULE-SET`
  matchers, and scheduled and on-demand updates for both kinds.
- Proxy providers (`http` and `file`) with group `use`, `filter`,
  `exclude-filter`, `empty-fallback`, and `default-selected` expansion. Enabled
  provider health checks cover every loaded node, including providers with no
  groups. HTTP provider caches are fetched and file providers are polled at
  their configured interval (60-second minimum). A scheduled check or controller
  PUT updates one provider and its dependent routes and groups. HTTP providers
  can select the download outbound. [Live provider updates](docs/provider-live-updates.md) · [Download routing](docs/provider-fetch-routing.md)
- SIGHUP validates and publishes a complete configuration. New flows use it and
  established TCP connections and UDP flows keep the snapshot they started
  with. See [Reload](#reload) for settings that require a restart.
- Compact compiled `GEOIP`/`GEOSITE` matchers with `no-resolve`, `GEOSITE`
  `@attribute` filtering, and recursive logical-rule support.
- The Rust Android forwarder handles IPv4 and IPv6 TCP and UDP on one cancellable
  TUN duplicate. Ordinary flows reach the embedded core with their original endpoints.
  With DNS enabled, TCP/53 and UDP/53 use protected sockets to the same loopback
  listener. Kotlin owns the original descriptor. [Packet forwarder](docs/android-forwarder.md) · [Socket protection and limits](docs/android-socket-protection.md)
- The Rust embedded engine can start and reload an app-private VPN configuration.
  Local providers refresh within the original directory, and optional DNS listens
  on one loopback port for TCP and UDP. [Private VPN configuration](docs/android-private-config.md) · [Embedded lifecycle](docs/android-native.md#embedded-core-lifecycle)
- On Android API 29+, the native TCP and UDP adapters can attach a UID to an
  admitted handler flow from an assigned VPN address. Each adapter queries the app's original
  socket tuple once per flow. An unavailable UID leaves ordinary routing in
  effect. [Android connection owner UID](docs/android-owner-uid.md)
- Android host apps can use the Kotlin `:vpn` service library for consent,
  per-app routing and foreground lifecycle handling. The service starts the native
  TCP/UDP/DNS forwarder, reloads private profiles and reports aggregate stats.
  The release AAR can bundle matching JNI libraries and license notices for
  arm64-v8a, armeabi-v7a and x86_64. [Service and host API](docs/android-service.md) · [Build the bundled AAR](docs/android-service.md#bundle-the-native-libraries)
- Structured logging, configuration validation, and end-to-end tests for the
  SOCKS5/HTTP direct path, HTTP forward proxying, TLS-SNI routing, fake-IP DNS
  routing, resolver-based proxy-server dialing, the local SOCKS5 UDP inbound,
  and DIRECT/fake-IP/SOCKS5 UDP flows.

## Not implemented yet

- Raw TC redirect, kernel flow and UDP NAT state, and the full eBPF rule subset
  (domains, general port rules, source addresses, process/UID, logical rules,
  GEOIP/GEOSITE, and rule sets). GKI 6.1 device validation and the rooted
  Android helper are pending.
- Mihomo's separate `masque` outbound. MASQUE defines CONNECT-UDP for datagrams.
  Mihomo v1.19.34 carries UDP in its CONNECT-IP tunnel. [Mihomo adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/masque.go) · [CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298)
- Additional VLESS REALITY modes and XTLS flows, legacy/non-AEAD VMess, and
  sharing one VLESS XUDP connection among multiple UDP flows.
- Android host APK packaging and device validation. Protected mode blocks
  TUIC v5 and remote provider downloads. Proxied DNS needs a
  dialer eligible for the selected route.
- Full Clash dashboard parity.

## Linux nightly downloads

Each push to `master` publishes its tip commit as a prerelease on
[GitHub Releases](https://github.com/sukanka/xudao/releases). The tag
`nightly-YYYY-MM-DDTHHMMSSZ-<sha>` uses the UTC commit timestamp to the
second and the first seven characters of the commit SHA.
The latest stable release stays unchanged.

For Linux 6.18+, choose a tarball (`xudao-linux-amd64.tar.gz` or
`xudao-linux-arm64.tar.gz`) or one of the native packages below. Both tarballs
include `xudao` with a verified embedded eBPF object, `LICENSE`,
`SOURCE-NOTICES.txt`, and `minimal.toml`.

- [Install on Arch Linux](docs/packaging-linux.md#install-upgrade-roll-back-and-remove) — `.pkg.tar.zst` (`x86_64`, `aarch64`)
- [Install on Debian](docs/packaging-linux.md#install-upgrade-and-remove) — `.deb` (`amd64`, `arm64`)
- [Install on Fedora](docs/packaging-linux.md#install-upgrade-and-remove-1) — `.rpm` (`x86_64`, `aarch64`)

Nightly packages use `<Cargo version>.r<workflow run number>.g<7-char SHA>` so
package managers can detect upgrades even when the Cargo version stays the same.

Download `SHA256SUMS` from the same prerelease. It covers all tarballs and
packages. Verify your download before installing.

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

## Build

```sh
cargo build --workspace
cargo test --workspace
```

The Linux daemon build enables the eBPF fast path by default. Build and verify
the object before a release binary:

```sh
cargo xtask ebpf build            # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify           # checks all three ELFs, including BTF
cargo build --locked --release -p xudao
# Android GKI 6.1 object variant:
cargo xtask ebpf build --gki      # target/ebpf/xudao-ebpf-gki.o
cargo xtask ebpf verify --gki
```

For UDP or TCP sockets, rebuild any legacy four-map object and then the daemon.
A developer build that skips the object still compiles. The loader reports
`ebpf.unavailable.object` and optional paths fall back to TPROXY/TUN. The lean CLI build
(`cargo build --release -p xudao --no-default-features`) omits `aya`, the
loader, and the object and keeps the workspace Rust 1.88 baseline. The default
daemon graph needs Rust 1.98+ for `aya`, and the `ssh` graph needs Rust 1.89+.
The eBPF object build needs a nightly cargo/rustc with matching `rust-src` and
`bpf-linker`; `rustup` is not required. `crates/xudao-ebpf/build-ebpf.sh` is an
equivalent script for the generic object, and `XUDAO_EBPF_OBJECT` overrides the
embedded object path at host build time.

## Benchmarks

Criterion microbenchmarks cover rule matching, fast-path compilation, native
TOML and mihomo YAML parsing, and the relay primitives. They are deterministic
and need no network, root, or kernel features:

```sh
cargo xtask bench          # cargo bench --workspace
cargo xtask bench --no-run # compile the benchmark targets only
```

`tests/netns/ebpf_bench.py` measures forwarded traffic through hybrid TPROXY/TUN
and eBPF in private Linux network namespaces. Run
`python3 tests/netns/ebpf_bench.py --smoke` for an unprivileged harness check.
ABI 3 is experimental. Its 5% performance regression gate remains open pending
dedicated-host repeats, forwarding CPU measurements and physical NIC validation.
The historical ABI 2 comparison can be reproduced with its original binaries.
[ABI 3 results and limits](docs/ebpf-port-rules.md#benchmark) · [Historical ABI 2 comparison](docs/ebpf-benchmarks.md#measured-three-mode-run)

## Packaging

The distribution helpers build Debian, Arch, and RPM packages. The Debian and
RPM helpers package a prebuilt `target/release/xudao` and require the exact
trusted generic eBPF object (`target/ebpf/xudao-ebpf.o`), or point them at
another object with `--ebpf-object PATH` / `XUDAO_EBPF_OBJECT`; they verify the
object and its embedded bytes offline without executing the binary. The Arch
package builds and verifies the object from clean source. The manual
installation guide covers systemd capabilities and provider cache permissions.
[Package builders](docs/packaging-linux.md) ·
[Arch Linux daily operation and readiness](docs/arch-linux.md) ·
[Manual installation](packaging/README.md) · [Service unit](packaging/common/xudao.service) ·
[glibc `mmap` threshold and opt-out](packaging/README.md#glibc-mmap-threshold)

## Run

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

Validate TOML or mihomo YAML without starting listeners. For a read-only
import check, combine the two optional flags.

```sh
cargo run -p xudao -- check -f examples/minimal.yaml
cargo run -p xudao -- check --offline --strict -d /var/lib/mihomo -f /var/lib/mihomo/config.yaml
```

`-f/--config` selects the file. `-d/--directory` defaults to its parent and
sets the data directory for providers, geo discovery and CLI profiles.
Ordinary `check` can download and publish missing provider and geo data.

- `--offline` reads local files, direct and routed HTTP provider caches,
  matching managed geo data and enabled profile snapshots. It makes no remote
  requests and writes no caches or profile state. Missing provider bodies or
  required geo data, including DNS-only GeoSite, fail the check. Supply the
  files or deliberately seed caches with a trusted online load first.
- `--strict` prints every configuration load warning to stderr and exits
  nonzero before publishing caches, even with `log-level: error` or
  `RUST_LOG=off`. This includes unknown keys, ignored settings, skipped
  proxies, deferred providers, unreadable selector snapshots and validation
  warnings. Later engine logs, including stale choices and fake-IP restore
  warnings, do not count. `--strict` alone still allows downloads.

For mihomo imports, review nonzero top-level `routing-mark` and
`dns.respect-rules: true`. Both now warn. xudao manages its own capture marks
and DNS upstream connections do not follow traffic rules. Review the intended
routing before removing those settings. See the [Arch upgrade procedure](docs/packaging-linux.md#install-upgrade-roll-back-and-remove).

The example listens on `127.0.0.1:7890` and allows both SOCKS5 and HTTP CONNECT:

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

The inbound has no authentication and binds to loopback. Do not expose it to an
untrusted network.

## Transparent mode (Linux)

Transparent capture requires root, `nft`, and `iproute2`; hybrid UDP capture
also requires `/dev/net/tun`. For IPv4 and IPv6, forwarded TCP uses nftables
TPROXY and local TCP defaults to OUTPUT REDIRECT.
By default, `tun.enable` captures UDP through a TUN device. nftables
marks datagrams with `0x2`, policy table `2024` routes them to the TUN, and the
userspace relay reconstructs replies from the original destination. Both local
and forwarded UDP are captured. Mark `0x1` identifies TPROXY delivery or TCX
assignment (table `2023`). Mark `0x4` bypasses capture on proxy outbounds and
accepted transparent TCP sockets. Private TCP socket listeners also carry
`0x4` so the SYN-ACK sent before `accept()` bypasses capture.

With [UDP sockets](#udp-socket-datapath) or [TCP sockets](#tcp-socket-datapath)
active, `tun.enable` still controls capture. Each socket path routes its
eligible local traffic through `lo` via table `2023`. Only an active UDP
socket path removes the need for a TUN and table `2024`.

```sh
sudo target/debug/xudao run --config examples/tproxy.toml
# or start the hybrid datapath from a mihomo config with tun.enable: true:
sudo target/debug/xudao run --config /path/to/config.yaml
```

`examples/tproxy.toml` uses a placeholder Shadowsocks server and an explicit
transparent inbound. With `tun.enable`, an implicit transparent TCP listener is
started on `0.0.0.0:7893` (the next few ports are tried if it is taken) unless a
transparent inbound is configured. The implicit listener also binds a v6-only
`[::]:7893` socket on the same port, so forwarded TPROXY and local REDIRECT can
select the correct family. An explicit `0.0.0.0` listener gets the same v6-only
sibling; a specific explicit IPv4 address captures IPv4 only, and an explicit
IPv6 listener captures IPv6. The default hybrid creates `table inet xudao` and
policy-routing tables `2023` (TPROXY delivery, with local default routes for both
families) and `2024` (UDP TUN), and removes the table, rules, routes, listeners,
and TUN device on SIGINT/SIGTERM. Loopback, private, broadcast, IPv6
link-local/unique-local/multicast, and `tun.route-exclude-address` destinations
bypass capture; the daemon's own outbound sockets are marked `0x4` so they skip
capture without being policy-routed to loopback.

Every 10 seconds, standalone TPROXY and hybrid capture check `inet xudao` and
the IPv4/IPv6 policy rules and default routes they installed for TCP and, in
hybrid mode, UDP. Socket paths check for firewall and routing conflicts at
startup and again during the periodic check, which also covers TCX links,
listeners and relay tasks. Basic capture checks run with eBPF off and skip
mixed-only servers.
It detects missing or unverifiable [nftables capture](docs/adr/0041-linux-capture-health.md)
(`E_NFT_CAPTURE`) and [capture routing](docs/adr/0044-linux-capture-policy-routing.md)
(`E_ROUTE_CAPTURE`). Earlier rules or more specific routes can still take precedence.

On either error xudao cleans up its own state and exits nonzero. The packaged
systemd unit retries with `Restart=on-failure`. Traffic can bypass capture until
recovery, and a restart interrupts active flows. Limit firewall reloads to their
own tables and resolve ownership conflicts before restarting xudao.

The eBPF fast path is enabled by default in Linux daemon builds and
accelerates eligible forwarded traffic when an explicit LAN interface list is
configured; see [eBPF fast path](#ebpf-fast-path-linux).

When an IPv6 listener is present, startup requires the IPv6
`fwmark 0x1/0x1` policy rule and `local ::/0` route for forwarded IPv6 TCP.
If IPv6 is unavailable, the implicit hybrid listener uses IPv4 only. For
redirected IPv6 connections, the datapath recovers the original destination with
`IP6T_SO_ORIGINAL_DST` at `SOL_IPV6` and closes the connection if recovery
fails.

The hybrid datapath enables UDP marking after its policy routes and rules are
installed. If IPv6 is available on an existing interface, IPv6 UDP setup
requires an empty IPv6 table `2024`. A rule at IPv6 priority `110` that
could match mark `0x2` causes startup to fail. Disjoint rules can share the
priority, and earlier rules retain their normal precedence. On IPv4-only
systems, only IPv4 UDP is marked for the TUN.

Hybrid UDP replies require reverse-path filtering to accept TUN ingress.
The datapath disables `rp_filter` on its TUN interface; if
`net.ipv4.conf.all.rp_filter` is strict (`1`), replies to LAN clients may be
dropped, so use loose mode (`2`) or disable it. UDP fragments and IPv6 extension
headers are dropped, and oversized replies rely on kernel fragmentation.

When `[dns]` is enabled, all Linux transparent inbounds
redirect local TCP and UDP port 53 to the xudao DNS service in each family
whose socket accepts the kernel's loopback destination (`127.0.0.1` or `::1`).
A `[::]` listener also accepts IPv4 when its socket is dual-stack. Traffic in
an unsupported family goes to the originally requested DNS server. A listen
port of `0` uses the kernel-assigned port for both TCP and UDP. With a
UDP/53 entry in `tun.dns-hijack`, both UDP paths relay forwarded UDP/53 when the
DNS listener can receive that family. With `tcp://any:53`, the transparent
TCP listener relays forwarded TCP/53 to the DNS service over a marked socket.
Real answers are recorded in a TTL-bounded
real-IP-to-domain map so domain rules still work for transparent TCP, while
fake-IP mode maps allocated addresses back to their domains before routing and
dialing. Nameservers support bare IPs, `udp://`, `tcp://`, DoT (`tls://`),
DoH (`https://`), and DoQ (`quic://`) endpoints. The last `#` selects a proxy.
DoQ can dial directly or carry QUIC datagrams through a UDP-capable outbound.
TLS still verifies the DoQ server's hostname.
UDP answers with the truncated (TC) bit are retried over TCP through the same
outbound.

A transparent inbound with `block_quic = true` drops UDP/443 before sniffing.
The implicit listener allows QUIC by default. In mihomo
YAML, configure `sniffer.sniff.QUIC.ports` to use Initial SNI for domain rules
and tracking. Config validation requires `block_quic = false` on a transparent
inbound when a Hysteria2 server uses UDP/443, including when `443` is in its
hop set.

### Inspect Linux capture

On Linux builds with `status`, either command prints the same read-only snapshot
of the caller's network namespace without reading configuration or contacting
the daemon.

```sh
sudo xudao status
sudo xudao status --json
```

The top-level `capture` field describes the `inet xudao` table as `absent`,
`foreign`, `dormant`, `incomplete`, `active-looking` or `unknown`. The snapshot
also reports path counters, policy routes by address family and eBPF attachments.
`bpftool` is optional. Without it, attachment status is `unknown`.

A successful snapshot returns `0`, including `absent`. Only an indeterminate
primary `nft` inspection of `inet xudao` returns `1`. Even `active-looking`
cannot confirm daemon health, the active configuration or rule plan, routing
precedence or traffic delivery.

## eBPF fast path (Linux)

Linux daemon builds enable eBPF by default. Only forwarded TC requires an
explicit LAN interface list. There is no auto-detection. The fast path
requires Linux 6.18+ with BTF, root or `CAP_BPF` + `CAP_NET_ADMIN`, and an
existing capture path. See [Build](#build).

```toml
[ebpf]
enable = true                  # default on Linux; false opts out
interfaces = ["lan0", "eth1"]  # forwarded TC; empty for local-only
require = false                # true: fail startup instead of falling back
max_rules = 16384              # per-family plan limit, 1..=65536
```

The mihomo YAML frontend accepts the same settings as a documented xudao
extension:

```yaml
ebpf:
  enable: true # default on Linux; false opts out
  interfaces: [lan0, eth1] # forwarded TC; empty for local-only
  require: false
  max_rules: 16384
```

With the default `enable = true`, forwarded TC attachment requires a non-empty
`interfaces` list of 1-15 character Linux interface names. The list must name the LAN-side
ingress interfaces and must exclude `lo`, the configured TUN device, and
duplicates. TC never attaches to WAN ingress, local output, or the TUN device,
and there is no interface auto-detection; local TCP uses the separate output
admission below.

An omitted or empty list skips only forwarded TC.
[Local TCP DIRECT](docs/config.md#local-output-tcp-direct),
[UDP socket delivery](#udp-socket-datapath) and
[TCP socket delivery](#tcp-socket-datapath) work with `interfaces = []`.
With eBPF enabled, `require = true` needs at least one requested path.
Set `enable = false` to opt out. A supplied list is then inert. An interface
list with `enable` omitted is attempted automatically.

`max_rules` bounds each address family's compiled plan; 65,536 is the hard cap.

### Forwarded TC and local-output TCP

The forwarded TC path runs `tc` `cls_bpf` on the explicit LAN ingress
interfaces, acting on forwarded traffic before capture. It does not
attach to `lo` or local output and is activated by `ebpf.interfaces`.

The local-output TCP admission is implemented in
[ADR 0039](docs/adr/0039-local-output-tcp-direct.md) and is not part of the
forwarded TC attachment. While installed, its hook creates the private
`local_tcp_direct` chain and two jumps in xudao's `inet xudao` output NAT chain,
after the existing mark/DNS/bypass/family gates and before TCP socket selection
and REDIRECT. The trusted embedded object supplies a mark-free `SOCKET_FILTER`
program, executed through `nft_compat` `xt_bpf` revision 1 with `FD_ELF`; no pins
or arbitrary program paths are used.

| Path         | Hook                                                | Traffic               | Activated by      | Mark           |
| ------------ | --------------------------------------------------- | --------------------- | ----------------- | -------------- |
| Forwarded TC | LAN `clsact` ingress                                | forwarded             | `ebpf.interfaces` | `0x8` DIRECT   |
| Local TCP    | `inet xudao` output NAT before TCP socket selection | locally generated TCP | `ebpf.local_tcp`  | none           |
| TCP sockets  | TCX ingress on `lo` and nftables prerouting         | locally generated TCP | `ebpf.tcp_socket` | `0x1` assigned |

A DIRECT miss continues to TCP socket selection when enabled. Other captured
SYNs use REDIRECT.

`ebpf.local_tcp` is Linux-only and defaults to `false`; Linux's `enable = true`
default does not turn it on. It requires `ebpf.enable = true`; with
`enable = false` it is inert. It is independent of
`ebpf.interfaces`: `local_tcp = true` with `interfaces = []` is a valid
local-only request. A non-empty interface list does not enable local output.

`ebpf.require = true` requires every requested path to start. With only
`local_tcp = true`, local TCP admission alone is required. With `require = false`,
each unavailable path falls back independently. If DIRECT admission fails,
the configured TCP capture path still applies.

TC and local output load separate map/state instances from the same trusted
object. The map names and ABI match, but the kernel objects and IDs do not; do
not treat one `bpftool` map id as authoritative. On reload, local output stages
both new per-family inner maps into the inactive slot of its own outer map while
the old generation stays live, then writes zero to its own publication word and
drains before the userspace snapshot swap; it writes the new generation only
after the swap. TC stages and resumes its own instance independently. On a clean
validation rejection before any staging mutation, the previously active scope
should remain unchanged; if staging or barrier state is uncertain, the scope
zeroes/drains and returns traffic to normal capture.

```toml
[ebpf]
enable = true
local_tcp = true
interfaces = []  # valid for a local-only request
require = true   # strict for the requested local-output scope
```

Only literal IPv4 or IPv6 destination rules whose compiled action is
unconditional DIRECT are admitted. The packet must be an ordinary initial TCP
SYN: IPv4 with IHL 5 and no options or fragments; IPv6 with the fixed header,
next header TCP, no extension header, and not IPv4-mapped or malformed. Port 53
is never admitted. UDP is untouched. Punt, Proxy, conditional TCP, domain,
process/UID, logical, translated, unknown, fake-IP, sniffing, and first-rule
barrier plans stay on the userspace path. `local_tcp` does not change the global
`mode`, fake-IP, or sniffing. IPv6 admission follows the existing IPv6 TCP
capture scope; a disabled family gate returns before it and is not re-enabled.

The admission sets no `SO_MARK` or skb mark, adds no policy route and does not
change the default route. It only returns an nft verdict for the packet.

The packaged `xudao.service` tries to load `nft_compat` and `xt_bpf` on every
start or restart, even when `ebpf.local_tcp` is off. Only the `modprobe` helper
runs privileged. If loading fails, xudao still runs and applies `ebpf.require`.
When you run xudao directly, you may need to run
`sudo modprobe -a nft_compat xt_bpf` first.

With `require = false`, a missing module or failed admission leaves capture
in place. With `require = true`, it is a startup or reload failure for the
requested scope.

Service capability check: the dedicated service profile runs the daemon as
UID/GID 65534 with exactly `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, and
`CAP_NET_BIND_SERVICE` (`0x8000003400`), `NoNewPrivileges`, no file
capabilities, and an 8 MiB memlock limit. A root-only run does not cover this
boundary.

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

With those capabilities, a load or verifier rejection is a bounded (4 KiB)
`ebpf.load.verifier` diagnostic, not the no-capability `ebpf.unavailable.cap`
fallback. Only a permission failure with no verifier log maps to
`ebpf.unavailable.cap`. Do not add capabilities, raise memlock, or weaken the
systemd unit; keep the normal optional fallback (redirect/TPROXY/userspace),
and `require = true` still fails the requested scope.

Configuration alone, a loaded socket filter, or a rule with zero packets is not
traffic proof. After traffic, inspect the private chain:

```sh
sudo nft list chain inet xudao local_tcp_direct
```

If the chain is missing, the hook is not installed; when present, it contains
exactly one rule. A positive counter (and the peer observation) shows admitted
local SYNs; zero packets means no matching SYN yet. The daemon logs
`local-output TCP DIRECT admission started` with generation and IPv4/IPv6 rule
counts, or `local-output TCP DIRECT admission unavailable` with a stable
`ebpf.local_tcp.*` code; a rejected reload logs `local-output TCP admission
rejected`, and lost prerequisites log `local-output TCP admission prerequisites
changed`. The logs and counter are the observations; do not infer traffic from
configuration or from a loaded program. This admission makes no throughput or
latency claim.

The privileged local fixture passed on this kernel with the `0f514800` binary
and fixture `2fb59c9`. It exercised IPv4/IPv6 literal DIRECT to a peer,
nonmatching v4/v6 misses through the redirect, TCP/53, UDP and UDP/53 outside
the admission, a held TCP flow across a policy-swapping reload, a later foreign
output filter, and cleanup. It runs in disposable network namespaces, not as a
host deployment, and makes no performance claim. The fixture does not load or
unload the optional modules; it requires `xt_bpf`/`nft_compat` to be preloaded
and skips in optional mode when they are absent.

The kernel plan covers a leading non-overlapping run of `IP-CIDR` or `IP-CIDR6`
rules in rule mode. The first rule after that run can add a guarded fallback
for ordinary forwarded IPv4 TCP when an exact `DST-PORT` or `NETWORK,tcp`
selects built-in `DIRECT`. CIDR DIRECT still covers TCP and UDP, and UDP
transport rules use userspace. [IPv4 TCP rules](docs/ebpf-port-rules.md)

A terminal `MATCH,DIRECT` adds a default while preserving explicit exceptions.
Fixed UDP-capable outbounds with known IPv4 endpoint exclusions may qualify
for `PROXY_UDP4` on an explicit IPv4 prefix. A group, REJECT, proxy default,
IPv6 proxy prefix, or unsupported target punts. Sniffing and fake-IP DNS
disable compilation. Requesting `udp_socket` disables `PROXY_UDP4` even if
socket setup falls back to the hybrid.

DIRECT uses `0x8`. Eligible forwarded IPv4 UDP can request TUN delivery with
`0x10`. nftables clears the request, preserves existing DIRECT conntrack
entries, and checks ingress, conntrack, destination exclusions and ports before
setting the existing TUN mark `0x2`. TCP on a proxy prefix, DNS, QUIC, VLAN,
fragments and unsupported packet shapes follow normal capture rules. The proxy
shortcut requires IPv4 forwarding, a live TUN relay and policy route, and
exclusive use of the request bit in the network namespace.

For an eligible `rule` plan, SIGHUP stages both address families, suspends new
decisions, and publishes a single generation after installing the new userspace
snapshot. Existing DIRECT conntrack entries and relayed sessions keep their
decisions. New UDP DIRECT admissions use the userspace relay after a reload until
restart. Late capture requests use the live userspace policy for new sessions.

Changes to `[ebpf]` require restart. After restart, the forwarded TC scope logs
`eBPF fast path started` with the attached interface list, and a requested
local-output scope logs `local-output TCP DIRECT admission started` with its
generation and IPv4/IPv6 rule counts; configuration alone only makes eBPF
eligible. With `require = false`, unsupported plans or unavailable
prerequisites log `eBPF fast path unavailable` or `local-output TCP DIRECT
admission unavailable` with a stable `ebpf.*` code and use normal capture.
`require = true` rejects startup or reload when a requested scope cannot be
activated. A failure during final publication leaves the new userspace snapshot
live and logs `ebpf.reload.degraded`.

Migration: a list written while eBPF was disabled was previously inert. Under
the new default it is attempted after restart. Set `enable = false` explicitly
to keep it inert. See [configuration](docs/config.md#41-ebpf-fast-path) and
[ADR 0012](docs/adr/0012-ebpf-proxied-redirect.md).

### UDP socket datapath

`ebpf.udp_socket` is off by default. To enable it on a Linux desktop, merge
these TOML settings into your existing configuration and restart. Keep your
inbound, outbounds and rules. `tun.enable` remains the capture switch.

```toml
[tun]
enable = true

[ebpf]
enable = true
udp_socket = true
interfaces = []
local_tcp = false
require = false
```

UDP sockets need no LAN interface or compiled rules. Optional `local_tcp = true`
still needs a safe DIRECT plan. If UDP socket setup fails, xudao logs the reason
and retries with UDP on `/dev/net/tun`. To prevent this fallback,
set `require = true`. Every requested eBPF path must then start.

Socket mode needs `CAP_NET_RAW` for replies. Check `INPUT` filtering and the
[firewall and routing requirements](docs/config.md#udp-socket-datapath).
Look for `eBPF UDP socket datapath started` to confirm activation.

### TCP socket datapath

`ebpf.tcp_socket` is off by default and Linux-only. To deliver local TCP
without a compiled CIDR plan on a Linux desktop, merge these settings and
restart. Keep your inbound, outbounds and rules.

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true   # optional, keeps UDP off the TUN too
interfaces = []
local_tcp = false
require = false
```

`tun.enable` is the capture switch. TOML and mihomo YAML also accept
`tcp-socket`, and an explicit TOML value including `false` overrides included
YAML. TCP sockets need no LAN interface, no compiled rule plan and no
`local_tcp` admission. TCP-only socket mode still creates the hybrid UDP TUN.
Set `udp_socket = true` as well to keep UDP off the TUN.

After optional `local_tcp` DIRECT admission, nftables sets and verifies a
[reserved conntrack label signature](docs/config.md#tcp-socket-datapath)
before skipping REDIRECT. `ct mark 0x40` is diagnostic. Eligible local TCP
packets carry the exact skb mark `0x41` to `lo`. The TCX program `xudao_tcp_sock`
uses `bpf_sk_assign` for ordinary SYNs with no matching socket. Prerouting
TPROXY handles wildcard listener collisions, other misses and established
traffic. IPv4 options and IPv6 extension headers take REDIRECT in OUTPUT.
Both socket paths preserve the original tuple and report `IN-TYPE` as `Redir`.
SYNs require the daemon's UID. Only established non-SYNs matched by TPROXY
can proceed without socket credentials, which may be missing before `accept()`.

Look for `eBPF TCP socket datapath started`. With `require = false`, TCP setup
failure logs `ebpf.tcp_socket.fallback` and xudao retries with REDIRECT
independently of UDP. Losing the TCX link logs `E_TCP_SOCKET_LINK` and causes a
nonzero exit. On restart without TCP sockets, `stale_tcp` reads the labels to
block retries that could skip REDIRECT. There is no coverage while the service
is stopped.

```sh
sudo bpftool net show dev lo
sudo nft list table inet xudao
```

The nftables comments `xudao tcp socket assigned`, `xudao tcp socket fallback`,
`xudao tcp socket established` and `xudao tcp socket drop` count TCX SYNs,
TPROXY SYNs, established non-SYNs delivered by TPROXY and rejected requests.
Later filters can still drop packets.

## UDP support

The userspace UDP core is exposed by `xudao_proxy::udp`. A datapath creates a
`UdpFlow` and two bounded channels (256 datagrams each); `Engine` applies fake-IP
and real-IP-to-domain mapping, evaluates rules with `Network::Udp`, and opens the
selected outbound's UDP session. Flows expire after 60 seconds without a datagram
or reply. On Linux, the TUN and transparent socket backends use
[shared queue budgets](docs/config.md#linux-transparent-udp-queues) of 32 MiB
for ingress and 16 MiB for replies, including captured DNS.

SOCKS-enabled inbounds (mixed or SOCKS-only) also bind a UDP relay on the same
listen address and port as the TCP listener and accept `UDP ASSOCIATE` (command
0x03). The relay parses RFC 1928 UDP datagrams, rejects `FRAG != 0`, invalid
reserved bytes, unsupported address types, and datagrams larger than 65535
bytes, and demultiplexes one association into at most 64 per-destination
`UdpFlow` sessions with bounded channels. Replies carry the destination address
in their SOCKS5 UDP header so the client sees the remote source; the association
closes with its TCP control connection or after 60 seconds without traffic.
HTTP-only inbounds never bind UDP and reject SOCKS handshakes. The engine's
rule, fake-IP, real-IP-to-domain mapping, and QUIC-sniffing paths apply as they
do for any other UDP flow.

| Outbound    | UDP support                                                                             |
| ----------- | --------------------------------------------------------------------------------------- |
| `DIRECT`    | Yes: marked ephemeral socket, targets tried in resolver order                           |
| SOCKS5      | Yes: UDP ASSOCIATE, no-auth and username/password                                       |
| Shadowsocks | Yes: legacy AEAD and 2022 (AES-128/256-GCM, ChaCha20-Poly1305); single base64 PSK       |
| Hysteria2   | Yes: QUIC datagrams via `rsteria2`                                                      |
| TUIC v5     | Native QUIC DATAGRAM with bounded fragmentation. [Guide and wire test](docs/tuic-v5.md) |
| SSH         | No. TCP `direct-tcpip` only                                                             |
| VLESS       | Mihomo `udp: true` uses XUDP for ordinary VLESS and REALITY Vision, including UDP/443.  |
| VMess       | Yes: command 0x02, one AEAD chunk per datagram                                          |
| Trojan      | Yes: command 0x03 over the configured stream transport, 8192-byte maximum               |
| HTTP        | TCP CONNECT only. UDP returns an unsupported error                                      |

Trojan UDP opens an association over the configured transport and sends one
SOCKS5-addressed frame per datagram with its address, big-endian length, CRLF,
and payload. Frames are capped at 8192 bytes and are never split;
larger datagrams fail instead of being fragmented.

Shadowsocks 2022 UDP supports `2022-blake3-aes-128-gcm`,
`2022-blake3-aes-256-gcm`, and `2022-blake3-chacha20-poly1305`. The password is a
single base64 PSK; multi-user EIH identities are not implemented. Legacy AEAD UDP
keeps its existing path.

VMess UDP uses command 0x02 and one AEAD chunk per datagram. Zero-length
datagrams cannot be represented (an empty chunk ends the session), payloads are
limited to 65,519 bytes, and the 16-bit chunk counter caps each direction at
65,536 datagrams per session.

SOCKS5 UDP replies with `FRAG != 0` are rejected. For each Hysteria2 QUIC connection, the
proxy dialer applies the configured outbound mark and Linux egress interface
or obtains Android VPN protection before binding the UDP socket. Port hopping
changes the destination port on that socket. TCP streams and UDP sessions
share the authenticated connection.
See [the Hysteria2 configuration reference](docs/config.md#hysteria2-port-hopping).

The [TUN reader](docs/adr/0002-hybrid-linux-datapath.md) drops IP fragments and
IPv6 extension headers. Oversized TUN replies rely on kernel fragmentation.
[Raw socket replies](docs/adr/0048-ebpf-udp-socket.md) must fit the path MTU.

Run the root-only network-namespace tests after building xudao.

```sh
cargo build -p xudao
sudo tests/netns/udp_hybrid.sh
sudo tests/netns/tproxy_dns.py
```

The hybrid test covers DNS hijack, DIRECT and SOCKS5 UDP through fake-IP,
mixed-inbound TCP, local and forwarded IPv4 and IPv6 transparent TCP, IPv6 UDP,
IPv6 DNS bypass with a v4-only DNS listener, IPv6 UDP route conflict rollback
and retry, IPv4-only fallback, and shutdown cleanup.
The standalone test checks IPv4 and IPv6 DNS redirect and bypass over TCP and
UDP with TUN disabled, including ephemeral ports, IPv6 link-local UDP replies,
and shutdown cleanup. The same harness is available as the ignored Cargo test
`netns_tproxy_dns` with `XUDAO_NETNS_E2E=1`.

The manual namespace job includes UDP GSO, TCP admission and interface pinning.
Run [HTTP/3 and UDP pressure checks](docs/engineering.md#http3-and-udp-pressure)
separately. Both cover socket and TUN capture. HTTP/3 needs `curl` with HTTP3
support and the private origin executable in `XUDAO_HTTP3_PEER`. UDP pressure
uses 1,200-byte payloads with 64 clients for per-flow slots or 128 for the
shared ingress budget across reload. The check requires `udpQueues` unless
`--baseline` is set for an older build.

## Configuration

- `examples/minimal.toml` uses the native TOML format.
- `examples/minimal.yaml` uses the mihomo-compatible YAML frontend.
- `examples/tun.toml` starts the Linux hybrid datapath from native TOML.
- `include = "mihomo.yaml"` layers native TOML over one local mihomo profile.
  See [Mihomo YAML include](docs/config.md#including-one-mihomo-yaml-file).
- On Linux, set `interface_name` under `[general]` in TOML or top-level
  `interface-name` in YAML to [pin outbound proxy and DNS sockets](docs/config.md#linux-outbound-interface).
  Pin changes apply to new flows on reload, even without a TUN.
- Schema and compatibility notes: [`docs/config.md`](docs/config.md).
- The mihomo compatibility corpus lives in `tests/compat/mihomo/` and covers
  the documented frontend subset, including `hosts` maps. Run it with
  `cargo xtask compat --suite mihomo`. Fixtures are self-contained (HTTP
  provider caches are committed) and need no network, root, or eBPF support.

Health-checked groups accept optional `url`, `interval` (seconds or a duration
string such as `"5m"`), `timeout` (milliseconds), `expected-status`,
`max-failed-times`, `lazy`, and `tolerance` (milliseconds, `url-test` only) for
`url-test`, `fallback`, and `load-balance`. Defaults are the mihomo health-check
URL, 300 seconds, a 5000 ms timeout, any 2xx status, a failure threshold of 1,
and 50 milliseconds.

`max-failed-times` counts consecutive failures per member and resets on success;
`fallback`, `url-test`, and `load-balance` skip members that reached the
threshold. `lazy: true` approximates mihomo: the group stays idle until route
resolution or an API query first uses it, then runs an immediate check and polls
normally. A group without a `url` inherits unset health-check fields from the
first enabled provider in its `use:` list.

A proxy provider's `health-check` schedule applies to all its nodes. Lazy
providers begin on first route or health query, including use of a group that
shares their checks. Groups reuse provider results when the URL, timeout, and
expected status match and the provider schedule covers the group's cadence and
activation. A group that needs a separate check uses its own result for routing.
See [Configuration reference](docs/config.md#5-mihomo-yaml-frontend).

HTTP and file providers refresh at their configured positive `interval`, with a
60-second minimum. A missing or zero interval leaves manual PUT available.
Each update validates the named provider against active peers. Changed HTTP
content replaces its cache atomically with mode `0600` after validation. A
failed fetch or validation preserves the last good cache and routes.

Set `proxy` to choose the download route. Cold startup can download a missing
cache through a static outbound or through nested `select` groups that
initially select one. File providers poll modification time and length. The scheduler watches up to 512 files and checks at most 64
per iteration. [Live provider updates](docs/provider-live-updates.md) · [HTTP provider download routing](docs/provider-fetch-routing.md)

Native TOML rule providers support `type = "http"` with `url`, `interval`
(seconds or a duration such as `30s`, `5m`, or `1h`), `proxy`, and `header`
(a map of header names to strings or lists), in addition to `type = "file"`.
`path` is the cache path for HTTP providers.

Both frontends configure Linux attribution with `find-process-mode` (or
`find_process_mode` under `[general]` in native TOML). `off` disables
attribution; `strict` (the default) resolves only when a loaded rule needs UID
or process metadata. `always` resolves every TCP connection and transparent UDP flow,
while the `/proc` scan still runs only when process rules exist. Both
frontends support `UID`/`PROCESS-*` rules. UID works for local TCP
and transparent UDP. Process name/path are best-effort and require `/proc` readability
(same UID, or root/`CAP_SYS_PTRACE`). Forwarded or container traffic and SOCKS
UDP have no attributable tuple, so those conditions evaluate false and the
connection continues. See
[`docs/config.md`](docs/config.md#56-process-and-uid-attribution-linux).

## Protocol interop tests

Loopback tests cover VLESS HTTP/1.1 camouflage with GET and POST, including the
initial request body and subsequent raw traffic. An in-process HTTP/2 server
with a self-signed TLS certificate tests ALPN, flow control, HTTP/2 PUT, and
gRPC framing and trailers. Run `bash tests/interop/run-h2-go-peer.sh` for an
independent Go TLS peer that checks VLESS and VMess PUT handshakes, payloads
and half-close. Mihomo implements H2 PUT only as a client. Its config corpus
covers all three transports. [Go peer](tests/interop/run-h2-go-peer.sh) · [In-process HTTP/2 tests](crates/xudao-proxy/src/http2/tests.rs)

Run the protocol interop suite against real mihomo listeners to exercise
VMess/VLESS/Trojan TCP, TLS, WebSocket, and gRPC, sing-mux `smux`, `h2mux`, and `yamux`,
and UDP.

```sh
./tests/interop/run-mihomo.sh
```

The focused `h2mux` and `yamux` tests open two overlapping streams to distinct
echo targets on one authenticated connection. Each exercises seven TCP/TLS and
WebSocket configurations with padding enabled and disabled. The Yamux cases
also verify that the peer can return data after the client half-closes.

```sh
./tests/interop/run-mihomo.sh --exact mihomo_reference_h2mux_interop
./tests/interop/run-mihomo.sh --exact mihomo_reference_yamux_interop
```

The script starts `/usr/bin/mihomo` with a temporary `-d` directory and loopback
ports 21001-21015, then runs the Rust integration test with
`XUDAO_MIHOMO_REFERENCE=1`. The gRPC cases cover VMess (cleartext and TLS),
VLESS (TLS), and Trojan (TLS) against mihomo's gun server on ports 21012-21015.
The full suite checks that a Trojan gRPC stream reaches EOF after a complete
message when mihomo closes without status trailers. Set `MIHOMO_BIN` to use a
different binary.

The loopback VLESS wire fixture compares ClientHello captures over TCP and
HTTP/1.1 WebSocket and checks certificate validation, TCP and XUDP echo, UDP/443 with Vision,
and rejection of incorrect public keys and short IDs. The fixtures generate
test keys locally. The REALITY reference uses Mihomo as both client and server.
[VLESS wire fixture](tests/interop/run-vless-wire.py) · [Mihomo REALITY reference](tests/interop/run-mihomo-reality.py)

The `compat` CI job runs `cargo xtask compat --suite mihomo` to load each
scenario's `config.yaml` through `xudao-config` and check its behavior offline.
The workspace suite also uses the GeoSite fixture to test a rejected reload
and a subsequent successful retry.

## Geo data

Native TOML can specify the standard V2Ray databases used by `GEOIP` and
`GEOSITE` rules.

```toml
[general]
geoip_path = "/path/to/geoip.dat"
geosite_path = "/path/to/geosite.dat"
```

For mihomo YAML, place `GeoIP.dat` and `GeoSite.dat` (or lowercase
`geoip.dat`/`geosite.dat`) in the `-d` data directory or the working directory,
or set `XUDAO_GEOIP_PATH` / `XUDAO_GEOSITE_PATH`. Explicit native TOML paths and
environment variables take precedence over data-directory discovery.
`GEOIP,LAN` and `GEOIP,PRIVATE` use built-in private ranges. GEOSITE supports
exact, suffix, keyword, and regex entries; `GEOSITE,code@attr` filters entries
by attribute before compilation. Regex entries use Rust regex syntax and are
bounded per code and attribute selection (512 entries, 2 KiB per pattern,
64 KiB combined). Invalid, unsupported, or oversized selections fail
configuration validation with `E_GEOSITE_REGEX` and the affected code; a failed
reload preserves the active snapshot. Each configured code has a compact matcher
shared across references. [Geo data configuration](docs/config.md#geo-data) · [ADR 0017](docs/adr/0017-bounded-geosite-regex.md)

If discovery finds no database for a routing rule, the loader warns and leaves
the rule unexpanded. `check` rejects that configuration. A cold Linux `run` can
defer a configured download that times out, cannot connect, or receives an
error response, suspend dependent top-level rules, and retry through the
running proxy. If only DNS `nameserver-policy` or `fake-ip-filter` entries need
the missing GeoSite database, the resolver warns, skips those entries, and
keeps the other DNS patterns. An explicit path to an unreadable database fails
validation when used.

On Linux, `run`, `check`, and SIGHUP can fetch required databases from sources
configured in mihomo YAML when local copies are unavailable. [Automatic acquisition on Linux](docs/config.md#automatic-acquisition-on-linux)

## Control API

Enable the API with an `[api]` block:

```toml
[api]
listen = "127.0.0.1:9090"
# secret = "change-me"
```

```sh
curl http://127.0.0.1:9090/version
curl http://127.0.0.1:9090/configs
curl http://127.0.0.1:9090/proxies
curl http://127.0.0.1:9090/group
curl http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/providers/proxies
curl http://127.0.0.1:9090/providers/proxies/subscription
curl http://127.0.0.1:9090/providers/rules
curl http://127.0.0.1:9090/providers/rules/ads
curl -X PUT http://127.0.0.1:9090/providers/proxies/subscription
curl -X PUT http://127.0.0.1:9090/providers/rules/ads
curl http://127.0.0.1:9090/rules
curl http://127.0.0.1:9090/connections
curl http://127.0.0.1:9090/memory
curl 'http://127.0.0.1:9090/dns/query?name=example.org&type=AAAA'
curl -X POST http://127.0.0.1:9090/cache/dns/flush
curl -X POST http://127.0.0.1:9090/cache/fakeip/flush
curl -X DELETE http://127.0.0.1:9090/connections
curl -X PUT -H 'Content-Type: application/json' \
  -d '{"name":"proxy"}' http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/proxies/GLOBAL
curl -X PUT -H 'Content-Type: text/plain;charset=UTF-8' \
  -d '{"name":"auto"}' http://127.0.0.1:9090/proxies/GLOBAL
curl -X PATCH -H 'Content-Type: application/json' \
  -d '{"mode":"global"}' http://127.0.0.1:9090/configs
curl 'http://127.0.0.1:9090/proxies/DIRECT/delay?url=http://www.gstatic.com/generate_204'
curl 'http://127.0.0.1:9090/group/auto/delay?url=http://www.gstatic.com/generate_204'
curl http://127.0.0.1:9090/providers/proxies/subscription/healthcheck
```

`GET /configs` reports the dashboard-relevant general settings: `mode`,
`log-level`, `port` (the HTTP inbound), the xudao `http-port` alias for the same
port, `socks-port`, `mixed-port`, `allow-lan`, `bind-address`, `ipv6`,
`unified-delay`, `tcp-concurrent`, `find-process-mode`, `interface-name`,
`routing-mark`, and `sniffing`. `secret` is never returned. `tun`,
`redir-port`, and `tproxy-port` are not reported because the engine does not
expose runtime TUN state and the hybrid transparent inbound cannot distinguish
REDIRECT from TPROXY.

`GET /group` lists the active proxy groups in a `proxies` array.
`GET /group/<name>` returns one group by its exact name. Both routes accept a
trailing slash.
`/proxies` and `/providers/proxies` report the same `alive`, `delay`, and
recent `history` for each provider node. `/proxies` includes `icon` for groups
that set one. Groups also carry `type`, `now`, `all`, `alive`, `delay`, and
`history`. A group's delay and history reflect its currently selected member
because health is recorded per outbound. `GET /proxies/<name>` returns the same object for one
proxy or group and 404s when the name is unknown. `/providers/proxies`,
`/providers/proxies/<name>`, `/providers/rules`, and `/providers/rules/<name>`
expose Clash-compatible provider metadata, including per-node type, liveness,
delay, history, and rule counts. `/rules` returns the configured rules, not
their expanded provider entries: a `RULE-SET`, `GEOSITE`, or `GEOIP` entry is one
rule whose payload is the provider name or geo code, matching mihomo.
`GET /connections` returns a snapshot of tracked connections with byte counters,
routing metadata, and process RSS. A WebSocket upgrade streams the same snapshots
immediately and then every `interval` milliseconds (250–60,000, default 1,000).
On Linux, `tcpAdmission` reports the effective limit, occupied slots including
pending handshakes, and [admission counters](docs/config.md#58-control-api-compatibility).
Linux snapshots also include `udpQueues` with transparent UDP queue limits,
reservations, peaks and drops.
`DELETE /connections` or `DELETE /connections/<id>` cancels tracked TCP and UDP
flows, including pending outbound setup.
`/traffic` is a WebSocket that sends Clash-style
`{"up":<delta>,"down":<delta>}` messages once per second. `/logs` is a
WebSocket that streams `{"type":"info","payload":"..."}` records from the
daemon's tracing log. Each controller has eight WebSocket slots for `/traffic`,
eight for `/logs` and eight shared by `/connections` and `/memory`. Excess
upgrades return HTTP 429. A five-second write timeout closes slow streams.

`GET /proxies/<name>/delay?url=...` runs an on-demand HTTP(S) probe through the
selected route, records a successful result, and returns `{"delay":<ms>}`.
Failures return 504. `GET /group/<name>/delay?url=...` returns a map of member
names to delays, using `0` for failed members or members the probe could not
start before the deadline. Dashboard probes share the 16-probe concurrency
limit with scheduled health checks. Both endpoints accept `timeout` in
milliseconds (1–60,000, default 5,000). A group shares one deadline across
all members, including time spent waiting for a probe slot. `expected`
accepts exact HTTP codes and inclusive ranges separated by `/` or `,`, such
as `200/204,400-404`. Use `expected=*` or `expected=` to accept any status.
Omitting `expected` accepts any 2xx status. Invalid options return 400.

`GET /providers/proxies/<name>/healthcheck` probes every node in a proxy
provider using the provider's health-check URL (or the default health URL) and
returns 204 after the probes finish. Enabled providers also check all their
nodes on an independent schedule. Lazy providers start on first use. PUT on
`/providers/proxies/<name>` or `/providers/rules/<name>` waits for the named
update and returns 204 on success. [Live provider updates](docs/provider-live-updates.md)

`GET /memory` returns one `{"inuse":<resident-bytes>,"oslimit":0}` snapshot on
Linux and Android. A WebSocket upgrade sends the first sample immediately and
then one sample per second. The controller shares process RSS samples between
`/memory` and `/connections`. When a controller secret is configured, dashboards
can pass it as a URL-encoded `token` on WebSocket upgrades. HTTP requests use
`Authorization: Bearer <secret>`. With a secretless controller, cross-origin
browser WebSockets for these two endpoints require an allowed origin.

In `global` mode, new flows use the target shown by `GET /proxies/GLOBAL`.
A configured `GLOBAL` group or outbound keeps its own policy. Otherwise xudao
creates a runtime-only `Selector` containing all other groups and all outbounds,
including `DIRECT` and `REJECT`. Until you choose a member or restore a valid
choice, it uses the first group, then the first proxy, then `DIRECT`.

`PUT /proxies/GLOBAL` works only when `type` is `Selector`. Pick a name
from `all` to change the current member (`now`) without switching modes.
Success returns `200` with `{}`. `PATCH /configs` sets `rule`, `global`, or
`direct` for new flows and returns `204` even if the mode is already active.
Existing flows keep their routes and the configuration file stays unchanged.

Mode changes work after optional eBPF fallback. If the requested mode conflicts
with `ebpf.require = true` or xudao cannot switch safely, PATCH returns
`409 Conflict` and leaves active routing unchanged. Both writes accept
size-limited JSON with `application/json`, `text/plain` (as sent by MetaCubeXD),
or no `Content-Type`. Keep bearer authentication and the CORS allowlist in place.
[Dashboard switching](docs/config.md#dashboard-proxy-selection-and-mode-switching)

Browser dashboards can use the mihomo YAML `external-controller-cors` block:

```yaml
external-controller-cors:
  allow-origins:
    - https://dashboard.example
  allow-private-network: true
```

When configured, allowed origins receive `Access-Control-Allow-Origin` and
`Vary: Origin`, and preflight requests are answered without a secret because
browsers do not attach `Authorization` to preflight. CORS is disabled when the
block is absent, and native TOML does not expose it yet. The API never sets
`Access-Control-Allow-Credentials`. A wildcard origin on a loopback API without
a secret lets any web page read the API; prefer an explicit origin list.

`GET /dns/query?name=example.org&type=A` returns real DNS records from the
current resolver, including its nameserver policy and cache. `type` defaults
to `A`. A DNS reply such as `NXDOMAIN` returns HTTP 200 with the numeric DNS
`Status`. A disabled resolver or failed exchange returns 500. Each controller
admits 16 concurrent queries with a five-second deadline. Invalid input
returns 400 and a full controller returns 429.

`POST /cache/dns/flush` clears ordinary DNS answers and returns an empty 204,
including when DNS is disabled. Live fake-IP mappings and the reservations
from an earlier fake-IP flush survive. Both flush endpoints use the same
bearer and browser-origin checks. [DNS and group API](docs/config.md#58-control-api-compatibility)

`POST /cache/fakeip/flush` clears the current resolver’s domain-to-fake-IP and
reverse mappings and returns `204 No Content`. Established TCP connections and
UDP flows continue. Clients opening a new connection to a flushed address must
resolve the name again. The resolver reserves flushed addresses for at least
one current answer TTL and until any older A answers expire. An eligible A query returns
`SERVFAIL` while the pool has no safe address. On a secretless controller, a
cross-origin browser flush requires an allowed CORS origin. [ADR 0023](docs/adr/0023-fake-ip-cache-flush.md)

Outside loopback, a missing, empty or whitespace-only `secret` triggers the
`[api-secret-blank]` configuration warning in both TOML and mihomo YAML.
Startup continues with the configured listen address and credentials.
With a missing or empty secret, anyone who can reach the API can change
routing without authentication. For `Authorization: Bearer <secret>`, xudao
uses the exact nonempty value, including whitespace.
[Controller access](docs/config.md#controller-and-proxy-access)

## Reload

Send SIGHUP to validate and reload the configuration:

```sh
kill -HUP "$(pidof xudao)"
```

The daemon loads and validates the new file, builds and validates a complete new
routing snapshot, and publishes it atomically without re-executing or restarting
the process. New TCP connections and UDP flows use the new snapshot; established
flows keep the snapshot they started with. Rules, outbounds, proxy groups, DNS
nameservers and policies on the same listen address, sniffer settings, mode, geo
data, provider definitions, and the eBPF rule-map plan apply in process.
Connection tracking, health history, real-IP associations and valid selector
choices survive.

When both configurations use fake-IP with the same IPv4 network and prefix
length, the Linux daemon keeps eligible mappings, the allocation cursor and
unexpired address reservations. `profile.store-fake-ip` controls disk persistence only.
Provider-only and scheduled geo updates share the live allocator. [Reload details](docs/config.md#57-in-process-reload)

Reload pauses new forwarded TC and local TCP DIRECT decisions before publishing the
userspace snapshot. Only `rule` mode can activate an eligible kernel plan.
UDP socket delivery stays active across [rule reloads](docs/config.md#57-in-process-reload).
The fast path section describes eligibility, degraded publication and flow retention.

Invalid reloads keep the previous snapshot and log the error. Restart the daemon
to change `max_tcp_connections` or any of the following settings.

- the set, names, listen addresses, or protocols of non-transparent inbounds;
- the set, names, listen addresses, or `block_quic` of transparent inbounds;
- any `tun` change;
- any `[ebpf]` change (`enable`, `interfaces`, `require`, `max_rules`,
  `local_tcp`, `udp_socket`, or `tcp_socket`);
- enabling/disabling the DNS listener or changing its listen address;
- a change to the derived outbound socket mark.

API listen-address or secret changes are rejected before reload; the tracing
log-level filter is installed once, so a `log-level` change is reported through
the API but takes effect only after a process restart.

Provider updates serialize with SIGHUP. Each update uses the active provider
definitions and validates its dependent routes and groups. [Live provider updates](docs/provider-live-updates.md)

## Documentation

- [Architecture](docs/architecture.md)
- [Engineering](docs/engineering.md) · [Opt-in Linux tests](docs/engineering.md#opt-in-linux-tests)
- [Configuration](docs/config.md)
- [Internationalization](docs/i18n.md)
- [Licensing](docs/licensing.md)

## License

GPL-3.0-only. See [`LICENSE`](LICENSE).
