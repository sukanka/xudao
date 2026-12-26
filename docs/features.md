# Features and protocol support

[README](../README.md) · [Chinese (Simplified)](i18n/zh-CN/features.md)

## What works

- Native TOML configuration and a mihomo-compatible YAML frontend for the
  documented subset, including `-d/--directory` data-directory resolution.
- Mixed inbound listener with SOCKS5 `CONNECT` and `UDP ASSOCIATE`, HTTP
  `CONNECT`, and plain HTTP forward proxying of absolute-form `http://`
  requests.
- Linux proxy listeners share a [TCP limit](config.md#linux-tcp-admission)
  across mixed and transparent traffic. Set `max_tcp_connections` under
  `[general]` in TOML or `max-tcp-connections` at the top level in YAML.
  DNS limits concurrent UDP requests and TCP sessions independently to
  `min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))` each.
- Linux hybrid datapath for transparent TCP and UDP capture (root, nftables +
  iproute2): TPROXY/redirect for IPv4 and IPv6 TCP and a TUN device for UDP;
  replies preserve the original destination. See
  [Transparent mode](linux-capture.md#transparent-mode-linux).
- Optional [UDP socket delivery](linux-capture.md#udp-socket-datapath) captures local and
  forwarded UDP without a TUN.
- Optional [TCP socket delivery](linux-capture.md#tcp-socket-datapath) delivers eligible local
  TCP without a compiled CIDR plan.
- Experimental ABI 3 eBPF fast path, enabled by default in Linux daemon builds,
  on an explicit LAN ingress list. Forwarded DIRECT traffic can bypass capture.
  Eligible forwarded IPv4 UDP for a fixed proxy uses a guarded shortcut to the
  existing TUN relay. Local-output TCP DIRECT is implemented as a separate
  admission ([ADR 0039](adr/0039-local-output-tcp-direct.md)); it is not
  enabled by `interfaces`. See [eBPF fast path](linux-capture.md#ebpf-fast-path-linux).
- DNS service over UDP/TCP with fake-IP, ordered nameserver policies, DoH, DoT,
  and DoQ upstreams, direct/proxy-server resolver lists, `hosts` maps, and
  real-IP-to-domain association for rules. UDP, TCP, DoT, DoH, and DoQ nameservers
  support proxy selectors and endpoint-based routing. [Strict DNS](config.md#strict-dns)
  requires a proxy for client and target lookups, not infrastructure bootstrap.
  Truncated UDP responses retry over TCP through the same outbound.
  Hosts entries support exact names, whole-label wildcards,
  suffixes, and domain aliases up to 16 hops. [DNS hosts](config.md#dns-hosts)
- TCP domain sniffing for bare-IP connections: HTTP/1.x `Host` and TLS
  ClientHello SNI feed domain rules and connection tracking. `parse-pure-ip`,
  `force-dns-mapping`, `override-destination`, port ranges, and `skip-domain`
  are honored; sniffing uses a bounded peek and never consumes relay bytes.
  UDP sniffing extracts SNI from QUIC v1 and v2 Initial packets on configured
  ports, preserving the original datagram and dial address. Explicit DNS ports
  enable first-question routing for plaintext UDP and TCP flows while dialing
  the original resolver. [DNS message sniffing](sniff-dns.md)
- Proxy groups: select, url-test, fallback, and load-balance, with HTTP/HTTPS
  health checks, `default-selected`, `timeout`, `expected-status`,
  `max-failed-times`, `include-all`, `include-all-proxies`,
  `include-all-providers`, `exclude-type`, lazy activation, and API switching
  for select, url-test, and fallback groups.
- [Clash-compatible API endpoints](control-api.md) for dashboards and tooling: proxies and
  groups (including per-name reads and group delay probes), providers, rules,
  `/connections`, `/memory`, `/traffic`, and `/logs` WebSockets, group and mode
  switching, provider updates, latency probes, DNS queries, cache flushes, and CORS.
- `GEOIP` and `GEOSITE` routing with local V2Ray databases. `GEOIP,LAN` and
  `GEOIP,PRIVATE` use built-in ranges. See [Geo data](cli.md#geo-data).
- Outbounds: `DIRECT`, `REJECT`, SOCKS5, HTTP, Shadowsocks (AEAD and 2022),
  Trojan, VLESS, VMess AEAD, Hysteria2, TUIC v5 (QUIC), and optional SSH. Build with
  Rust 1.89+ and `--features ssh` for TCP forwarding with pinned host keys.
  See [SSH configuration](config.md#ssh-outbound).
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
  with `skip-cert-verify` enabled. [Certificate pinning](config.md#hysteria2-certificate-pinning)
  TCP is the default transport. See the
  [transport configuration](config.md#stream-transports)
  and the UDP support matrix below. VMess AEAD, ordinary VLESS, and Trojan can
  share TCP and WebSocket connections across TCP flows when `smux.enabled`
  is true.
  An omitted or empty `smux.protocol` selects `h2mux`. Select `smux` for smux v1
  or `yamux` for Yamux.
  [Multiplexing configuration](config.md#outbound-tcp-multiplexing)
- VLESS TLS supports Chrome 133, Safari 26.3, and iOS 14 ClientHello profiles
  on raw TCP or HTTP/1.1 WebSocket. REALITY Vision carries TCP and XUDP over authenticated
  raw TCP with the Safari and iOS profiles. [VLESS configuration](config.md#vless-tls-profiles-and-reality-vision)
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
  `exclude-filter`, `exclude-type`, `override.udp`, `empty-fallback`, and
  `default-selected` expansion. Enabled
  provider health checks cover every loaded node, including providers with no
  groups. HTTP provider caches are fetched and file providers are polled at
  their configured interval (60-second minimum). A scheduled check or controller
  PUT updates one provider and its dependent routes and groups. HTTP providers
  can select the download outbound. [Live provider updates](provider-live-updates.md) · [Download routing](provider-fetch-routing.md)
- SIGHUP validates and publishes a complete configuration. New flows use it and
  established TCP connections and UDP flows keep the snapshot they started
  with. See [Reload](cli.md#reload) for settings that require a restart.
- Compact compiled `GEOIP`/`GEOSITE` matchers with `no-resolve`, `GEOSITE`
  `@attribute` filtering, and recursive logical-rule support.
- The [Compose app](android-app.md) and VPN library require Android 14 (API 34)
  or later. `VpnService` works without root or an additional kernel version requirement.
- The Rust Android forwarder handles IPv4 and IPv6 TCP and UDP on one cancellable
  TUN duplicate. Ordinary flows reach the embedded core with their original endpoints.
  With DNS enabled, TCP/53 and UDP/53 use protected sockets to the same loopback
  listener. Kotlin owns the original descriptor. [Packet forwarder](android-forwarder.md) · [Socket protection and limits](android-socket-protection.md)
- The Rust embedded engine can start and reload an app-private VPN configuration.
  Local providers refresh within the original directory, and optional DNS listens
  on one loopback port for TCP and UDP. [Private VPN configuration](android-private-config.md) · [Embedded lifecycle](android-native.md#embedded-core-lifecycle)
- On Android, the native TCP and UDP adapters can look up the socket owner's UID
  for flows from an assigned VPN address. Each adapter queries the original
  socket tuple once per eligible flow. If the UID is unavailable, ordinary
  routing continues. [Android connection owner UID](android-owner-uid.md)
- Android host apps can use the Kotlin `:vpn` service library for consent,
  per-app routing and foreground lifecycle handling. The service starts the native
  TCP/UDP/DNS forwarder, reloads private profiles and reports aggregate stats.
  The release AAR can bundle matching JNI libraries and license notices for
  arm64-v8a, armeabi-v7a and x86_64. [Service and host API](android-service.md) · [Build the bundled AAR](android-service.md#bundle-the-native-libraries)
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
- Android release packaging, physical device testing, arm64 execution and
  16 KB page loading still need validation. CI runs smoke and instrumentation
  tests with a debug APK only on the API 34 x86_64 emulator. Protected mode
  blocks remote provider downloads. Proxied DNS needs a dialer eligible for
  the selected route.
- Full Clash dashboard parity.

## UDP support

The userspace UDP core is exposed by `xudao_proxy::udp`. A datapath creates a
`UdpFlow` and two bounded channels (256 datagrams each); `Engine` applies fake-IP
and real-IP-to-domain mapping, evaluates rules with `Network::Udp`, and opens the
selected outbound's UDP session. Flows expire after 60 seconds without a datagram
or reply. On Linux, the TUN and transparent socket backends use
[shared queue budgets](config.md#linux-transparent-udp-queues) of 32 MiB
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
| TUIC v5     | Native QUIC DATAGRAM with bounded fragmentation. [Guide and wire test](tuic-v5.md) |
| SSH         | No. TCP `direct-tcpip` only                                                             |
| VLESS       | Mihomo `udp: true` uses XUDP for ordinary VLESS and REALITY Vision, including UDP/443.  |
| VMess       | Yes: command 0x02, one AEAD chunk per datagram                                          |
| Trojan      | Yes: command 0x03 over the configured stream transport, 8192-byte maximum               |
| HTTP        | TCP CONNECT only. UDP returns an unsupported error                                      |

A proxy-provider `override.udp` only rewrites each node's `udp` flag. It does
not add UDP where the protocol lacks it or act as a global UDP switch. TUIC
rejects `udp: false`.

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
See [the Hysteria2 configuration reference](config.md#hysteria2-port-hopping).

The [TUN reader](adr/0002-hybrid-linux-datapath.md) drops IP fragments and
IPv6 extension headers. Oversized TUN replies rely on kernel fragmentation.
[Raw socket replies](adr/0048-ebpf-udp-socket.md) must fit the path MTU.

Run the root-only network-namespace tests after building xudao.

```sh
cargo build -p xudao
sudo tests/netns/udp_hybrid.sh
sudo tests/netns/tproxy_dns.py
```

The hybrid test covers DNS hijack, DIRECT and SOCKS5 UDP through fake-IP,
mixed-inbound TCP, local and forwarded IPv4 and IPv6 transparent TCP, IPv6 UDP,
dual-stack DNS with an IPv4 primary bind, forwarded UDP/53 queries from port
53, replies and exclusions, IPv6 UDP route conflict rollback and retry,
IPv4-only fallback, and shutdown cleanup.
The standalone test checks IPv4 and IPv6 DNS redirects over TCP and UDP with
TUN disabled, including extra loopback binds, unavailable IPv6 loopback,
ephemeral ports, IPv6 link-local UDP replies and shutdown cleanup. The same
harness is available as the ignored Cargo test `netns_tproxy_dns` with
`XUDAO_NETNS_E2E=1`.

The manual namespace job includes UDP GSO, TCP admission and interface pinning.
Run [HTTP/3 and UDP pressure checks](engineering.md#http3-and-udp-pressure)
separately. Both cover socket and TUN capture. HTTP/3 needs `curl` with HTTP3
support and the private origin executable in `XUDAO_HTTP3_PEER`. UDP pressure
uses 1,200-byte payloads with 64 clients for per-flow slots or 128 for the
shared ingress budget across reload. The check requires `udpQueues` unless
`--baseline` is set for an older build.

## Protocol interop tests

Loopback tests cover VLESS HTTP/1.1 camouflage with GET and POST, including the
initial request body and subsequent raw traffic. An in-process HTTP/2 server
with a self-signed TLS certificate tests ALPN, flow control, HTTP/2 PUT, and
gRPC framing and trailers. Run `bash tests/interop/run-h2-go-peer.sh` for an
independent Go TLS peer that checks VLESS and VMess PUT handshakes, payloads
and half-close. Mihomo implements H2 PUT only as a client. Its config corpus
covers all three transports. [Go peer](../tests/interop/run-h2-go-peer.sh) · [In-process HTTP/2 tests](../crates/xudao-proxy/src/http2/tests.rs)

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

The independent [Mihomo protocol interop workflow](../.github/workflows/protocol-interop.yml)
runs on a GitHub-hosted runner by schedule or manual dispatch. It downloads the
pinned official `v1.19.34` `mihomo-linux-amd64-v1.19.34.gz` asset and verifies
SHA256 `223fab877e5795ce780ba39902e5f0b1113c1256ae244a7160f1165e017e9ccc`
before invoking the existing script for
`mihomo_reference_interop`, `mihomo_reference_http2_interop`, and
`mihomo_reference_grpc_clean_close_interop`. It uploads the interop log and
version metadata. Its result is independent of Release and does not gate
nightly or stable publishing.

The loopback VLESS wire fixture compares ClientHello captures over TCP and
HTTP/1.1 WebSocket and checks certificate validation, TCP and XUDP echo, UDP/443 with Vision,
and rejection of incorrect public keys and short IDs. The fixtures generate
test keys locally. The REALITY reference uses Mihomo as both client and server.
[VLESS wire fixture](../tests/interop/run-vless-wire.py) · [Mihomo REALITY reference](../tests/interop/run-mihomo-reality.py)

The `compat` CI job runs `cargo xtask compat --suite mihomo` to load each
scenario's `config.yaml` through `xudao-config` and check its behavior offline.
The workspace suite also uses the GeoSite fixture to test a rejected reload
and a subsequent successful retry.
