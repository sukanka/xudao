# Configuration

Status: draft. The TOML schema is not final; lock it with an ADR before treating
it as stable.

[Simplified Chinese guide](i18n/zh-CN/config.md) · [Installed examples](../INSTALL.md#prepare-the-service-configuration) · [Check a file](#3-format-selection)

## Choose a starting point

- **New config:** [minimal TOML](../examples/minimal.toml) listens on loopback and routes via `DIRECT`.
- **Look up an option:** [full annotated TOML](../examples/full.toml) keeps the same loopback-only, `DIRECT` setup. Optional examples, including those requiring external data, are commented out.
- **Existing profile:** [minimal YAML](../examples/minimal.yaml) · [mihomo compatibility](#5-mihomo-yaml-frontend) · [include one local YAML file](#including-one-mihomo-yaml-file).
- **Linux capture:** [hybrid TUN](../examples/tun.toml) · [explicit TPROXY](../examples/tproxy.toml) · [prerequisites](linux-capture.md).

Copy the settings you need into a private file, replace placeholders and put
specific rules before the catch-all `match`. When using `include`, omit TOML
`rules` to keep the YAML rules: even one `[[rules]]` replaces the entire list.

## Find a setting

- **Listeners and access:** [native tables](#4-native-toml) · [controller and proxy ports](#controller-and-proxy-access) · [TCP limits](#linux-tcp-admission)
- **Routing:** [outbounds](#proxy-types-and-transports) · [rules](#routing-rules) · [rule providers](#rule-providers) · [proxy providers and groups](#proxy-providers-and-groups) · [Linux domain routing](#linux-domain-routing) · [process and UID](#56-process-and-uid-attribution-linux)
- **DNS and data:** [strict DNS](#strict-dns) · [resolver and fake-IP](#52-dns-resolver-and-engine-integration) · [hosts](#dns-hosts) · [sniffing](#53-domain-sniffing-and-plain-http-forwarding) · [Geo data](#geo-data)
- **Linux networking:** [outbound interface](#linux-outbound-interface) · [UDP](#54-udp-relay) · [TUN](#55-tun-datapath-mapping-linux) · [eBPF](#41-ebpf-fast-path)
- **Apply changes:** [validation](#7-validation) · [reload or restart](#57-in-process-reload) · [control API](#58-control-api-compatibility)

## 1. Goals

- **Native TOML is canonical** for new deployments and for xudao-specific
  features.
- **mihomo YAML is a compatibility frontend**: supported mihomo configurations
  load without manual rewriting.
- Both formats map into one canonical in-memory model. No component may branch on
  the source format.
- Validation happens before any socket, route, or eBPF state is changed.
- Reload builds and validates a complete new snapshot, then publishes it
  atomically. An invalid reload keeps the previous configuration; new flows use
  the new snapshot and established flows keep the one they started with.

"Compatible mihomo YAML subset" means the documented set of fields and semantics
implemented by xudao. It is not a promise to silently emulate unimplemented
features:

- Unknown keys produce warnings.
- A known key that requests an unsupported active feature fails with a clear
  error and the config path.
- Security-sensitive keys fail closed. The [controller secret](#controller-and-proxy-access)
  is optional.

## 2. Pipeline

```text
TOML frontend ─┐
               ├─> canonical model ─> validate ─> compile rules/DNS ─> snapshot
mihomo YAML ───┘
```

The canonical model contains:

- general settings, mode, log level;
- inbounds (mixed, SOCKS, HTTP, TUN, transparent);
- outbounds and transports;
- proxy groups;
- rules and rule providers;
- DNS policy;
- API settings;
- datapath/TUN settings;
- xudao extensions.

Identifiers (proxy names, group names, rule-provider names) are preserved from
the source where possible so the API and subscriptions remain compatible.

## 3. Format selection

`check` and `run` select native TOML for `.toml` and mihomo YAML for `.yaml`
or `.yml`. Keep that extension on working copies. From the repository root:

```sh
xudao check --offline --strict -f examples/full.toml
xudao check --offline --strict -f examples/minimal.yaml
```

Point `-f` at your edited file before running it. `--offline` uses only local
files and existing caches, without downloads or writes. Missing required data
fails the check. `--strict` treats configuration load warnings as errors.
For the [packaged service](../INSTALL.md#check-and-start-when-ready), check as
`xudao` with the unit's working directory and `-d` path.

## 4. Native TOML

This schema sketch enables capture and contains placeholders. For a runnable
example without capture, use the [annotated reference](../examples/full.toml).

```toml
version = 1

[general]
mode = "rule"          # rule | global | direct
log_level = "info"

[api]
listen = "127.0.0.1:9090"
secret = "${XUDAO_API_SECRET}"

[inbounds.mixed]
listen = "127.0.0.1:7890"

[tun]
enable = true
device = "xudao0"
stack = "mips"
auto_route = true
auto_redirect = true
dns_hijack = ["any:53"]
mtu = 1500

[inbounds.tproxy]
listen = "0.0.0.0:7891"
transparent = true

[outbounds.socks]
type = "socks5"
server = "127.0.0.1"
port = 1080

[outbounds.proxy]
type = "shadowsocks"
server = "example.com"
port = 8388
method = "2022-blake3-aes-128-gcm"
password = "${SS_PASSWORD}"

[outbounds.vmess]
type = "vmess"
server = "example.com"
port = 443
uuid = "00000000-0000-0000-0000-000000000001"
alter_id = 0                 # only AEAD (alter_id = 0) is supported
cipher = "auto"             # auto | aes-128-gcm | chacha20-poly1305
tls = true
sni = "example.com"
skip_cert_verify = false
ws = { path = "/vmess", host = "example.com" }

[outbounds.trojan]
type = "trojan"
server = "example.com"
port = 443
password = "${TROJAN_PASSWORD}"
sni = "example.com"
ws = { path = "/trojan" }

[outbounds.vless]
type = "vless"
server = "example.com"
port = 443
uuid = "00000000-0000-0000-0000-000000000002"
tls = true
sni = "example.com"
ws = { path = "/vless", headers = { "X-Example" = "value" } }

[proxy-groups.select]
type = "select"
proxies = ["proxy", "direct"]

[[rules]]
type = "domain-suffix"
value = "example.com"
target = "proxy"

[[rules]]
type = "match"
target = "direct"

[dns]
enable = true
listen = "127.0.0.1:1053"
mode = "redir-host"
cache_algorithm = "lru"
nameservers = ["1.1.1.1:53", "8.8.8.8:53"]

[dns.hosts]
"printer.lan" = "192.0.2.10"
"dual.example" = ["192.0.2.11", "2001:db8::11"]
```

`inbounds.tproxy` is Linux-only and needs root or equivalent capabilities,
`nft` and `iproute2`. Forwarded TCP uses TPROXY and local TCP defaults to
OUTPUT REDIRECT for IPv4 and IPv6. A standalone transparent inbound also handles
eligible local UDP DNS. Set `tun.enable` to capture general UDP through the
[default TUN](#55-tun-datapath-mapping-linux) or [UDP sockets](#udp-socket-datapath).
Only the TUN path needs `/dev/net/tun`.

With `dns.enable`, a Linux transparent inbound or `tun.enable` redirects
eligible local TCP/53 and UDP/53 on both IPv4 and IPv6. This is independent of
[`dns.strict`](#strict-dns) and the [forwarded DNS selectors](#55-tun-datapath-mapping-linux).
Without transparent capture only the configured DNS address is bound.

Keep `dns.listen = "127.0.0.1:1053"` for local use. With capture, xudao keeps
that bind and adds missing TCP and UDP sockets on `127.0.0.1` and `::1` at the
same port. It never adds a wildcard. A configured wildcard or LAN address
remains exposed. Port `0` lets Linux choose one shared port for capture.

Reserve the port for **both protocols on both loopbacks**. For example, another
service on `[::1]:1053` can now prevent startup even with an IPv4 `dns.listen`.
A bind conflict or permission error aborts startup and releases partial binds;
`check` cannot detect it. Free the port or choose another and restart. If a
loopback family is unavailable (for example `::1` is disabled), capture can
start with the other family. Uncovered local DNS is dropped, not sent to the
original resolver. Check the startup log for IPv4 and IPv6 coverage. With the
listener above and both stacks available, test `dig @127.0.0.1 -p 1053 example.org A`
and `dig @::1 -p 1053 example.org A`, then repeat each with `+tcp`.

The DNS TCP listener handles multiple two-byte length-prefixed requests per
connection, with a 10-second idle timeout while waiting for the next request.
The resolver records a TTL-bounded IP-to-domain map. `nameservers` accepts bare
IPs, `udp://`, `tcp://`, DoT (`tls://`), DoH (`https://`), DoQ (`quic://`),
`system` and [local `rcode://` responses](#dns-upstream-routing).
Truncated UDP answers are retried over TCP. Fake-IP mode maps allocated addresses
back to their domains before routing and dialing, so rules and outbounds see the
domain.

`block_quic` defaults to true for transparent inbounds and drops UDP/443 so
browsers fall back to TCP instead of bypassing the proxy. Set it to false if
QUIC should go direct. A Hysteria2 outbound that can use UDP/443 requires
`block_quic = false`, whether 443 is its base port or a hop port. For per-host
fallback through Hysteria2 or VLESS XUDP that keeps other QUIC paths open, see
[adaptive QUIC fallback](#adaptive-quic-fallback).

### Hysteria2 port hopping

```toml
[outbounds.hy2]
type = "hysteria2"
server = "hy2.example.com"
port = 8443
ports = "20000-20100,30000"
hop_interval = "15s-30s"
password = "${HY2_PASSWORD}"
```

In mihomo YAML, use the same `ports` field and spell the interval
`hop-interval`. Both frontends accept a single integer port or a string with
comma-separated ports and inclusive ascending ranges within 1–65535. `mport`
is an alias. If both keys are present, they must describe the same set.
A supplied hop set replaces `port`, which may then be omitted. A singleton
set always uses that port. With both hop keys omitted, `port` is required and
used for every session. Invalid hop fields fail config validation.

The interval accepts integer seconds or a string such as `"30s"` or
`"15s-1m"`. String endpoints accept `s`, `m`, and `h` suffixes. Omission or a
fixed interval of `0` selects 30 seconds. Other intervals must be at least
five seconds, with the range's upper endpoint at or above its lower endpoint.
The interval applies to sets with multiple ports.

`rsteria2` selects the initial destination port randomly for each new QUIC
connection and samples from the same set at each hop interval. It may select
the current port again. An interval range is sampled anew between hops. The
server must route each candidate port to the same Hysteria2 service. TCP
streams, UDP sessions, and health probes share the authenticated QUIC connection.
Hysteria2 resolves the server hostname through the configured proxy-server
resolver for each new QUIC connection. The proxy dialer opens a UDP socket
for the resolved address and applies the outbound mark, Linux TUN interface
selection or Android socket protection as configured. `rsteria2` uses that
socket for the initial handshake and every hop, with a fixed source port.
A reconnect opens a fresh socket using the current outbound policy.

Translation pending (2026-12-09) for this configuration section.

### Hysteria2 certificate pinning

Set `fingerprint` in the native TOML outbound, mihomo YAML proxy, or proxy-provider node to the SHA-256 digest of the **complete DER-encoded certificate**. For a local PEM certificate, `openssl x509 -in peer.pem -noout -fingerprint -sha256` prints the digest. Copy just the hexadecimal bytes. Both frontends accept 64 hexadecimal digits in either case, optional colons and surrounding whitespace. An omitted field or empty string selects the ordinary TLS policy. Other malformed values fail configuration validation with `[hy2-fingerprint]`. Mihomo uses the separate `client-fingerprint` field for ClientHello profiles. [Mihomo Hysteria2 outbound](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go) · [Fingerprint parser and verifier](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/fingerprint.go)

| Configuration                                 | QUIC handshake requirement                                                                                                                                                                                                      |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Pin omitted, `skip-cert-verify` off (default) | The leaf must pass normal CA and name verification.                                                                                                                                                                             |
| Pin omitted, `skip-cert-verify` on            | The peer must prove possession of its leaf private key. The certificate chain and name are unchecked.                                                                                                                           |
| Pin present, either flag setting              | The pin is the trust decision. An exact leaf match authenticates that certificate directly, including a self-signed certificate. A matching issuer must be sent by the peer and validate the leaf's server-auth chain and name. |

Native TOML spells the flag `skip_cert_verify`. Every mode verifies the TLS handshake signature. A mismatch or invalid pinned chain stops the handshake before the Hysteria2 authentication request, including for TCP, UDP and health checks. Issuer pins check the configured TLS identity, including an IP SAN for an IP identity. Combining a pin with a separate `name-cert-verify` override fails configuration validation with `[hy2-fingerprint-name]`. Rotate the pin when the pinned certificate changes. [Mihomo TLS selection](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/config.go) · [中文](i18n/zh-CN/config.md#hysteria2-证书固定)

### Hysteria2 Fake-IP UDP/443 addresses

When a Fake-IP mapping supplies the domain for an application UDP/443 flow,
xudao selects the outbound first. If it selects Hysteria2, xudao can resolve
the domain once and use one IP address for the entire outbound session.
Rules still match the domain and the client sees replies from the original fake IP.
Explicit domains, real IP addresses, other ports, TCP, isolated `xudao exec`
flows and non-Hysteria2 outbounds are unchanged, as are retries that do not
select a Hysteria2 outbound.

The lookup is bounded to 10 seconds in strict DNS and 1.5 seconds for the
optional non-strict lookup, and adds no new direct DNS queries for the
destination name, while existing infrastructure bootstrap policy still applies.
Strict DNS uses the normal strict target policy and fails the flow with a DNS
error when no address is available. Outside strict mode, xudao checks the
matching `nameserver-policy` list or, if none matches, the configured
`nameservers` list. Every entry must explicitly select a proxy. An ineligible
list, a selector resolving to `DIRECT` or a failed lookup leaves the domain on
the same Hysteria2 server. Socket protection or mark errors abort the flow in
both modes. The configured DNS route selects an outbound that can differ from the
application's Hysteria2 server. A DNS selector that is a shared
`load-balance` group can consume a normal turn. The lookup skips the fake-IP
pool, `0.0.0.0/8`, `100.64.0.0/10`, loopback, unspecified, link-local,
broadcast, multicast, private and IPv6 unique-local addresses. If an `IP-ASN`
rule already resolved the name, the session keeps the domain without a second lookup.
[中文](i18n/zh-CN/config.md#hysteria2-fake-ip-udp443-地址)

### SSH outbound

Build the CLI with Rust 1.89 or newer and `cargo build --locked --release -p xudao --features ssh`.
Embedded engine consumers enable `xudao-core/ssh`. Consumers of the standalone
Android config loader enable `xudao-android/ssh`. Builds without the feature
reject `type: ssh` with `[ssh-feature]` in either frontend.

An SSH outbound opens an RFC 4254 `direct-tcpip` channel to the original TCP
host and port. The regular outbound dialer resolves and connects to the SSH
server with the configured socket mark and protection. The SSH server resolves
destination domains. It must allow local TCP forwarding to the requested target.

```toml
[outbounds.ssh-peer]
type = "ssh"
server = "ssh.example.com"
port = 22
username = "proxy-user"
private_key = "keys/client.openssh"
host_key = ["ssh-ed25519 AAAA..."]
```

```yaml
proxies:
  - name: ssh-peer
    type: ssh
    server: ssh.example.com
    port: 22
    username: proxy-user
    private-key: keys/client.openssh
    host-key: ["ssh-ed25519 AAAA..."]
```

Replace `AAAA...` with the actual public key from a trusted source. List one to
16 OpenSSH public key lines. Comments are optional and ignored for verification.
Multiple pins allow rotation. The optional `host-key-algorithms` list orders and
restricts negotiation to pinned key types. Supported names are `ssh-ed25519`,
`ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`,
`rsa-sha2-256`, and `rsa-sha2-512`. The `rsa` alias enables both RSA SHA-2
signatures with an `ssh-rsa` public key pin. A missing, empty, or invalid pin
list fails validation. There is no TOFU, `known_hosts` lookup, host certificate
trust, or verification bypass.

Supply `password`, `private-key`, or both. With both configured, the client tries
the key first and submits the password if the server still offers password
authentication. Use an Ed25519, ECDSA, or RSA OpenSSH private key (up to 64 KiB).
For an encrypted OpenSSH key, supply `private-key-passphrase`. Up to 64 bcrypt
rounds are supported. Top-level file-based configurations can use an absolute
path or a path relative to the config data directory. Provider nodes, embedded
VPN configurations, and in-memory inputs require inline keys. Quote credentials
as strings. Config debug output and SSH diagnostics redact credential values and
key paths.

The fields in the examples plus `password`, `private-key-passphrase`,
`host-key-algorithms`, and `udp` are the supported SSH fields. Native TOML accepts
underscores or hyphens in `private-key`, `private-key-passphrase`, `host-key`,
and `host-key-algorithms`.
Setting `udp: true` warns. UDP connections always return `[ssh-udp]`. Sessions
are opened per TCP flow, with a limit of 32 per outbound and separate 10-second
deadlines for server dial, handshake, authentication, and channel open.

Unsupported options include `smux`, TLS and `skip-cert-verify`, alternative
transports, `dialer-proxy`, `interface-name`, per-node `routing-mark`, `ip-version`,
`tfo`, and `mptcp`. Agent, keyboard-interactive, certificate and unauthenticated
login, legacy RSA/SHA-1 signatures, DSA, PEM/PKCS#8 and PuTTY private key formats,
shell, command execution, and reverse forwarding are unsupported.
[Mihomo SSH configuration](https://wiki.metacubex.one/config/proxies/ssh/) ·
[ADR 0030](adr/0030-ssh-outbound.md)

Simplified Chinese translation of this section is pending.

### Outbound TCP multiplexing

VMess AEAD, ordinary VLESS, and Trojan can multiplex TCP flows over one or more
connections to a server that supports the selected sing-mux protocol. The
outer proxy request targets `sp.mux.sing-box.arpa:444`. Each logical stream
carries its own destination. These examples enable `yamux` in a native
outbound and a Mihomo proxy node.

```toml
smux = { enabled = true, protocol = "yamux", max_connections = 2, padding = true }
```

```yaml
smux:
  enabled: true
  protocol: yamux
  max-connections: 2
  padding: true
  only-tcp: true
```

| Outbound        | TCP flow transports with `smux`        | UDP flows                        |
| --------------- | -------------------------------------- | -------------------------------- |
| VMess AEAD      | TCP, TLS/TCP, WebSocket, TLS/WebSocket | Dedicated VMess UDP transport    |
| Ordinary VLESS  | TCP, TLS/TCP, WebSocket, TLS/WebSocket | Dedicated VLESS UDP transport    |
| Trojan          | TLS/TCP, TLS/WebSocket                 | Dedicated Trojan UDP transport   |
| Other outbounds | Unsupported                            | Protocol's existing UDP behavior |

Enabled `smux` requires TCP or WebSocket. HTTP/1.1 camouflage, HTTP/2, gRPC,
and VLESS REALITY Vision require a dedicated connection per flow. Enabling
`smux` with any of these fails TOML validation or skips the YAML node with a
warning. A disabled `smux` block is accepted.

| Field (mihomo YAML)        | Behavior                                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`                  | Defaults to `false`.                                                                                                                                                                                          |
| `protocol`                 | Omitted or empty selects `h2mux` in both formats. Explicit options are `h2mux`, `smux` (smux v1), and `yamux`.                                                                                                |
| `max-connections`          | Physical connections per outbound, from 1 to 16. Omitted or 0 uses the xudao safety limit of 16.                                                                                                              |
| `min-streams`              | Open another connection when the least loaded session reaches this number of streams and the pool has room. Omitted or 0 uses 1, or the configured `max-streams` when `max-connections` is also omitted or 0. |
| `max-streams`              | Concurrent stream cap per connection, from 1 to 64. Omitted or 0 uses 64. It must be at least `min-streams`.                                                                                                  |
| `padding`                  | Defaults to `false` in both projects. Enables sing-mux session header padding and padding for the first 16 records in each direction.                                                                         |
| `only-tcp`                 | Mihomo defaults to `false` and multiplexes UDP too. Xudao always uses dedicated UDP transports and warns on explicit `false`.                                                                                 |
| `statistic`, `brutal-opts` | `statistic` and `brutal-opts.enabled` default to `false` in both projects. Setting either to `true` requests unsupported physical transport tracking or TCP Brutal.                                           |

Mihomo 1.19.34 applies no physical connection cap when `max-connections` is
omitted or 0. In that mode `max-streams` is the scale-out threshold, and a
busy session triggers a new connection when `max-streams` is also omitted or 0.
With a positive `max-connections`, Mihomo uses `min-streams` to decide when
to grow the pool and ignores `max-streams`. Xudao enforces both configured
caps and honors an explicit `min-streams` with either connection setting.
See [Mihomo's adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/singmux.go)
and the [sing-mux client](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/client.go).

Native TOML also accepts underscores in these field names. An active
unsupported setting fails TOML validation. The YAML frontend skips the
affected proxy with a warning, including provider nodes. Invalid limits fail
validation. The connection cap and per-session stream cap apply together.

The pool prefers the least loaded session with the same dialer context. A dial
fails when the pool has no capacity. All three protocols use TCP keepalive,
check for 60-second idle expiry every five seconds, and retry a failed stream
open once using the configured protocol. Up to 128 opens per outbound can be
pending at once. `h2mux` honors the peer's HTTP/2 stream limit. `h2mux` and
`yamux` return receive credit as the application reads each stream. Yamux uses
a 256 KiB receive window per stream and supports TCP half-close. Smux v1
applies backpressure across the session and closes it if a transport write or
full receive queue stalls for 30 seconds. Active streams on a failed session
lose their connection. A VMess physical session also has the AEAD limit of
65,536 chunks per direction. [ADR 0033](adr/0033-sing-mux-yamux.md)

[Chinese configuration reference](i18n/zh-CN/config.md)

<a id="41-ebpf-fast-path-opt-in"></a>

### 4.1 eBPF fast path

Linux daemon builds enable eBPF by default. Request each path separately.
To inspect kernel capture without loading configuration, use `sudo xudao status`
or `sudo xudao status --json`. See [snapshot limits and exit codes](linux-capture.md#inspect-linux-capture).

| Setting      | Path                                                                     | Fallback with `require = false`      |
| ------------ | ------------------------------------------------------------------------ | ------------------------------------ |
| `interfaces` | Forwarded TC on the listed LAN interfaces                                | Normal capture and userspace routing |
| `local_tcp`  | [Local TCP DIRECT](#local-output-tcp-direct) before TCP socket selection | TCP socket selection or REDIRECT     |
| `udp_socket` | [UDP sockets](#udp-socket-datapath) with TCX on `lo`                     | Retry with UDP on the TUN            |
| `tcp_socket` | [TCP sockets](#tcp-socket-datapath) with TCX on `lo`                     | Normal TCP redirect                  |

[ADR 0010](adr/0010-ebpf-fast-path.md) · [ADR 0012](adr/0012-ebpf-proxied-redirect.md) · [ADR 0038](adr/0038-ebpf-default-linux.md) · [ADR 0039](adr/0039-local-output-tcp-direct.md) · [ADR 0048](adr/0048-ebpf-udp-socket.md) · [ADR 0049](adr/0049-ebpf-tcp-socket.md)

A miss in `local_tcp` continues to `tcp_socket` selection when enabled.
Remaining TCP traffic subject to capture uses REDIRECT.

Build and verify the generic Linux object before building the daemon.

```sh
cargo xtask ebpf build            # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify        # checks the outer object and both nested ELFs
cargo build --locked --release -p xudao
cargo xtask ebpf build --gki      # target/ebpf/xudao-ebpf-gki.o (GKI 6.1)
cargo xtask ebpf verify --gki
```

`xudao-datapath` embeds `XUDAO_EBPF_OBJECT` or `target/ebpf/xudao-ebpf.o` at
build time. A developer build without the default object still compiles and
applies the fallback policy at startup. Older four-map ABI 3 objects still
support classification. Rebuild the object and daemon for UDP or TCP socket delivery.
[Build and verification](engineering.md#2-commands)

The lean CLI build (`--no-default-features`) omits `aya`, the loader, and the
object. The default daemon graph needs Rust 1.98+ for `aya`; `ssh` needs Rust
1.89+. The object build needs a nightly cargo/rustc with matching `rust-src`
and `bpf-linker`; `rustup` is not required.

```toml
[ebpf]
enable = true
interfaces = ["lan0", "eth0"]  # example LAN ingress list
local_tcp = false
udp_socket = false
tcp_socket = false
require = false
max_rules = 16384
```

The mihomo YAML frontend accepts the same settings as a xudao extension.

```yaml
ebpf:
  enable: true
  interfaces: [lan0, eth0]
  local_tcp: false
  udp_socket: false
  tcp_socket: false
  require: false
  max_rules: 16384
```

`interfaces` defaults to `[]`. An empty list skips only the LAN classifier.
There is no interface discovery. Use 1–15 ASCII letters, digits, `_`, `-` or
`.` per name. `lo`, `.`, `..`, the configured TUN device and duplicates are
invalid. `local_tcp`, `udp_socket` and `tcp_socket` default to false. Set
`enable = false` to disable all four paths. Requests left in place generate
warnings.

Each path falls back independently by default (`require = false`). With eBPF
enabled, `require = true` needs at least one request and **every requested
path must start**. A reload that would invalidate a required rule plan is
rejected. Changing any `[ebpf]` setting requires a restart.

#### Forwarded TC

In rule mode, the plan compiles the leading non-overlapping CIDR rules. The
first rule after that run can add a guarded fallback for ordinary forwarded
IPv4 TCP when an exact `DST-PORT` or `NETWORK,tcp` selects built-in `DIRECT`.
CIDR DIRECT keeps its TCP and UDP behavior. UDP that reaches the fallback
uses the active capture path, and `NETWORK,udp` ends compilation.
[IPv4 TCP rules](ebpf-port-rules.md)

A terminal `MATCH,DIRECT` preserves the earlier exceptions. An unsupported or
overlapping predicate ends compilation. Sniffing and fake-IP DNS suspend
this subset. A compiled plan alone does not block
[dashboard mode changes](#dashboard-proxy-selection-and-mode-switching).

A non-default IPv4 CIDR can use `PROXY_UDP4` when its target is a fixed
UDP-capable outbound and the prefix excludes all configured proxy endpoints.
A hostname endpoint prevents verification of this exclusion. Groups, REJECT,
HTTP outbounds, IPv6 proxy prefixes and proxy defaults punt. The IPv4 UDP
shortcut accepts ordinary unicast packets without IP options, fragments,
VLAN tags or segmentation metadata. TCP on a proxy prefix, DNS (either UDP
port 53) and destination UDP port 443 follow normal capture.

- `max_rules` bounds entries per address family, including exceptions. The
  default is 16,384 and the hard cap is 65,536.
- DIRECT uses mark `0x8`. `PROXY_UDP4` uses temporary mark `0x10` and needs a
  live IPv4 TUN relay, IPv4 forwarding and policy rule 110 with table 2024.
  The temporary request bit `0x10` must be reserved exclusively. Foreign
  mark expressions, ingress programs, legacy xtables tables, and netfilter
  ingress or concurrent/earlier prerouting hooks can prevent activation.
  The nft guard uses original conntrack direction, rejects NAT and respects
  the same IPv4 bypass set as ordinary capture. The kernel must support the
  global `membarrier` command for admission and teardown synchronization.
  Failure codes include `ebpf.redirect.route` and `ebpf.redirect.mark_conflict`.
- SIGHUP stages complete maps and pauses new admissions during publication.
  Existing DIRECT conntrack decisions and relay sessions survive. New UDP
  DIRECT flows use the userspace relay until restart. Failure during final
  publication leaves the new userspace snapshot live and reports
  `ebpf.reload.degraded`.
- `eBPF fast path started` lists attached interfaces.
  `eBPF fast path unavailable` gives a failure code. Linux attempts an existing
  list when `enable` is omitted. Set `enable = false` to keep it inactive.

#### Local-output TCP DIRECT

The forwarded TC path and the local-output TCP admission are independent. While
installed, the local hook creates the private `local_tcp_direct` chain and two
jumps in the `inet xudao` output NAT chain, after the existing
mark/DNS/bypass/family gates and before TCP socket selection and REDIRECT. It
uses a mark-free `SOCKET_FILTER` program from the trusted embedded object,
executed by `nft_compat` `xt_bpf` revision 1 with `XT_BPF_MODE_FD_ELF`. It holds a
program FD; it does not use pins or arbitrary paths.

`local_tcp` requires a safe compiled plan with an unconditional DIRECT action
for a literal IPv4 or IPv6 destination. Only ordinary initial SYNs qualify.
The packet must have IPv4 IHL 5 with no options or fragments, or an
IPv6 fixed header with next header TCP, no extension header, and not
IPv4-mapped/malformed. Port 53, UDP, Punt, Proxy, conditional TCP, domain,
process/UID, logical, translated, unknown, fake-IP, sniffing, and first-rule
barrier plans punt. It does not change global `mode`, fake-IP, or sniffing.
IPv6 follows the existing IPv6 TCP capture scope.

The admission sets no `SO_MARK` or skb mark, adds no policy route and does not
change the default route.

LAN TC and local TCP load separate map/state instances from the same trusted object.
The names and ABI match, but the kernel objects and IDs do not; do not treat one
`bpftool` map id as authoritative. On reload, local output stages both new
per-family inner maps into the inactive slot of its own outer map while the old
generation remains usable, then writes zero to its own publication word and
drains before the userspace snapshot swap; it writes the new generation only
after the swap. TC stages and resumes its own instance independently. On a clean
validation rejection before any staging mutation, the previously active scope
should remain unchanged; if staging or barrier state is uncertain, the scope
zeroes/drains and returns traffic to normal capture.

```toml
[ebpf]
enable = true
local_tcp = true
interfaces = []  # local-only request
require = true   # strict for local output
```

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
capabilities, and an 8 MiB memlock limit.

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

A root-only run does not cover this boundary. With these capabilities, a load or
verifier rejection is bounded `ebpf.load.verifier` (4 KiB tail), not
`ebpf.unavailable.cap`; only a permission failure with no verifier log maps to
the latter. Do not add capabilities, raise memlock, or weaken the systemd unit.

Configuration alone, a loaded socket filter, or a rule with zero packets is not
traffic proof. Inspect the private chain after traffic:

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
changed`. Logs and the counter are the observations; do not infer traffic from
configuration or a loaded program. This admission makes no performance claim.

The privileged local fixture passed on this kernel with the `0f514800` binary
and fixture `2fb59c9`. It exercised IPv4/IPv6 literal DIRECT, nonmatching v4/v6
misses through the redirect, TCP/53, UDP and UDP/53 outside the admission, a held
TCP flow across a policy-swapping reload, a later foreign output filter, and
cleanup. It runs in disposable network namespaces, not as a host deployment, and
makes no performance claim. The fixture does not load or unload the optional
modules; it requires `xt_bpf`/`nft_compat` preloaded and skips in optional mode
when they are absent.

The GKI object builds with the `gki` feature. Android GKI 6.1 device validation
and the root helper are pending. The Linux benchmark measures forwarded traffic,
path counters, and daemon CPU time. ABI 3 is experimental. Dedicated-host
repeatability, forwarding CPU cost and the 5% regression gate remain open.
[ABI 3 measurements](ebpf-port-rules.md#measured-run) · [Historical ABI 2 results](ebpf-benchmarks.md#measured-three-mode-run)

#### UDP socket datapath

For an existing Linux desktop configuration, keep your inbound, outbounds and
rules. Merge these settings into the corresponding TOML tables and restart.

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

`tun.enable` is the capture switch. With eBPF enabled, requesting `udp_socket`
without it fails validation (`ebpf-udp-socket-tun`). TOML and mihomo YAML also
accept `udp-socket`. A TOML override takes precedence over included YAML.

UDP sockets need no LAN interface or compiled rules. Set `local_tcp = true`
to request TCP DIRECT as well. It still needs a safe rule plan. With
`require = true`, xudao starts only if every requested path succeeds.

**Before startup**, check for Linux 6.18+ with BTF, TCX, `bpf_sk_assign`,
nftables TPROXY and an active `lo`. The daemon needs `CAP_BPF`, `CAP_NET_ADMIN`
and `CAP_NET_RAW`. Inspect the daemon's network namespace with `nft list ruleset`,
`ip rule` and `ip -6 rule`.

- Captured forwarded UDP goes through `INPUT`. Socket setup rejects restrictive
  `FORWARD` policies and rules that could filter UDP, since delivery would
  bypass them. Check that `INPUT` allows the intended original destinations.
- Socket setup also rejects nftables packet mark writers and possible UDP
  destination rewrites such as DNAT or REDIRECT in `OUTPUT` or `PREROUTING`.
- Check `ip route show table 2023` and `ip -6 route show table 2023`. The table
  must be empty and unreferenced. Policy rules must leave the priority `100`
  lookup `0x1/0x1`, request `0x21` and reply mark `0x4` free of conflicts,
  including overlapping masks.

xudao checks for these conflicts at startup, before activation and every 10
seconds during capture. Changes between checks can still affect delivery.
With `require = false`, xudao rolls back failed socket setup, logs
`ebpf.udp_socket.fallback` and retries with UDP on the TUN. A build without
eBPF logs `ebpf.unavailable.unsupported` and tries the hybrid directly. Both
fallbacks need `/dev/net/tun` and table `2024` routes. If the hybrid fails,
startup fails.
Requesting UDP sockets disables `PROXY_UDP4` even after fallback.

**After startup**, look for `eBPF UDP socket datapath started`. Socket mode
creates no TUN or table `2024` route. Local UDP marked `0x21` reaches `lo` via
table `2023`. TCX changes the mark to `0x1` on successful assignment. Generate
UDP traffic and check `xudao_udp_sock` on `lo` and the `xudao udp socket` counters.

```sh
sudo bpftool net show dev lo
sudo nft list chain inet xudao prerouting
```

`assigned` counts local TCX assignments. `fallback` counts loopback misses
handled by prerouting TPROXY. `forwarded` counts forwarded TPROXY deliveries.
Later filters can still drop packets. If TPROXY cannot select a socket owned
by the daemon's UID, the datagram is dropped. DNS hijack, exclusions, QUIC
policy and LAN DIRECT still apply. The inbound type (`IN-TYPE`) remains `Tun`.
`IN-NAME` and `IN-PORT` retain the transparent inbound name and TCP listen port.

Raw replies use `SO_MARK = 0x4` and preserve the original address and port
without binding low ports. A reply that exceeds the path MTU or fails to send
is dropped. The first send error per family logs `ebpf.udp_socket.reply`.
Rule reloads keep the sockets and live sessions. Losing the TCX link
(`E_UDP_SOCKET_LINK`) or socket capture (`E_UDP_SOCKET_CAPTURE`) causes a
nonzero exit. [Implementation and lifecycle](adr/0048-ebpf-udp-socket.md)

[Chinese reference](i18n/zh-CN/config.md#ebpf-快速路径)

#### TCP socket datapath

For an existing Linux desktop configuration, keep your inbound, outbounds and
rules. Merge these settings into the corresponding TOML tables and restart.

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true   # optional, keeps UDP off the TUN as well
interfaces = []
local_tcp = false
require = false
```

`tun.enable` is the capture switch. With eBPF enabled, requesting `tcp_socket`
without it fails validation (`ebpf-tcp-socket-tun`). TOML and mihomo YAML also
accept `tcp-socket`. An explicit TOML value, including `false`, overrides
included YAML. The option is inert when `ebpf.enable` is off.

TCP sockets need no LAN interface or compiled rule plan and are independent of
`local_tcp` and `udp_socket`. TCP-only socket mode still creates the hybrid UDP
TUN. Set `udp_socket = true` as well to keep UDP off the TUN. With
`require = true`, xudao starts only if every requested path succeeds.

`output_nat` checks DNS, bypass rules, address family, route exclusions and
optional `local_tcp` DIRECT admission first. For eligible unmarked local SYNs
it sets and reads back all 12 reserved conntrack label bits before skipping
REDIRECT. The indices in [`TCP_LABELS`](../crates/xudao-datapath/src/nft.rs) are
`47, 55, 63, 72, 79, 86, 93, 100, 104, 108, 115, 119`. Reserve them across
restarts. Only the full signature establishes ownership. `ct mark 0x40` is
diagnostic. Failed label verification, IPv4 options and IPv6 extension headers
leave REDIRECT in place for traffic subject to capture.

Route OUTPUT sets the exact skb mark `0x41` on original-direction packets of
selected flows. On `lo`, TCX uses `bpf_sk_assign` only for a data-free SYN
with no matching socket. Prerouting TPROXY handles wildcard listener
collisions, other misses and established traffic. Both paths preserve the
original tuple and report `IN-TYPE` as `Redir`. `IN-NAME` and `IN-PORT` keep
the transparent inbound name and port. Forwarded TCP keeps its existing TPROXY
path.

**Before startup**, check for Linux 6.18+ with BTF, an active `lo`, TCX,
`bpf_skc_lookup_tcp`, `bpf_sk_assign`, conntrack labels and nftables TPROXY
and FIB support. TCP socket delivery needs `CAP_BPF` and `CAP_NET_ADMIN`.
UDP socket replies also need `CAP_NET_RAW`.

- Inspect `nft list ruleset`, `ip rule` and `ip -6 rule`. Active legacy
  xtables, foreign skb or conntrack mark writers, conntrack label writers,
  possible TCP tuple rewrites and listener conflicts can prevent activation.
- Check `ip route show table 2023` and `ip -6 route show table 2023`. The table
  must be empty and unreferenced before startup. Keep the priority `100`
  `0x1/0x1` lookup, request `0x41` and reply mark `0x4` free of conflicts,
  including overlapping masks.

**After startup**, look for `eBPF TCP socket datapath started`. Generate traffic
and check `xudao_tcp_sock` on `lo` and the nftables counters.

```sh
sudo bpftool net show dev lo
sudo nft list table inet xudao
```

`xudao tcp socket assigned` counts SYNs assigned by TCX.
`xudao tcp socket fallback` counts SYNs delivered by TPROXY and
`xudao tcp socket established` counts established non-SYNs delivered by TPROXY.
`xudao tcp socket drop` counts rejected requests. Later OUTPUT and INPUT
filters still apply.

Both SYN paths require the daemon's effective UID. A known foreign socket UID
always causes a drop. Before `accept()` or in `TIME_WAIT`, `meta skuid` can be
unavailable. Only an established non-SYN after a successful TPROXY lookup may
proceed without it.

With `require = false`, failed attempts roll back before retry. TCP can fall
back to REDIRECT (`ebpf.tcp_socket.fallback`) while UDP sockets stay available,
or TCP sockets can run with UDP on the TUN. With `require = true`, any requested
failure aborts startup and rolls back owned state. Rule reloads preserve links,
listeners and streams. Changing `tcp_socket` requires a restart.

xudao checks firewall and routing conflicts at startup, before activation and
every 10 seconds during capture. Changes can race with these checks. Loss of
verifiable capture, including link loss (`E_TCP_SOCKET_LINK`) or listener
failure (`E_TCP_SOCKET_CAPTURE`), causes a nonzero exit.

On restart without TCP sockets, a confirmed SYN can skip REDIRECT because its
NAT binding persists. The `stale_tcp` OUTPUT guard reads the full label signature
without writing conntrack and drops matching original-direction TCP packets.
Legacy capture retries without the guard only if the kernel explicitly rejects
the label test as unsupported. There is no coverage while the service is stopped.
[Implementation and lifecycle](adr/0049-ebpf-tcp-socket.md)

[Chinese reference](i18n/zh-CN/config.md#tcp-套接字数据面)

### Stream transports

For VMess, ordinary VLESS, and Trojan, omit the transport table for TCP. All
three support `ws` and `grpc` in the outbound table. VMess and ordinary VLESS
also support `http` and `h2`.

```toml
# HTTP/1.1 camouflage for VMess or VLESS
http = { method = "GET", path = ["/", "/video"], headers = { Host = ["cdn.example.com"], Connection = ["keep-alive"] } }

# HTTP/2 on a different VMess or VLESS outbound
# h2 = { host = ["cdn.example.com", "mirror.example.com"], path = "/stream" }

# gRPC on another outbound
# grpc = { service_name = "example.Service", user_agent = "grpc-go/1.36.0" }

# WebSocket on another outbound
# ws = { path = "/path", host = "cdn.example.com", headers = { "X-Node" = "primary" } }
```

`tls` enables TLS for VMess and VLESS. Trojan always uses TLS. `h2` and
`grpc` require ALPN `h2` over TLS and use prior-knowledge HTTP/2 with
cleartext VMess or VLESS. `sni` (alias `server_name`) takes precedence for the
TLS server name. WebSocket uses its configured `Host` as a fallback. The
remaining transports fall back to `server`. For ordinary TLS,
`skip_cert_verify` (alias `allow_insecure`) explicitly disables certificate
verification and emits a warning at load time.

`http.method` accepts `GET` (default) and `POST`. `http.path` accepts a path or
a list of paths and defaults to `/`. The client selects one path and one value
for each configured header per connection. `http.headers.Host` defaults to the
server host. The transport sets `Content-Length` to the length of the first
proxy write and sends that write as the HTTP/1.1 request body. It strips the
peer's response head and carries subsequent bytes directly in both directions.
`Content-Length`, `Transfer-Encoding`, and `Trailer` are reserved request
headers. The limits are 32 paths, 32 header names, 32 values per header, and
8 KiB across custom header entries and values.

`h2.host` accepts a host or a list of up to 32 hosts. The client chooses one
per connection as `:authority`, defaulting to `www.example.com`. `h2.path` is
a single path and defaults to `/`. The stream uses `PUT` with
`Accept-Encoding: identity` and carries proxy bytes in both HTTP/2 bodies.
The host setting controls HTTP routing. TLS still uses the configured server
name or server host. Both `http` and `h2` treat these settings as URL paths,
so characters such as `?` and `#` are percent-encoded.

`grpc.service_name` sets `/<service>/Tun` and defaults to `/GunService/Tun`.
A value starting with `/` supplies the complete request path. The gRPC
authority uses the configured server name and falls back to the server
endpoint for VMess and VLESS or the server host for Trojan. `grpc.user_agent`
defaults to `grpc-go/1.36.0`. Each connection carries one uncompressed Gun
stream. A peer can finish with `grpc-status: 0` or, like mihomo, close the
HTTP/2 stream without trailers after one or more complete Gun messages.
A partial message or an explicit error status fails the read. The inbound
gRPC message limit is 1 MiB. All three HTTP transports cap inbound headers
at 16 KiB. See [ADR 0016](adr/0016-http2-stream-transports.md) for the wire
behavior and transport boundaries. The `zh-CN` update for Gun EOF is pending.

### VLESS TLS profiles and REALITY Vision

Set `client_fingerprint` in native TOML or `client-fingerprint` in Mihomo
YAML to select `chrome` (Chrome 133), `safari` (Safari 26.3), or `ios`
(iOS 14), following the profiles in Mihomo v1.19.34. Ordinary VLESS supports
these profiles with TLS on raw TCP and WebSocket. Profiled WebSocket uses an
HTTP/1.1 upgrade and offers only `http/1.1` via ALPN. Ordinary Chrome and
Safari profiles offer independently generated `X25519MLKEM768` and `X25519`
key shares.

In YAML, VLESS TLS nodes with an omitted or empty `client-fingerprint`
inherit the configured `global-client-fingerprint`, including nodes loaded
through proxy providers. A nonempty node value takes precedence. On ordinary
VLESS, `none` selects default TLS without a browser profile. Unknown or
incompatible profiles cause the YAML frontend to skip the affected node with
a warning.

Ordinary VLESS TLS verifies the server certificate chain and name against the
built-in WebPKI roots by default, including with a browser profile. Setting
`skip_cert_verify = true` in TOML or `skip-cert-verify: true` in YAML bypasses
chain and name verification and emits a warning. TLS handshake signatures
are still verified.

REALITY Vision requires `tls` enabled on raw TCP, `flow` set to
`xtls-rprx-vision`, a `safari` or `ios` profile, and a valid DNS cover name.
Set `sni` in TOML or `servername` in YAML to specify that name. If omitted,
the `server` hostname supplies it, including for nodes from proxy providers.
An IP address in `server` requires an explicit DNS cover name. REALITY offers
an `X25519` key share and omits `X25519MLKEM768` even with Safari. The public
key is a nonzero 32-byte X25519 key encoded in URL-safe base64 with optional
padding. The optional short ID is an even-length hexadecimal string of up to
16 digits, padded with trailing zero bytes to eight bytes.

REALITY Vision requires peer authentication and a completed TLS 1.3 handshake
before it sends VLESS traffic. Authentication failure closes the connection
without falling back to ordinary TLS. Both frontends ignore the certificate
verification flag when enabled for REALITY, warn with
`[vless-reality-skip-cert-verify]`, and keep otherwise valid nodes usable.
[ADR 0036](adr/0036-vless-reality-client.md)

In mihomo YAML, `udp: true` enables XUDP for both ordinary VLESS and REALITY
Vision. Omitting `packet-encoding` or setting it to `xudp` selects the same
wire format. `udp: false` and omitted `udp` disable UDP on the outbound.
Mihomo 1.19.34 also selects XUDP with `xudp: false` when packetaddr is absent.
`packet-encoding: packet` or `packetaddr`, and a legacy `packet-addr: true`
without `xudp: true`, keep the TCP node and emit `[vless-packetaddr-tcp-only]`.
Native TOML rejects packetaddr. It accepts `udp = true` or `packet_encoding = "xudp"` for XUDP and
`udp = false` to disable UDP. When both fields are omitted, ordinary native
VLESS retains command 2 and native REALITY retains its TCP-only default.

REALITY Vision requires disabled `smux`. Its XUDP association uses VLESS mux
command 3 with the Vision addon and padding. Use the exact flow name
`xtls-rprx-vision` for UDP, including port 443. Routing and inbound
`block_quic` policy still apply.
Each flow uses one stream with a fixed endpoint. Domain destinations are
resolved once through normal target DNS policy. Replies retain the original
inbound destination. Cross-flow multiplexing, global-ID migration and
packetaddr are outside this implementation.

VLESS rejects certificate pins (`fingerprint`) and custom ALPN. VLESS encryption accepts an empty value or `none`. XTLS flow
requires REALITY. Setting REALITY's `support_x25519mlkem768`
(`support-x25519mlkem768` in YAML) to `true` is unsupported.
Unsupported settings fail TOML validation or skip the YAML node with a warning.
Malformed REALITY keys and short IDs fail validation in both formats.

These REALITY config fragments use reserved `.invalid` names and the RFC 7748
X25519 public test key. Omit the transport table for raw TCP in TOML. YAML
accepts `network: tcp` or `network: raw`.

```toml
[outbounds.vless-vision]
type = "vless"
server = "proxy.example.invalid"
port = 443
uuid = "00000000-0000-0000-0000-000000000002"
tls = true
udp = true
sni = "cover.example.invalid"
client_fingerprint = "safari"
flow = "xtls-rprx-vision"
reality = { public_key = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo", short_id = "00112233" }
```

```yaml
global-client-fingerprint: safari
proxies:
  - name: vless-vision
    type: vless
    server: proxy.example.invalid
    port: 443
    uuid: "00000000-0000-0000-0000-000000000002"
    tls: true
    udp: true
    servername: cover.example.invalid
    network: tcp
    flow: xtls-rprx-vision
    reality-opts:
      public-key: "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
      short-id: "00112233"
```

Proxy groups are supported for `select`, `url-test`, `fallback`, and
`load-balance`. `url-test`, `fallback`, and `load-balance` groups run periodic
HTTP/HTTPS health checks. `select`, `url-test`, and `fallback` groups can be
switched through the control API; `load-balance` groups cannot. Health-check
settings are optional. A same-named TOML proxy group replaces the YAML group as
a whole, not field by field. Native TOML groups accept `url`, `interval`,
`tolerance`, and `max-failed-times`, including the `max_failed_times` alias.

```toml
[proxy-groups.auto]
type = "url-test"
proxies = ["proxy", "direct"]
url = "http://www.gstatic.com/generate_204"  # default
interval = "5m"                              # seconds or duration, default 300s
max-failed-times = 2                         # or max_failed_times
tolerance = 50                               # milliseconds, url-test only
```

The mihomo YAML frontend also accepts `timeout` (default 5000 milliseconds),
`expected-status` (default any 2xx), and `lazy` (default false). Those keys stay
YAML-only.

`url-test` uses recent probe delays and `tolerance` to avoid switching a
healthy exit on a single fast result. See
[automatic group stability](#automatic-group-stability). `fallback` chooses the
first healthy member. `load-balance` rotates over healthy members. A group with
no healthy member falls back to its first member. These policies apply while the
group is automatic. A manual preference on a `url-test` or `fallback` group
takes precedence while its member is healthy; see
[dashboard proxy selection](#dashboard-proxy-selection-and-mode-switching).
Without a saved choice, configured `select` groups start at `default-selected`
or `default_selected` when either names a member, otherwise at their first
member. Native TOML accepts either spelling for daemon and CLI configurations.
The mihomo YAML frontend keeps `default-selected` only. The runtime-only
[`GLOBAL` selector](#dashboard-proxy-selection-and-mode-switching) preserves
the previous global routing order.

`max-failed-times` tracks consecutive failed checks per member; a success resets
the count. A member is dead once the threshold is reached, and `fallback`,
`url-test`, and `load-balance` skip dead members. The default threshold is 1.
`lazy: true` is an approximation of mihomo: the group does not run periodic
checks until it is first used by route resolution or queried through the API
(`/proxies`, `group_now`, `is_alive`, or `delay`). First use triggers an
immediate check, after which the group polls normally.

When a `url-test`, `fallback`, or `load-balance` group has no `url`, it adopts
the health-check settings of the first health-checked provider in its `use:`
list and logs a warning. Explicit group fields take precedence for the group's
checks. A group reuses a provider's checks for that provider's nodes when the
URL, timeout, and expected status match and the provider's interval is no
longer than the group's. An eager group can only reuse an eager provider. When
a group needs a separate check for a provider-owned node, its result is used
for group routing and liveness. Other nodes use the group's effective settings
and the shared outbound history. Group probes expand nested groups to their
unique leaf outbounds.

### UDP routing in automatic groups

Set `disable-udp: true` on a mihomo YAML group or `disable_udp = true` in
native TOML. Both spellings work in either format and default to `false`.
This switch and an explicit `udp: false` on an outbound affect application
datagrams, including UDP/53. TCP, internal DNS and health probes keep their
own routing policies.

In Rule mode, if the matched target explicitly disables UDP, xudao continues
to the next matching rule. A `select` group follows the chosen member. If
that path disables UDP, xudao skips the entire selection without changing it.
Automatic groups exclude disabled branches, including on retries. If all
branches are disabled, rule evaluation continues. If no eligible rule remains
after a skip, or the `GLOBAL` or domain fallback target is disabled, the flow
is rejected. xudao never inserts an implicit `DIRECT` route.

Transport support is a separate check. For UDP, including proxied DNS,
`url-test`, `fallback` and `load-balance` skip members without UDP support.
An explicit route to a TCP-only transport with no explicit UDP restriction
still fails at that route. HTTP and SSH lack UDP, VLESS support depends on
its mode and transport, and Hysteria2 and TUIC carry UDP natively.
[ADR 0055](adr/0055-udp-group-routing.md)

For UDP/443, the first pass decides when to use `DIRECT` and how to route
infrastructure traffic, including DNS. It uses the latest result per outbound.
A session's first reply counts for 60 seconds and can immediately supersede a
30-second cooldown from a setup failure or [unanswered QUIC Initial retries](#54-udp-relay).
This pass ignores post-reply QUIC stalls and relay failures.

Automatic groups rank ready leaves (UDP-capable and out of cooldown) ahead
of cooling ones, then favor HTTP-live members. For new application UDP/443
flows through a `url-test` or `fallback` group, a stored manual preference
takes priority when HTTP health considers it alive, its route is UDP-capable,
and it is not cooling. A live pin that is UDP-unsupported or cooling keeps the
existing UDP fallback order. When no live pin exists, whether none is stored or
HTTP health marks it dead, an eligible confirmed
[TCP backup](#automatic-group-stability) takes priority over the saved live
HTTP choice. For a `url-test` group, a usable saved live HTTP winner outranks
raw current delay. Only an absent or dead saved choice is recomputed by HTTP
delay and configured order. [ADR 0069](adr/0069-automatic-recovery.md)

If that choice lacks UDP support, is cooling or is unavailable, `url-test`
favors alternatives with a recent first UDP/443 reply. Ties favor lower HTTP
delay, then Hysteria2 or TUIC on cold starts, then configured order. `fallback`
keeps configured order unless a preferred backup is eligible. `load-balance`
keeps rotating. Other UDP ports retain their usual ranking.
[ADR 0057](adr/0057-url-test-udp-443.md)

For application UDP/443, automatic groups also count post-reply QUIC stalls
and transient relay errors. A valid VLESS XUDP `END` with the `ERROR` flag
counts as a relay failure before or after the first reply. An ordinary `END`
and malformed frames do not count. Only the first failure per session starts
or renews the outbound's separate 30-second application cooldown. No reply can
clear it.

For application UDP/443, a second pass runs only if the first pass selects a
proxy it considers ready while that proxy's application cooldown is active.
It ranks proxies only, using application cooldowns and first replies newer
than the latest failure. If none are ready, the original proxy stays selected.
Only the first pass consumes round-robin turns, even in nested groups.

UDP setup failures include timeouts, negotiation refusals and transient I/O
or TLS transport errors such as `NetworkUnreachable` and `NetworkDown`.
Unexpected EOF during setup, DNS errors, socket-policy errors, idle expiry,
cancellation and queue pressure do not count. No active UDP probes run and
HTTP health stays unchanged.

### Adaptive QUIC fallback

Set `adaptive_quic = true` under `[general]` in native TOML (alias
`adaptive-quic`) or `adaptive-quic: true` at the top level in mihomo YAML. Both
default to `false`. The setting is opt-in and applies only to new application
flows.

The normal planner, health checks and alternative selection still decide the
route first. A new QUIC v1 or v2 client Initial on UDP/443 enters fallback only
when the selected leaf uses Hysteria2 or VLESS with XUDP. Plain VLESS UDP
(command 2) is excluded. The routing name must come from an explicit domain,
a fake-IP mapping, an accepted QUIC SNI, or a unique Linux DNS
association while `[routing] strict` is false. A name known only from an Android
DNS association or Linux strict DNS history does not qualify. Unknown or
conflicting names do not qualify. DNS, control-plane traffic and isolated
`xudao exec` flows are excluded. Transparent `block_quic` must be off so the
Initial reaches the relay.

The engine keeps a bounded, expiring cache per snapshot, keyed by canonical
routing name and selected leaf, with at most 1024 keys. A replacement snapshot
starts empty. Each eligible failed session counts once under its first detected
reason, including during an active cooldown. Both transports count a retried
Initial still unanswered at its deadline or a suspected
[post-reply stall](#54-udp-relay). VLESS XUDP also
counts a valid peer `END` with `ERROR` after the relay successfully sends an
Initial and before the first reply, without waiting for a retransmission.

Two distinct sessions that fail less than 60 seconds apart for the same host
and selected leaf start a 60-second cooldown, even if the reasons differ.
Each fresh pair after expiry raises the cooldown to 300 seconds, then 900 seconds
at most. The key is logically forgotten after 15 minutes of quiet following its
expiry or last new failure, and an isolated missed session can delay that. When
the cache is full, eviction protects active cooldowns. `suppressedInitials`
counts admissions, not retransmitted Initials within a held admission. A held
admission drops repeats until its cached deadline without another count, while
an immediate refusal on a new flow sets up no guard, so later attempts can count
again. Suppression never extends a cooldown.

While the planner still selects the leaf, during cooldown the engine opens no new
session for a matching Initial. A new explicit-domain or fake-IP flow is refused
immediately, while a suppressed replacement attempt discards only that datagram
and keeps the remaining deadline. A real-IP flow keeps its admitted route,
tracker entry and client channels within the original UDP idle deadline:
suppressed Initials are dropped without replay, non-Initial datagrams and a
fresh Initial after expiry pass on that route, and a retransmission of the same
connection without a usable SNI therefore keeps its rule. Only a different
connection with an accepted, different SNI is routed as a new flow. In every
case the client may see a timeout and decide to switch to TCP; the engine sends
no explicit ICMP rejection and makes no promise that the client retries. It never
overrides a rule, substitutes `DIRECT`, changes a manual selection, migrates or
ends an established flow, or replays its payload. It cannot see HTTP progress
inside QUIC, so a refusal does not prove the path failed. A client without TCP
can wait or fail.

The engine retains the suppressed IDs on the bounded client across host changes,
automatic handoffs and failed setups. IDs from earlier hosts never enter a later
route, even `DIRECT`, and stay blocked after expiry. The guard holds at most 8
exact connection IDs; a further distinct ID overflows it, which stops evicting
and drops all Initials until expiry. Only that overflow makes a later host change
pass just the most recently admitted ID for the rest of the flow. Non-Initial
datagrams stay eligible and no payloads are retained.

If a guarded tuple cannot continue after a terminal failure, the engine releases
the outbound and discards every datagram on it until closure or the remaining
original admission deadline, with an earlier retry deadline winning. Nothing is
replayed.

`block_quic` drops all UDP/443 at a transparent inbound before routing.
`adaptive_quic` affects only matching Initials for one known host and selected
leaf. It covers explicit routes as well as automatic-group selections. The
[automatic recovery preference](#automatic-group-stability) stays independent.
Aggregate counters appear under `quicFallback` on `/connections` (5.8).

### Automatic group stability

`url-test` limits exit changes on fluctuating links without configuration
changes or extra probes. The ranking delay is the median of the last three
consecutive successful probes. With only one or two consecutive successes,
it is the latest delay. A failed or missing latest result has no rank.
The dashboard still reports raw delays and probe history.

A probe result may be published while the next probe waits for a slot. Probe
counts, failure thresholds, and end-of-round fallback clearing are unchanged.

When the current automatic choice is healthy and measured, a periodic refresh
uses two checks before switching.

1. The last two probes of the same candidate leaf must both succeed. Each raw
   delay must be lower than the current member's ranking delay. Refreshing the
   same result twice counts as one probe.
2. Among candidates that pass the first check, pick the lowest ranking delay,
   breaking ties in configured order. Switch only if the improvement in ranking
   delay **strictly exceeds** `tolerance`.

With no saved automatic choice, or if the current member disappears or reaches
`max-failed-times`, the group picks the best available member immediately
without waiting for two successes. A missed probe below that threshold keeps
the current member.

In an ordinary Linux daemon, when a subscription update replaces the
automatically selected endpoint under the same name, an eligible `url-test`
group may drop the old choice. The group must keep its existing member order
and eager probe sources, use `max-failed-times` above 1, and retain an
unreplaced alternative from the same subscription that is measured healthy.
Multi-subscription groups also qualify, and a manual pin is preserved.

For stable browsing, use a `url-test` group of trusted proxies that exit in one
region and keep that region fixed.

```yaml
proxy-groups:
  - name: stable
    type: url-test
    proxies: [hk-a, hk-b, hk-c]
    url: http://www.gstatic.com/generate_204
    interval: 30
    tolerance: 100
    max-failed-times: 2
```

In this example, suppose the current member ranks at 180 ms. A candidate with
probes of 50, 320 and 50 ms in that order has a median of 50 ms, but only one
of its last two probes was faster. Another with 70, 60 and 150 ms qualifies.
Both recent probes were faster and its median of 70 ms improves on 180 ms by
110 ms. At 80 ms, the improvement would equal `tolerance` (100 ms), so the
group would keep the current member.

A shorter `interval` detects failures sooner at the cost of more probes.
`max-failed-times: 2` keeps the current member through one failed probe. Avoid
`load-balance` for sessions that depend on the public IP because each connection
can use a different exit. For a fixed exit, use a `select` group with a single
stable proxy.

In `url-test` and `fallback` groups, a manual pin takes priority while HTTP
health considers it alive. When the member becomes unavailable, new connections
can use the recovery mechanism below. `url-test` keeps the pin and honors it
immediately for new connections on recovery. `fallback` clears its pin when
health checks reach `max-failed-times`.

**TCP setup retries.** With no live manual pin, a `url-test` or `fallback`
group can retry a new application TCP connection once through another healthy
proxy in the same group. A transient transport error or a first attempt still
pending after 5 seconds, including name resolution, can trigger the retry.
Without an eligible backup, a pending first attempt continues. Both attempts
share the original 30-second setup deadline and run sequentially. The group
rechecks the pin before retrying and before confirming a backup so a recovered
manual choice takes priority.

The automatic group must list the proxies directly. Manual `select` groups
may sit above it, but the path cannot include another automatic group. Retries
exclude TCP/53, internal DNS, control traffic, isolated execution, `DIRECT` and
`REJECT`. Typed DNS errors, socket policy errors, protocol rejection,
authentication failures and certificate errors are terminal. Established
connections keep their routes and no application data is replayed.
[ADR 0065](adr/0065-automatic-proxy-stability.md)

A retry first reuses an eligible confirmed backup. Otherwise `fallback` follows
configured order and `url-test` uses the ranking delay above, breaking ties in
configured order and placing unranked proxies last. Retries do not require two
consecutive faster probes.

If A fails, the retry through B confirms B only when the first byte of
upstream data arrives within the original setup deadline. For the next
60 seconds, the group prefers B while healthy for new application TCP
connections except port 53, the group preview and eligible application
UDP/443 flows. UDP/443 still requires B to support UDP and be out of cooldown.
Reuse never extends the preference. Internal DNS, health probes and
subscription downloads ignore it.

If **a new connection** on B needs a setup retry in the first 30 seconds
after confirmation, `url-test` prefers the best eligible third proxy with a
successful measurement. A remains an option if none qualifies, including in
a two-member group. At 30 seconds normal retry ranking resumes.
[ADR 0075](adr/0075-url-test-stability.md)

**Changes after confirmation.** Only `url-test` groups whose members are all
directly listed proxies can keep B's preference across the changes below.
Groups containing other groups, `DIRECT`, `REJECT` or their aliases are excluded.

- Changing another group's selection keeps the preference. Setting, changing
  or clearing this group's pin discards it. Restoring the old pin cannot
  revive the preference.
- When a [proxy or rule provider update](provider-live-updates.md) takes
  effect, xudao keeps the preference only if it can verify that the group
  name, definition, member order and pin are unchanged. Every member must
  also retain its identity, full outbound configuration, probe source and
  effective probe settings. Updated rules still decide which flows use the group.

The 30-second priority for a third proxy and the 60-second preference for B
both run from B's original confirmation, even after repeated updates. Full
configuration reloads (`SIGHUP`), geo updates and profile changes discard the
preference. Any selector edit or routing snapshot replacement still prevents
a pending retry from confirming a backup.
[ADR 0076](adr/0076-confirmed-backup-lifetime.md)

If the first automatic group is a `url-test` with no live stored pin, it checks
its usual TCP choice, including any preferred backup. While that outbound is
cooling and **at least two distinct UDP/443 sessions** on it have failed in the
rolling 60-second window, new application TCP connections and the group's `now`
preview follow the same proxy the group would choose for application UDP/443. A
live stored pin keeps TCP on the pinned choice. Both proxies must be direct
members of the group. The alternative must be eligible for application UDP,
HTTP-live and out of cooldown, and socket policy must permit its transport.
If the `url-test` group or an outer `select` group on the path disables UDP,
TCP keeps its usual choice. [ADR 0066](adr/0066-quic-transfer-health.md)

Each automatic group, including a nested one, evaluates its own health
observations and `max-failed-times` threshold.

This excludes TCP/53, internal DNS, probes, provider and geo downloads, and
isolated execution. The check never substitutes `DIRECT` or `REJECT`, guesses
a domain, changes the matched rule, rewrites a stored pin, or creates or extends
a TCP preference.
Different rules, later probes or nested groups can still yield different exits.
See `/connections` → `chains` for each flow's actual path. This automatic
UDP/443 observation adds no settings. The opt-in
[`adaptive_quic`](#adaptive-quic-fallback) fallback is separate. Automatic
selection cannot guarantee site verification, risk checks or captcha outcomes.
[ADR 0069](adr/0069-automatic-recovery.md)

`/proxies` and `/providers/proxies` show the same per-node `alive`, `delay`
(milliseconds), and `history` (up to 10 entries with `time` and `delay`). An
unchecked node is initially alive with delay `0` and an empty history. A failed
scheduled check records delay `0` and marks the node dead. Only successful
dashboard probes update history. The group failure threshold
applies to group routing. Active connections are exposed through `/connections`.
Rule counts are exposed through `/providers/rules`.

### Geo data

`GEOIP` and `GEOSITE` rules are compiled at load time from `geoip.dat` and
`geosite.dat` into one compact matcher per configured code. Matchers are shared
with `Arc` when a code appears more than once. Resolution order is: explicit
`general.geoip_path` / `general.geosite_path`; `XUDAO_GEOIP_PATH` /
`XUDAO_GEOSITE_PATH`; a data directory passed with `-d`, trying `GeoIP.dat` then
`geoip.dat` and `GeoSite.dat` then `geosite.dat`; and finally the working
directory. The CLI uses the configuration file's parent as the data directory
when `-d` is omitted. GeoSite supports exact, suffix, keyword, and regex entries.
`GEOSITE,code@attr` filters entries by attribute before compilation.

Regex entries use Rust `regex` syntax and search the ASCII-lowercased hostname
without its final root dot, up to 253 bytes. Pattern case and inline flags are
preserved. Each code and attribute selection allows up to 512 regex entries,
2 KiB per pattern, and 64 KiB of combined pattern text. The regex engine uses
a 1 MiB compiled size limit and a 512 KiB lazy DFA cache limit per set.
An invalid, unsupported, or oversized selection fails configuration validation
with `E_GEOSITE_REGEX` and the affected code. Routing rules compile during
config loading. DNS patterns compile when the engine builds the resolver.
A failure at either stage of reload preserves the active configuration. Go-specific constructs such as `\Q...\E` may need to
be rewritten in Rust syntax. [ADR 0017](adr/0017-bounded-geosite-regex.md) · [Simplified Chinese guide](i18n/zh-CN/geosite.md)

`GEOIP,LAN` and `GEOIP,PRIVATE` use built-in ranges. If a required database
is missing, the loader warns and leaves the affected routing rules unexpanded.
`check` (including `--offline` and `--strict`), SIGHUP, and other reloads
reject those rules. Only with `dns.strict` off can a cold Linux `run` defer a
configured download that times out, cannot connect, or receives an error
response. See [automatic acquisition on Linux](#automatic-acquisition-on-linux).
Without a local file, cache or configured source, missing data is fatal for
routing rules. If only DNS `geosite:CODE` patterns need that data, the resolver
warns and skips those patterns. An unreadable explicit path fails validation.

#### Automatic acquisition on Linux

Linux `run`, `check`, and SIGHUP support automatic V2Ray database acquisition
for file-backed mihomo YAML profiles. The following example also enables
scheduled refresh for the running daemon.

```yaml
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: 24
geox-url:
  geoip: https://data.example.invalid/geoip.dat
  geosite: https://data.example.invalid/geosite.dat
```

With `geodata-mode: true` and `geodata-loader: standard`, each required
database can be acquired from its configured `geox-url.geoip` or
`geox-url.geosite`. A missing source key keeps the local-only behavior for
that database. An invalid source URL fails validation when acquisition is
required. Local inputs take precedence, and an unreadable explicit
override fails validation when referenced. GeoIP is used by routing rules,
including logical conditions and used classical rule providers. GeoSite is
also used by `geosite:CODE` in `nameserver-policy` and `fake-ip-filter`, including
DNS-only profiles. `GEOIP,LAN` and `GEOIP,PRIVATE` use built-in ranges.

**With `dns.strict` enabled**, provide a readable local file or a validated
cache matching the configured source URL for each required managed database
**before** `run`, `check` or SIGHUP. This includes YAML loaded from TOML and
GeoSite used only for DNS. A missing or mismatched cache without a local file
fails the full load (`[dns-strict-geo]`) instead of downloading or deferring.
The candidate resolver is not ready yet; even an IP-literal source can redirect
to a hostname. Changing the URL invalidates the match.

**With `dns.strict` off**, a cold Linux `run` prefers readable local files
and matching caches. For each missing database with a configured source, xudao
makes one direct attempt of at most five seconds. A timeout, connection
failure or HTTP error status defers that database and logs one
`[geo-download-deferred]` warning. Other attempts use the full 180-second limit
and other transport bounds below. Invalid URLs, unreadable
explicit paths, malformed data, unknown codes, cache I/O errors, certificate
verification or redirect-policy failures, and request validation errors still
stop the load. Android, string, and embedded loaders are unchanged.

While a database is pending, each top-level rule that depends on it is skipped
as a whole, including through nested `AND`, `OR`, or `NOT`. Other rules and the
final fallback still apply, so traffic can reach a later `MATCH,DIRECT`. Add an
explicit origin rule before the fallback if that route matters. Example with an
existing `Proxy` outbound:

```yaml
rules:
  - DOMAIN,geo-origin.example.net,Proxy
  - GEOSITE,cn,DIRECT
  - MATCH,DIRECT
```

A dependent DNS `geosite:CODE` pattern is omitted, leaving the other
`nameserver-policy`, `fake-ip-filter`, and resolver rules.

If a live HTTP rule provider update adds a new code for a pending database,
xudao returns `provider-geo-pending` and keeps the current cache. Updates that
reuse or remove codes can proceed. Local file providers are unaffected.

Once listening, xudao retries each pending database immediately through the
active mode. In rule mode, it matches the origin hostname or literal IP plus TCP
port, then uses the selected group or member, and keeps that choice across
redirects. It never picks an arbitrary proxy or bypasses `REJECT`. A selected
`DIRECT` stays direct. Retries use capped backoff even when `geo-auto-update`
is false or the interval is zero. A successful download is validated and
published atomically, so new flows use the restored data without a restart
while established flows keep their state. There is no separate setting.
`check` (including `--offline` and `--strict`), SIGHUP, and scheduled refresh do
not defer. They validate and publish data or keep the last accepted
configuration. [ADR 0056](adr/0056-deferred-managed-geo.md)

`run`, `check`, and SIGHUP validate and reuse matching-source cache entries
regardless of age. Outside strict DNS, a missing entry or a changed URL triggers
acquisition from the source even if `geo-auto-update` is absent or false or
`geo-update-interval` is zero. The running daemon refreshes overdue entries
only when `geo-auto-update: true` and the interval is positive. The interval
is in hours and defaults to 24. The first check runs immediately when the
schedule starts. Later checks run every minute, with a five-minute retry delay
after a failed refresh. Scheduled refresh uses the active profile and provider
expansions. Apply YAML edits, newly placed local databases, and provider
changes that require a new database through SIGHUP. A provider update can use
the managed databases already available to the running configuration.

The private managed namespace is `/var/lib/xudao/.xudao-geo/` for the packaged
`/etc/xudao` data directory and `.xudao-geo/` inside a custom data directory
outside `/etc`. A successful acquisition creates missing directories where
the daemon has write access. Reserve that namespace for xudao and run `check`
as the same user as the daemon. Both databases share one atomically replaced
cache file.
The candidate must pass routing, DNS and engine validation before publication.
A failed load leaves the last accepted cache in place. Failed SIGHUP and
scheduled attempts keep the running snapshot in place as well.

Scheduled Linux refreshes use direct HTTP(S) by default. To follow the active
mode, set the xudao extension `geo-update-follow-mode: true` at the top level
of the YAML profile or `geo_update_follow_mode = true` under `[general]` in
the TOML file that includes it. An explicit TOML `false` overrides YAML `true`.
Rule mode matches the source URL's hostname or IP and TCP port. Global mode
uses `GLOBAL` and Direct mode uses `DIRECT`. Redirects keep the selected
outbound. Unmatched routes, `REJECT` and proxy failures never trigger direct
fallback. The switch affects only scheduled refreshes. Cold downloads,
`check`, SIGHUP and pending retries keep their existing behavior.

With strict DNS, live `DIRECT` downloads resolve origin and redirect hostnames
through the active engine without system DNS fallback. Outside strict DNS,
direct downloads use system DNS, including for cold bootstrap and SIGHUP.
A proxy receives the origin name for remote resolution. During SIGHUP and
scheduled refreshes, each TCP connection uses the
[active socket policy](#linux-outbound-interface), including any applicable
interface pin and bypass mark. Cold `run` and online `check` bootstrap without
the global pin.
HTTPS verifies certificates against public roots. Requests accept up to ten
redirects and reject URL user information and HTTPS downgrades. Each database
has a 256 MiB body limit and a 180-second total deadline covering DNS,
connections, TLS, redirects, and body transfer. A 30-second limit applies to
each TLS handshake, response head, and wait for a body frame.

Offline Linux file loaders can also read a matching accepted cache for an
eligible mihomo profile. They leave the managed cache read-only and have no
refresh schedule. When managed data is unavailable, the existing missing-data
behavior applies. String loaders, native TOML, and private embedded loaders
use local geo inputs. [ADR 0035](adr/0035-managed-mihomo-geo-data.md)

### Provider refresh

Native TOML supports file and HTTP rule providers. Mihomo YAML also supports
proxy providers. With a positive `interval`, HTTP providers refresh their
cache and file providers poll local metadata. Both support on-demand PUT
with a zero or missing interval. [Live provider updates](provider-live-updates.md) · [Download routing](provider-fetch-routing.md)

**Inline providers.** In mihomo YAML, `type: inline` requires a `payload` list.
Use proxy mappings for `proxy-providers` and rule strings for `rule-providers`.
Numeric rule entries become text. Booleans, nulls and nested collections fail
rule validation. `payload: []` is valid, but referenced rule targets must
still exist. Inline rules use the declared `behavior` even with `format: mrs`.
Inline providers ignore `path`, `url` and `interval`. Reload the configuration
to change their data. Proxy filters, overrides and health checks still apply. Android
VPN profiles accept local inline data and continue to reject remote providers.

With `dns.strict`, HTTP providers without `proxy` still download directly, but
use the engine's `DIRECT` transport for initial downloads and live refreshes.
Origin names follow strict target DNS, not system DNS. Explicit selectors still
apply. A DNS or route failure never retries through the separate direct client.
If no safe bootstrap transport is available, preseed the provider cache
(`[dns-strict-provider]` for an untagged provider).

### General configuration rules

- `version` is required for native configs; migrations are explicit.
- Treat `${VAR}` in examples as a placeholder, not automatic environment
  expansion. Keep credentials in private configuration files, never in the
  world-readable examples.
- Unknown tables/keys warn; misspelled security keys are errors.
- Durations use explicit units (`30s`, `5m`); sizes use bytes or IEC units.
- Addresses use `host:port`; IPv6 literals use brackets.

### Controller and proxy access

**Control API.** In mihomo YAML, omitting `external-controller` or leaving it
blank disables the API. `localhost:9090` binds to `127.0.0.1:9090` without a
DNS lookup. A controller port of `0` fails validation.

In native TOML and mihomo YAML, a missing, empty or
whitespace-only `secret` triggers the `[api-secret-blank]` configuration
warning when the controller listens outside `127.0.0.0/8` and `[::1]`. This
includes `0.0.0.0`, `[::]` and YAML `external-controller: ':9090'`, which
expands to `0.0.0.0:9090`.

The warning leaves the bind address and credentials unchanged. A missing or
empty secret disables authentication, so anyone who can reach the API can
change routing. xudao preserves every byte of a nonempty secret, even if it
consists entirely of whitespace.

For a local dashboard, you can use `external-controller: 127.0.0.1:9090` in YAML
or `listen = "127.0.0.1:9090"` under `[api]` in TOML. For remote access, you
can set a strong `secret` at the top level in YAML or under `[api]` in TOML
and use the same value in the dashboard. The secret protects only the API.

The warning alone does not block startup, `check`, `check --offline` or reload
with unchanged API settings. Opting into `check --strict` makes any
configuration warning fatal, including this one.

**Proxy ports.** In mihomo YAML, setting `mixed-port`, `port` or `socks-port`
to `0` disables just that listener. The daemon still requires at least one
inbound. These three ports bind to `127.0.0.1` whenever `allow-lan` is false
or omitted, even with an explicit `bind-address`. With `allow-lan: true`,
these listeners use `bind-address`
(default `0.0.0.0` for an omitted address or `'*'`). The switch has no effect
on the control API. Native TOML proxy listeners keep their explicit `listen`
addresses.

**Custom listeners.** Mihomo YAML `listeners` accepts up to 64 plain `http`,
`socks` or `mixed` entries. Each requires `name` (1–128 bytes, unique ignoring
ASCII case), `type` and an integer `port` from 1 to 65535. An omitted `listen`
inherits the proxy bind address. **An explicit `listen` must be a literal IP
and takes precedence even with `allow-lan: false`.** Only `socks` and `mixed`
accept the boolean `udp` (default `true`). Duplicate address and port pairs,
TLS options, per-listener routing and unknown fields fail validation with
`[mihomo-inbound-access]`.

**Proxy access.** Top-level YAML policy applies to all nontransparent proxy
listeners, including TOML replacements in an overlay. It leaves controller
authentication and transparent capture unchanged.

- `lan-disallowed-ips` takes precedence over `lan-allowed-ips`. Omit the allow
  list to permit any source outside the deny list. **`lan-allowed-ips: []`
  denies all sources.** IPv4-mapped IPv6 addresses are checked as IPv4.
  `skip-auth-prefixes` exempts admitted sources from authentication only.
  Each list accepts up to 1024 CIDRs.
- `authentication` takes a list of credential strings. The first colon separates
  the username from the passphrase. Custom listeners inherit this list unless
  `users` supplies a replacement list of credential mappings. `users: []`
  disables authentication on that listener. Each list accepts up to 256 users.
  Each field must be 1–255 bytes without control characters. Usernames must
  be unique and cannot contain a colon.
- HTTP uses proxy Basic authentication, including for `CONNECT`. SOCKS5 uses
  RFC 1929 before `CONNECT` or `UDP ASSOCIATE`. Neither protects credentials
  in transit. Use these listeners only over trusted or protected links.

With an access policy or `udp: false`, at most 64 nontransparent listeners
can be active. Android VPN imports discard desktop listeners and the controller.
Private loads that retain a protected proxy listener fail validation.

An invalid reload leaves the running configuration in place. Restart the daemon
after changing a listen address, API secret, proxy access policy or listener UDP setting.
[ADR 0042](adr/0042-controller-and-inbound-access.md) · [zh-CN](i18n/zh-CN/config.md)

### Linux TCP admission

Set `max_tcp_connections = 4096` under `[general]` in TOML or
`max-tcp-connections: 4096` at the top level in mihomo YAML. TOML also accepts
`max-tcp-connections`. An explicit TOML value overrides [included YAML](#including-one-mihomo-yaml-file).
The setting accepts integers from 1 to 65536 and defaults to 8192. At startup
the daemon caps the value at `max(1, floor(soft RLIMIT_NOFILE / 4))`.
For example, a soft limit of 1024 allows at most 256 sessions. Adding, changing
or removing the setting requires a restart. Android VPN maps an explicit value
from 1 through 1024 to the userspace TCP adapter's live-flow cap. Values above
1024 fail private-profile validation with `E_CONFIG`.

Mixed, HTTP, SOCKS5 and transparent TCP listeners share one limit, including
forwarded TPROXY, local REDIRECT and private TCP sockets. Each accepted socket
needs a slot before its handler starts. At capacity the daemon closes excess
sockets immediately and leaves existing streams alone. A slot lasts through
relay or the lifetime of a SOCKS5 `UDP ASSOCIATE` control connection. The
initial HTTP or SOCKS5 handshake has one 10-second deadline from acceptance,
including the first byte and reply. SOCKS5 `UDP ASSOCIATE` registration,
acknowledgement and reply use the time remaining. Progress cannot extend it.

After route selection the engine allows 30 seconds total for TCP or UDP
outbound setup, including resolution, dialing and negotiation. Shorter limits
still apply. An upstream HTTP `CONNECT` request write and response head share
10 seconds. Closing a tracked connection through the API cancels pending
setup as well as active relays. These deadlines add no idle limit to established
TCP streams. [ADR 0051](adr/0051-linux-admission.md) · [zh-CN](i18n/zh-CN/config.md#linux-tcp-准入)

### Linux outbound interface

Set `interface_name = "wan0"` under `[general]` in TOML or `interface-name: wan0`
at the top level in mihomo YAML. TOML also accepts `interface-name`. A blank
value such as `interface_name = ""` clears an inherited pin. Names must be
1–15 bytes. `check` rejects `.`, `..`, NUL, ASCII whitespace, `/` and `:`
without probing the device.

The running proxy dialer and DNS resolver use `SO_BINDTODEVICE` for new TCP
and UDP sockets to nonlocal unicast destinations, including connected LANs.
The pin overrides [TUN auto-detection](#55-tun-datapath-mapping-linux) and
works even with detection disabled or no TUN, including mixed and standalone
transparent listeners. Loopback, link-local, unspecified, multicast and limited broadcast
addresses stay unbound. A missing device, a failed bind or a pin to the live
capture TUN fails the affected dial without an unbound retry. Pinning alone
adds no mark. Transparent capture keeps its `0x4` bypass mark.

Add, change or clear the pin on reload. New flows use the new policy, existing
sockets keep their device and a rejected reload leaves the old policy in force.
During SIGHUP, permitted literal-IP `DIRECT` provider seeds and
[managed geo downloads](#automatic-acquisition-on-linux) use the **current**
interface policy, bypass mark and TCP options. A new pin takes effect only
once the reload succeeds. Scheduled geo updates and live provider refreshes
with a `proxy` selector or strict DNS also use the running engine's socket policy.

When cold `run` or online `check` can download provider or geo data, those
connections do not use the global pin. Deferred geo retries use the running
configuration's selected outbound. Providers without `proxy` use the separate
direct downloader only when strict DNS is off. Kernel DIRECT bypass and system
lookups outside the engine keep their own routing. Per-node pins are
unsupported. Android VPN uses
`VpnService.protect()`. [ADR 0053](adr/0053-linux-interface-pin.md) · [zh-CN](i18n/zh-CN/config.md#linux-出站接口)

### Linux domain routing

This policy applies only in Rule mode. Global and Direct modes are unchanged.
Linux flows often arrive with only a destination IP. xudao derives at most one
routing name, in order: an explicit domain or fake-IP mapping; with `[sniffer]`
`force-dns-mapping`, only an unambiguous real-IP DNS association; an accepted
HTTP `Host`, TLS SNI, QUIC SNI, or DNS-question sniff; then real DNS history. Only fake-IP mapping and `override-destination` change
the dial target. DNS questions and history inform rules and metadata but never
rewrite the destination.

`[routing]` is native TOML for Linux and overlays an included mihomo YAML
without changing the YAML schema ([one local YAML](#including-one-mihomo-yaml-file)).
Android VPN profiles reject it with `[routing-unsupported]`. The three string
keys `unknown_domain`, `ambiguous_domain`, and `conflicting_metadata` name an
outbound or group, and `block_udp_443_domains` lists exact DNS names. `strict`
is a boolean, defaults to `false`, and requires `unknown_domain` when enabled.
An invalid reload keeps the previous snapshot. For a fail-closed policy, use
built-ins:

```toml
version = 1
include = "mihomo.yaml"

[routing]
strict = true
unknown_domain = "REJECT"
ambiguous_domain = "REJECT"
conflicting_metadata = "REJECT"
```

**Exact UDP/443 names.** `block_udp_443_domains` defaults to an empty list. In
Rule mode, an ordinary Linux daemon rejects a new application flow on UDP
port 443 when its explicit domain or fake-IP name exactly matches an entry,
including non-QUIC traffic. An entry such as
`block_udp_443_domains = ["example.org"]` applies only to `example.org`, not
its subdomains. Matching ignores ASCII case and one trailing root dot. TCP,
other names and ports, plain-IP flows, sniffed names, DNS history, Direct and
Global modes, and included YAML rules are unchanged. The client decides whether
to retry over TCP. The list accepts at most 64 entries of up to 254 bytes each,
and invalid names fail validation with `[routing-block-udp]`.

**Shared IPs (default).** With or without `[routing]`, a destination IP with
several live DNS names applies a policy only when every candidate selects the
same first-match policy. It then applies that policy once without claiming a
name. Otherwise xudao applies `ambiguous_domain`, then `unknown_domain`, then
ordinary no-domain rules. An earlier definite rule that does not depend on the
domain still wins. This replaces the previous latest-write choice, which
silently picked one name for a shared IP.

**Missing and conflicting names.** A missing name uses `unknown_domain` only
when conservative three-valued matching cannot prove one target across unseen
names (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-WILDCARD`, domain
`RULE-SET`, `GEOSITE`, and `AND`/`OR`/`NOT`). A definite earlier match wins.
Otherwise the flow uses `unknown_domain`, or ordinary rules when it is unset. A
conflict is an accepted HTTP `Host`, TLS SNI, or QUIC SNI name absent from the
live, untruncated, non-empty DNS set; DNS questions are excluded. The sniff wins
by default. When `conflicting_metadata` is configured, a conflict suppresses any
destination override, routes on the original tuple, and applies the configured
fallback only if that evaluation stays unresolved.

**Strict mode.** `strict = true` treats unseen names as risky even outside the
recorded DNS history. One uncertain name uses `unknown_domain`, while several
names, including a unanimous set, use `ambiguous_domain`, then
`unknown_domain`. A policy routes normally only when it holds for every name,
including unseen ones. Rule order stays semantic, and these fallbacks apply
only after no definite first match.

**Limits.** Per real address xudao keeps at most 8 names of up to 253 bytes
each, for the answer TTL capped at 1 hour, across at most 8192 addresses. A full
or overflowing set can conservatively overreport ambiguity, and evidence expires
with its TTL. The decision is per flow: a new flow takes one snapshot, and
later DNS changes do not re-route an established flow.

This `strict` is unrelated to [`dns.strict`](#strict-dns), which forces DNS
through proxies. [ADR 0061](adr/0061-linux-domain-routing.md) · [zh-CN](i18n/zh-CN/config.md#linux-域名路由)

### Including one mihomo YAML file

Native TOML version 1 accepts one optional top-level `include` key before any
table.

```toml
version = 1
include = "mihomo.yaml"

[general]
log_level = "debug"

[inbounds.mixed]
listen = "127.0.0.1:7891"
```

The included `mihomo.yaml` provides the base configuration. TOML overrides its
`log-level` and mixed listener, and its rules stay inherited.

```yaml
mixed-port: 7890
log-level: warn
rules:
  - DOMAIN-SUFFIX,example.com,REJECT
  - MATCH,DIRECT
```

`include` accepts one local `.yaml` or `.yml` file. It rejects lists, globs,
URLs, and nested includes. A relative path resolves from the outer TOML
directory. `-d/--directory` still sets the data directory for providers and geo
data, and include resolution ignores it. Each file has its own size limit.
Missing files, wrong extensions, and open failures fail before validation. The
included YAML must parse and type-check first. Validation then applies to the
merged configuration, so the YAML can omit values that TOML supplies, such as
an inbound port. An HTTP provider cache cannot share the path of either config
file.

TOML values override the base configuration as follows.

- `general`, `profile`, `api`, `dns`, `tun`, `ebpf`, and `sniffer` merge field by
  field, and `dns.hosts` merges by host name. Explicit TOML `false`, `0`, empty
  strings, and empty lists win. A TOML `[api]` table can set only `secret` and
  inherit the other API fields. Top-level YAML `hosts` maps to `[dns.hosts]`.
- `inbounds`, `outbounds`, `proxy-groups`, and `rule-providers` replace a
  same-named included entry as one unit. Other entries remain.
- Declaring `[[rules]]` replaces the included list entirely. `rules = []` clears
  it, and an absent `rules` key keeps the included rules.

Validate the pair offline before reloading.

```sh
xudao check --offline --strict -f xudao.toml
```

A full reload reads both files as one snapshot, and an invalid reload keeps the
active configuration. When only subscriptions are updated, the last loaded
configuration remains in use. Unrelated edits wait for a full reload.
[ADR 0047](adr/0047-mihomo-dropin.md)

### Isolated path policies

`xudao exec --policy` and `xudao netns create --policy` read optional
`[policy.NAME]` tables from native TOML. The daemon does not use these tables
and mihomo YAML does not define them. A policy can sit beside an unchanged
`include` file. Android VPN profiles reject `[policy]` with
`[policy-unsupported]`.

The example keeps `Japan` as a node and `Auto` as a group containing `Tokyo`.
The `regions` and `costs` maps name proxy leaves, not groups.

```yaml
mixed-port: 7890
proxies:
  - { name: Japan, type: socks5, server: 203.0.113.10, port: 1080, udp: true }
  - { name: Tokyo, type: socks5, server: 203.0.113.11, port: 1080, udp: true }
proxy-groups:
  - { name: Auto, type: url-test, proxies: [Tokyo] }
rules: ["MATCH,DIRECT"]
dns: { enable: true, listen: 127.0.0.1:1053, nameserver: [192.0.2.53] }
```

The example proxy and DNS addresses are reserved. Replace them before use.

Native TOML adds the policy table.

```toml
version = 1
include = "mihomo.yaml"

[policy.work]
allowed_paths = ["Japan", "Auto"]
objective = "lowest-latency"
required_region = "JP"
max_cost = 5
regions = { Japan = "JP", Tokyo = "JP" }
costs = { Japan = 3, Tokyo = 1 }
allow_direct = false
```

`allowed_paths` is required and lists 1–64 configured proxy or group names.
Names match routing names ignoring ASCII case. Automatic groups expand as
candidate lists and `select` groups follow their saved or default choice.
`DIRECT`, `REJECT` and their aliases are rejected. An invalid snapshot, a
missing member, a stale selection, a cycle or a limit violation aborts the
launch. Each expanded leaf must support isolated TCP and UDP and have a
dialable literal IP and nonzero port. A launch never resolves a proxy hostname
or refreshes the snapshot.

Both `--proxy` and `--policy` reject a `select` group with `disable-udp: true`
on the chosen path (`[exec-proxy-udp]`). Policy expansion also checks every
branch of automatic groups before region or cost filters. A disabled group
anywhere in that expansion aborts launch, even if other branches are usable.

Traversal is bounded to 16 nested groups and 4096 visits. The launch freezes a
candidate pool of at most 64 eligible proxies after applying constraints. Every
new TCP or UDP flow selects one leaf from that pool, and selection never
re-expands groups or re-applies constraints per flow.

`objective` accepts `lowest-latency` (default), `availability` or
`lowest-cost`. Constraints apply before ranking. `required_region` accepts two
ASCII letters. `max_cost` accepts a nonnegative `u32`. `regions` and `costs`
hold at most 1024 leaf labels each. Region values use two ASCII letters. Costs
and limits use nonnegative `u32` relative units chosen by the user.
`allow_direct` defaults to `false` and `true` is rejected. Missing metadata
makes a leaf ineligible when a constraint or `lowest-cost` needs it. A launch
with no eligible leaf fails.

Policies send no test requests. `lowest-latency` lets real new flows establish
observations before preferring the lowest exponentially weighted moving
average. `availability` takes the first available leaf in configured order.
`lowest-cost` prefers the smallest declared cost.

Observations stay in memory for one environment. They are keyed by leaf,
original target prefix (IPv4 `/24` or IPv6 `/48`) and transport. History holds
at most 512 prefix-and-transport entries. Each timing expires after 5 minutes,
and the EWMA gives the latest sample 25% weight. Only demonstrated setup or
transport failures start the cooldown. Idle expiry and cancellation are
neutral. A failure ends the affected flow and excludes that leaf for 10 seconds
for the same prefix and transport. While measured leaves exist, an unmeasured
candidate takes priority at most once every 10 seconds. Protocols that defer
negotiation may supply no sample, and ordinary application errors are not
tracked. A new flow is refused while every eligible leaf is cooling down. Each
environment learns only from its own traffic. TCP timings measure proxy setup
duration. UDP timings measure the first successful send to the first reply and
can include remote processing. Neither is network RTT. Region and cost labels
neither verify location nor measure actual charges. Every eligible
exit can see real destinations and DNS traffic, so allow only trusted proxies.

At most 64 policies are accepted. A policy, path or metadata name must be
nonblank, unique ignoring ASCII case and at most 4096 bytes.
[ADR 0064](adr/0064-isolated-policy.md) · [zh-CN](i18n/zh-CN/config.md#隔离路径策略)

## 5. mihomo YAML frontend

The frontend is a typed mapping layer, not a generic YAML-to-TOML dump. It
covers:

- general settings: `mode`, `log-level`, `ipv6`, `allow-lan`, `bind-address`,
  `mixed-port`, `port`, `socks-port`, `unified-delay`, `tcp-concurrent`,
  `max-tcp-connections` (xudao extension), `find-process-mode`,
  `keep-alive-idle`, `keep-alive-interval`,
  `interface-name`, `routing-mark`, `external-controller`,
  `external-controller-cors`, `secret`, `profile`, `geodata-mode`,
  `geodata-loader`, `geo-auto-update`, `geo-update-interval`, `geox-url` and
  the xudao extension `geo-update-follow-mode`;
- `proxies` and the supported proxy types;
- `proxy-providers` with local files, HTTP subscription caches, inline payloads,
  `exclude-type`, name prefixes and suffixes, `override.udp` and
  `override.skip-cert-verify`;
- `proxy-groups` with `use`, `filter`, `exclude-filter`, `exclude-type`,
  `include-all`, `include-all-proxies`, `include-all-providers`,
  `empty-fallback`, `default-selected`, `hidden`, `disable-udp`, and health-check settings;
- `rules`, `rule-providers`, and in-place compiled `RULE-SET` matchers;
- top-level `hosts` with exact names, wildcard and suffix patterns, static
  addresses, and domain aliases (5.2);
- `dns` (`strict`, `respect-rules`, nameservers, fake-IP, policy, fallback,
  `hosts` flags, DoH, DoT, and direct or proxied DoQ upstreams);
- `tun` (enable, stack, device, auto-route, auto-redirect,
  auto-detect-interface, strict-route, DNS hijack, route exclusions, MTU);
- `ebpf` as a documented xudao extension (`enable`, `interfaces`, `local_tcp`,
  `udp_socket` (alias `udp-socket`), `tcp_socket` (alias `tcp-socket`),
  `require`, `max_rules`) as described in [section 4.1](#41-ebpf-fast-path).
- `sniffer` (enable, DNS mapping, protocol ports and overrides, address and
  domain exclusions and the xudao DNS question extension in section 5.3);
- plain `listeners` and [proxy access controls](#controller-and-proxy-access).

Compatibility rules:

- Preserve proxy/group names exactly.
- Preserve rule order; rule order is semantic.
- Unsupported proxy types and transports are skipped with a warning that names
  the type. A group or rule that references a skipped node fails validation.
- Unsupported rule types are errors unless they can be proven unreachable; do not
  silently ignore an active rule.
- `xudao:` is the extension namespace for options with no mihomo equivalent.
- In mihomo configurations and YAML provider documents, `<<: *base` inherits
  mapping entries before type checking. Explicit keys win. In `<<: [*a, *b]`,
  `*a` wins on shared keys. A plain quoted `"<<"`, `!!str <<` or an alias used
  as a key does not merge. Duplicate keys, unsupported tags and invalid merge
  sources fail loading. Each merge list accepts up to 64 mappings, with at
  most 32 nested merges. File size, nesting, alias expansion and string
  lengths remain bounded.

### Proxy types and transports

Supported proxy types are `DIRECT`, `REJECT`, `socks5`, `http`,
`ss`/`shadowsocks`, `trojan`, `vless`, `vmess`, and `hysteria2`. Trojan,
ordinary VLESS, and VMess AEAD support TCP, WebSocket, and gRPC. Ordinary
VLESS and VMess also support HTTP/1.1 camouflage and HTTP/2. Trojan always
uses TLS. Ordinary VLESS and VMess support optional TLS. VMess AEAD supports
the `auto`, `aes-128-gcm`, and `chacha20-poly1305` ciphers. The loader skips
unknown proxy types, legacy or non-AEAD VMess, authenticated transports, and
plugin-based Shadowsocks. The aggregate warning identifies the node type and
omits node names and credentials.
[VLESS configuration](#vless-tls-profiles-and-reality-vision) · [TCP multiplexing](#outbound-tcp-multiplexing)

The ordinary `type: http` outbound opens TCP CONNECT tunnels. Setting
`udp: true` on an HTTP node produces a warning. The node remains usable for
TCP and rejects UDP flows. Mihomo has a separate `type: masque` outbound.
MASQUE defines CONNECT-UDP for datagrams. The v1.19.34 adapter's IP mode
carries UDP over CONNECT-IP, and its L4 mode accepts TCP only. [HTTP adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/http.go) · [MASQUE adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/masque.go) · [RFC 9298](https://www.rfc-editor.org/rfc/rfc9298)

Hysteria2 supports `ports`, `mport`, `hop-interval`, and SHA-256 certificate
pins. [Port hopping](#hysteria2-port-hopping) · [Certificate pinning](#hysteria2-certificate-pinning)
[SSH](#ssh-outbound) requires explicit host-key pins in both frontends.
`ws-opts.path`, `ws-opts.headers`, legacy `ws-path`/`ws-headers`,
`servername`/`sni`, `tls`, and `cipher` are parsed. The WebSocket `Host` header
is used for the HTTP upgrade and as the TLS SNI fallback when no explicit
`servername`/`sni` is set. The `server-name` and `server_name` aliases map to
`servername`. On individual nodes, `allow-insecure` and `allow_insecure` map to
`skip-cert-verify`, which defaults to `false`. Trojan, ordinary VLESS TLS,
VMess TLS, and unpinned Hysteria2 honor `true` with a warning. A configured
Hysteria2 pin and REALITY peer authentication are enforced with either setting.

| YAML network | Options                                          | Outbounds            | Wire behavior                                                                   |
| ------------ | ------------------------------------------------ | -------------------- | ------------------------------------------------------------------------------- |
| `http`       | `http-opts.method`, `path`, `headers`            | VMess, VLESS         | HTTP/1.1 GET or POST wrapping the first proxy write, followed by raw bytes.     |
| `h2`         | `h2-opts.host`, `path`                           | VMess, VLESS         | HTTP/2 PUT with `Accept-Encoding: identity` and raw proxy bytes in DATA frames. |
| `grpc`       | `grpc-opts.grpc-service-name`, `grpc-user-agent` | VMess, VLESS, Trojan | HTTP/2 POST with a Gun protobuf bytes message per gRPC frame.                   |

The selected `network` must match its option block. `network: ws` accepts
`ws-opts` and its legacy fields. WebSocket options alone still select WebSocket.
HTTP transport options conflict with WebSocket settings. Unknown nested
options warn, including gRPC pooling and keepalive settings. Native TOML
uses the corresponding `http`, `h2`, and `grpc` tables with the same
[defaults and limits](#stream-transports).

### Routing rules

Supported rule types are `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`,
`DOMAIN-WILDCARD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `SRC-IP-CIDR6`,
`DST-PORT`, `SRC-PORT`, `IN-PORT`, `IN-NAME`, `NETWORK`, `PROCESS-NAME`,
`PROCESS-PATH`, `UID`, `MATCH`, `GEOIP`, `GEOSITE`, `IP-ASN`, `SRC-IP-ASN`,
and the logical `AND`/`OR`/`NOT` groups. Logical rules use mihomo's
parenthesized condition syntax:

```yaml
rules:
  - AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),proxy
  - NOT,((IN-NAME,lan)),proxy
  - MATCH,DIRECT
```

In mihomo rules, `DOMAIN-WILDCARD,*.example.com,proxy` matches the entire
hostname, ignoring ASCII case. `*` matches zero or more bytes and `?` matches
one byte. Both can match dots, so `a.b.example.com` matches this pattern but
`example.com` does not. Patterns must be 1–253 bytes. Hostnames over 253 bytes
never match. Omit the target when using this condition inside a logical rule.

Logical rules allow up to 32 levels. A nested condition with multiple operands
can use `(OR,(DOMAIN,a.test),(DOMAIN,b.test))` or
`(OR,((DOMAIN,a.test),(DOMAIN,b.test)))`. Keep the outer list parentheses for
top-level rules and single operands. `NOT` takes exactly one condition.

Native TOML expresses the first `AND` example with a `rules` array:

```toml
[[rules]]
type = "and"
target = "proxy"
rules = [
  { type = "domain-suffix", value = "example.com" },
  { type = "dst-port", value = 443 },
]

[[rules]]
type = "match"
target = "DIRECT"
```

Native TOML configures process attribution under `[general]` and supports the
process/UID rule types:

```toml
[general]
find-process-mode = "strict" # off, strict (default), or always

[[rules]]
type = "process-name"
value = "curl"
target = "proxy"

[[rules]]
type = "process-path"
value = "/usr/bin/curl"
target = "REJECT"

[[rules]]
type = "uid"
value = 1000
target = "REJECT"
```

`IN-NAME` matches the inbound name and `IN-PORT` matches its listen port.
`SRC-IP-CIDR` and `SRC-PORT` use the client address reported by the datapath.
`IP-CIDR6` is stored as an IPv6 `IpNet`. `GEOIP` accepts a trailing
`no-resolve`, and `GEOSITE` accepts an `@attribute` suffix such as
`steam@cn`; the attribute filters the geo entries. `GEOIP`/`GEOSITE` and
process conditions are allowed inside logical rules. Geo conditions are
compiled recursively into those rules. If a required database is missing and
no automatic download can supply it, the loader warns and validation rejects
the unexpanded conditions, including nested logical rules. A cold Linux `run`
can defer a configured download that times out, cannot connect, or receives an
error response. See [automatic acquisition on Linux](#automatic-acquisition-on-linux)
and [ADR 0056](adr/0056-deferred-managed-geo.md).

Native TOML spells `PROCESS-NAME`, `PROCESS-PATH`, and `UID` as
`type = "process-name"`, `type = "process-path"`, and `type = "uid"`. Linux
can supply all three fields for local sockets (see 5.6). The Android VPN can
supply only the UID for eligible local TCP connections and UDP flows. A
condition with a missing field evaluates false and the flow continues.
[Android UID lookup](android-owner-uid.md)

**Autonomous systems.** `IP-ASN,64500,proxy` matches the destination ASN.
`SRC-IP-ASN,64500,proxy` or `IP-ASN,64500,proxy,src` checks the client IP.
Native TOML uses `type = "ip-asn"` or `type = "src-ip-asn"` with a numeric
`value`. Both forms work inside logical rules. Use a number without `AS`.

These rules require a trusted local MMDB v2 file such as GeoLite2-ASN, at most
64 MiB, named `ASN.mmdb` or `asn.mmdb` in the data directory (`-d`, otherwise
the configuration directory). xudao compiles the referenced prefixes at load
time and never downloads the database. Private VPN profiles reject ASN rules.
Provider refreshes that introduce uncompiled ASN rules fail. Reload the full
configuration with the database present.

During application routing, a destination `IP-ASN` condition can send the
hostname to the configured target resolver before proxy selection. This happens
only when evaluation reaches it without an IP. HTTP/TLS destination rewrites
do not trigger this lookup. Matching uses the first IPv4 result if available,
otherwise the first address. Only later conditions can reuse that result.
A failed lookup stops routing with `[ip-asn-resolve]`. Append `no-resolve`
(TOML `no_resolve = true`) to match only an IP already available at this
point. `SRC-IP-ASN` never requests DNS and rejects `no-resolve`.

### Rule providers

Both frontends compile `RULE-SET` in place at load time, preserving rule order.
For a top-level `domain` or `ipcidr` reference, `/rules` shows one `RuleSet`
with the provider name as its payload.

```yaml
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml # yaml (default), text or mrs
    url: https://example.invalid/ads.txt
    path: ./rules/ads.yaml # cache file for HTTP providers
    interval: 3600 # seconds between polls, 0 or absent disables polling
    header:
      User-Agent: [xudao]
    # proxy: DIRECT    # optional HTTP download route
  local:
    type: file
    behavior: domain
    format: yaml
    path: ./rules/local.yaml
    interval: 3600 # seconds; 0 or absent disables metadata polling
rules:
  - RULE-SET,ads,REJECT
```

```toml
[rule-providers.ads]
type = "http"
behavior = "domain"
format = "yaml"                    # yaml (default), text or mrs
url = "https://example.invalid/ads.txt"
path = "./rules/ads.yaml"          # cache file for HTTP providers
interval = "1h"                    # seconds or 30s / 5m / 1h
header = { "User-Agent" = ["xudao"] }

[rule-providers.local]
type = "file"
behavior = "domain"
path = "./rules/local.yaml"
interval = "1h"                    # poll metadata; 0 or absent disables polling

[[rules]]
type = "rule-set"
provider = "ads"
target = "REJECT"
```

**Domain matching changed in both TOML and YAML.** In a `domain` provider,
`example.com` now matches only that exact name. Use `+.example.com` to keep
matching the name and all its subdomains, or `.example.com` for subdomains
only. A `*` occupies exactly one whole label, including inside a pattern such
as `api.*.example.com`. Partial labels such as `api*` and empty labels fail
validation. Each pattern allows up to 253 bytes and eight wildcard labels.
The loader accepts at most 131,072 distinct wildcard patterns per provider
and rejects sets that exceed its memory or matching limits.

In mihomo YAML, `SUB-RULE,(DST-PORT,443),web` evaluates the entries in
`sub-rules.web` in order only for port 443. A `RULE-SET` entry there keeps
its condition, target, position and `no-resolve` setting across provider
updates. If no entry matches, evaluation continues after `SUB-RULE`.
Using `RULE-SET` as the condition itself or inside `AND`, `OR` or `NOT` fails
with `[rule-set-condition]`. Sub-rules cannot nest.

`RULE-SET,provider,target` accepts only `no-resolve` as an optional fourth
field. In native TOML, set `no_resolve = true` (alias `no-resolve`) on the
`type = "rule-set"` entry. The setting also applies to TOML rules that replace
included YAML rules and survives provider refreshes.

`domain` and `ipcidr` never trigger DNS on their own. For an IPv4-mapped
IPv6 destination, `ipcidr` checks the original address first and then its IPv4
form. Standalone `IP-CIDR` rules still check only the original address.

A `classical` provider expands individual rules in place. Omit their targets
and `MATCH`. Adding `no-resolve` to the reference restricts destination CIDR,
`GEOIP` and `IP-ASN` entries to an already available IP. If that provider
contains `AND`, `OR` or `NOT`, the option fails validation with
`[rule-set-no-resolve]`.

All three behaviors accept `yaml` (default) and `text`. File and HTTP providers
also accept `mrs` for `domain` and `ipcidr` only. MRS v1 requires one Zstandard
frame, at most 32 MiB decoded, with 1–500,000 declared entries and a matching
behavior. An invalid refresh leaves the previous rules active.

Mihomo YAML HTTP providers require a valid URL. If `path` is omitted or `""`,
the cache defaults to `rules/<digest>` for rules or `proxies/<digest>` for
proxies. The filename is the lowercase hexadecimal MD5 of the configured URL
bytes, including the query string, without normalization or a file extension.
Whitespace-only paths fail validation. File providers and native TOML still
require an explicit path. Both derived and explicit HTTP cache paths are
checked against the main and included configuration files, including symlink
aliases, before publication.

File providers and Geo databases are inputs: a relative path resolves against
the data directory passed with `-d` (or the config file's parent when `-d` is
omitted). For `type: http`, `path` is the cache path. On Linux the packaged
service uses `--directory /etc/xudao`, which is read-only under
`ProtectSystem=strict`, so a relative HTTP cache path resolves below
`/var/lib/xudao`, preserving its subdirectories (`./rules/ads.yaml` becomes
`/var/lib/xudao/rules/ads.yaml`). An explicit absolute cache path is used as
written, and a custom data directory keeps mihomo's resolution. A relative
cache path that would escape `/var/lib/xudao` (such as `../etc/...`) is
rejected with `provider-cache-path`. For `type: http`, an existing cache is
read without touching the network; on a
cache miss the URL is fetched with the configured headers, a 10-second
connect/read timeout, redirects, and an 8 MiB limit. After configuration
validation, the loader publishes new caches atomically with mode `0600`. Fetch
errors name the provider and redact the URL to scheme and host. A positive
`interval` enables regular polling with a 60-second minimum. HTTP providers
fetch a candidate and file providers poll local modification time and length.
Both frontends accept `proxy` on HTTP rule providers to select a download
route. If that route needs live group selection, the daemon attempts the
pending download at startup even with a zero or omitted interval. At those
intervals, further attempts require an on-demand update. [HTTP provider download routing](provider-fetch-routing.md)

Limits are 8 MiB per file, 500,000 entries, and 4096 bytes per entry. The
scheduler watches at most 512 file providers and performs at most 64 file
metadata checks per polling iteration. Excess file providers are skipped with
a warning. Each provider commits independently.
[Live provider updates](provider-live-updates.md)

### Proxy providers and groups

Proxy providers inject their nodes into `outbounds` before group expansion:

```yaml
proxy-providers:
  sub:
    type: http
    url: https://example.invalid/subscription
    path: ./proxy_provider/sub.yaml
    interval: 3600
    header:
      User-Agent: [clashmeta]
    filter: "^HK"
    exclude-filter: "quota|expire"
    exclude-type: "http"
    override:
      additional-prefix: "[sub]"
      udp: true
    health-check:
      enable: true
      url: https://example.invalid/generate_204
      interval: 300
      timeout: 5000
      expected-status: 204
      lazy: false

proxy-groups:
  - name: auto
    type: url-test
    use: [sub]
    filter: '^\[sub\]HK'
    exclude-filter: "backup"
    empty-fallback: REJECT
    default-selected: "[sub]HK 01"
  - name: all
    type: select
    include-all: true
    exclude-type: "Shadowsocks|Direct|Reject"
```

Proxy-provider `path` values follow the same rule: `type: file` resolves against
the data directory as an input, while `type: http` caches below `/var/lib/xudao`
when `-d /etc/xudao` is used.

Provider `filter`/`exclude-filter` match the original node name. The provider
then adds `override.additional-prefix` and `override.additional-suffix`
(1024 bytes combined). The final names must avoid `DIRECT`, `REJECT` and
existing outbound names, ignoring ASCII case. A provider allows up to 100,000
nodes and 8 MiB of resulting names. Group filters apply to the final names of
automatically included nodes only. Members are explicit proxies in
declaration order, then automatic top-level proxy nodes sorted by name, then
provider nodes in provider order (explicit `use` order, or provider name
order for automatic inclusion) and node order. Exact duplicate names keep the
first occurrence. An empty group uses its `empty-fallback`. After expansion and
filtering, when all providers are available, a group with no members and no
fallback fails validation. A missing `default-selected` produces a warning and
selects the first member. An unknown `use` provider fails validation only when
`use` is retained, as in ordinary groups and `include-all-proxies` groups.
`include-all` and `include-all-providers` replace `use`, so unknown names in
the original list are not checked.

`include-all` adds every usable top-level proxy node (not proxy groups) and
every proxy provider, replacing `use` with all providers. `include-all-proxies`
adds only top-level nodes and keeps `use`. `include-all-providers` replaces
`use` with every provider. Explicit `proxies` are kept, subject to
`exclude-type`. Automatic inclusion in one load or provider update shares a
bound of 1,000,000 members or 64 MiB of names, including provider names.
Exceeding either fails with `[mihomo-auto-group-limit]`.

`exclude-type` is a `|`-separated list matched ignoring ASCII case. Whitespace
is significant and values are not regular expressions. On a group it matches
the canonical outbound type name after conversion (`Shadowsocks`, `Selector`,
`Direct`, `Reject`, ...) and filters explicit and automatic members. On a proxy
provider it matches the raw declared `type` token (`ss`, `http`, ...). The same
node declared as `type: ss` is filtered by a group `exclude-type: Shadowsocks`
after conversion, while the provider must use `exclude-type: ss`.

Provider `exclude-type` runs after the provider document has been parsed as
YAML and its fields deserialized. An excluded node still has to satisfy the
document structure and field types, so `port: 70000` fails during `u16`
deserialization. Exclusion happens before protocol conversion and name-conflict
checks.

Provider `override.udp` replaces each included node's `udp` value on load and
refresh. An explicit `false` keeps the node out of application UDP selection.
`true` cannot add transport support. HTTP stays TCP-only and warns on `udp: true`. SSH
stays TCP-only. VLESS follows the flag (XUDP when true, disabled when false).
TUIC rejects `udp: false` with `[tuic-unsupported-option]`, so leave it true or
unset. The override applies only to that provider.

**Provider TLS and routing.** On load and refresh, only the boolean
`override.skip-cert-verify` replaces a node's verification setting. Explicit
`false` restores verification. `true` can weaken ordinary TLS checks but never
disables Hysteria2 certificate pins or REALITY authentication. In `override`,
`skip_cert_verify`, `allow-insecure` and `allow_insecure` warn and have no
effect. Invalid types fail with `[provider-override-invalid]`.

An HTTP provider's `proxy` routes its download. `dialer-proxy` requests a
chain for member connections. An active provider chain fails before the
provider is read (`[provider-dialer-proxy]`). Only `override: {dialer-proxy: ''}`
can clear a valid provider chain. Use it only if members may connect without
that hop. Unsupported pin, interface or routing-mark requirements in `override`
fail with `[provider-override-unsupported]`. An individual node requiring an
unsupported pin, binding or chain is skipped, so references to it can fail.

Group `include-all*`, group and provider `exclude-type`, and provider
`override.udp` were previously reported under `has unsupported keys` and
ignored. They now take effect. Review imported profiles before upgrading.

At cold startup an uncached HTTP subscription can be deferred after a transient
fetch failure or when its download route needs live selection or unavailable
subscription members. The daemon attempts a pending route once at startup
regardless of `interval`. An affected empty group defaults to `REJECT`. A select group
with a missing saved or configured choice uses `REJECT` while waiting for the
member. A positive `interval` enables recovery retries and then regular
refresh with a 60-second minimum. PUT also refreshes the named subscription.
Both paths validate TLS settings, groups, and health plans against the active
peers before committing the cache and snapshot. [Live provider updates](provider-live-updates.md)

The `health-check` block runs HTTP(S) probes through every loaded node of a
proxy provider, even when no group uses it. `enable` defaults to `true` when the
block is present. Defaults are `http://www.gstatic.com/generate_204`, an
`interval` of 300 seconds, a `timeout` of 5000 milliseconds, any 2xx status, and
`lazy: false`. `expected-status` accepts an exact HTTP status code. For provider
checks, a zero interval or timeout uses the corresponding default. Health
intervals are capped at 365 days and timeouts at 60 seconds. Each round waits
for its probes to finish before sleeping for the configured interval. A lazy
provider runs its first round when routing uses one of its nodes, an API health
query reads a node, or a health-checked group that shares the provider's checks
is first used. It then polls normally.

The engine accepts up to 512 enabled provider checks covering up to 8192 nodes.
These checks share the limit of 16 concurrent probes with group checks. Each
provider owns the periodic `/proxies` and `/providers/proxies` results for its
nodes. Groups can reuse these results under the conditions in section 4.
A successful reload rebuilds schedules and retains the history of nodes still
present in the configuration.

### 5.1 Runtime-pending settings

`check` validates the model. On Linux, `run` starts transparent TCP and UDP
capture when `tun.enable` is true (5.5). Sniffing supports HTTP/TLS over TCP,
QUIC over UDP, and plaintext DNS on explicit TCP/UDP ports (5.3).

DNS is wired: the engine builds an `xudao-dns` resolver from the `[dns]` model
and starts the UDP/TCP listener. `check` builds the resolver and validates DNS
options, including compiled geosite matching for policies and fake-IP filters,
without binding listeners. `system` is accepted as a DNS server value. The
`[dns.hosts]` map supplies static answers that `use-hosts` consults before
upstreams; `use-system-hosts` reads `/etc/hosts` when enabled.

See [controller and proxy access](#controller-and-proxy-access) for listener
addresses, API secrets and inbound access policy. `tcp-concurrent`,
`keep-alive-idle`, `keep-alive-interval`, and `unified-delay` drive outbound
TCP dialing and health-check measurement (5.9). Linux supports an explicit
[outbound interface](#linux-outbound-interface) with or without TUN capture.
`routing-mark` is stored for future runtimes. The control API applies
`external-controller-cors` (5.8).
`find-process-mode` drives Linux-local attribution (5.6); it is
available as `find-process-mode` (or `find_process_mode`) under `[general]` in
native TOML and as `find-process-mode` in the mihomo frontend.
Geo databases are discovered in the `-d` data directory as
`GeoIP.dat`/`geoip.dat` and `GeoSite.dat`/`geosite.dat` unless an explicit config
path or environment variable takes precedence. See
[automatic acquisition on Linux](#automatic-acquisition-on-linux) for the
supported geo update settings.

The Linux CLI implements `profile.store-selected` and `profile.store-fake-ip` in both frontends. Both flags default to `false`. `store-selected` persists only explicit selections, not automatic selections. [CLI profile persistence](cli-profile.md)

Use `-d/--directory` to set the data directory and `-f/--config` for the config
path:

```sh
xudao check --offline --strict -d /var/lib/mihomo -f /var/lib/mihomo/config.yaml
```

Known deviations from mihomo in this package:

- VLESS REALITY Vision supports Safari and iOS on raw TCP. Browser profiles and UDP settings follow
  the [VLESS compatibility rules](#vless-tls-profiles-and-reality-vision).
  [TCP multiplexing](#outbound-tcp-multiplexing) supports `h2mux`, `smux`, and
  `yamux` for VMess AEAD, ordinary VLESS, and Trojan.
- The HTTP/1.1 camouflage transport supports `GET` and `POST`. gRPC uses a
  dedicated HTTP/2 connection per proxy session. gRPC compression, pooling,
  and keepalive tuning are outside the supported subset.
- `tun` maps to Linux transparent capture with documented approximations (5.5).
  Regular `http` and `file` provider polling has a 60-second minimum. File
  providers poll metadata and apply changes to the named provider. Cold startup
  can download missing HTTP caches through nested `select` groups, including
  members from files, caches, and subscriptions staged during the load. A
  provider that needs a live selection gets its first attempt at daemon startup. [HTTP provider download routing](provider-fetch-routing.md)
- Section 5.2 describes DNS deviations and the supported `hosts` syntax.
- Section 5.4 lists UDP-capable outbounds. The YAML frontend warns when
  `udp: true` is set on a TCP-only HTTP CONNECT node.
- Both frontends support `UID`/`PROCESS-*` rules and Linux `find-process-mode`.
  Forwarded traffic, containers in a separate network namespace, and SOCKS UDP
  lack an attributable local socket tuple. The Android VPN can supply a UID
  for eligible local TCP connections and UDP flows. [Android UID lookup](android-owner-uid.md)
- `check` rejects unexpanded geo routing rules. A cold Linux `run` can defer a
  failed managed download and skip dependent rules only with `dns.strict` off.
  Strict DNS requires [local data or a matching cache](#automatic-acquisition-on-linux).
  Without automatic acquisition, `run` still rejects unexpanded routing rules
  but warns and skips DNS-only GeoSite patterns with no discovered database.

### 5.2 DNS resolver and engine integration

`dns.enable` starts the TCP and UDP listener. Native TOML defaults to off; a
mihomo YAML `dns:` mapping defaults to on. With DNS disabled, xudao still
resolves hostnames internally, using configured servers or, by default, system
DNS with public fallback. On Linux the listener defaults to `127.0.0.1:1053`
with a warning if `listen` is omitted. Keep it on loopback unless you intend to
serve other hosts. A LAN or wildcard bind can expose a recursive resolver;
restrict access to trusted clients on **both** TCP and UDP. `dns.strict` does
not authenticate clients.

The DNS listener limits concurrent UDP requests and TCP sessions independently.
All bound addresses share the same resolver and one limit per transport.
On Linux each limit is `min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))` at
listener startup, leaving room for dials and probes. A soft limit of 1024 allows
64 of each. Other platforms allow 256 of each. At capacity the listener pauses
UDP reads or closes excess TCP connections. Forwarded TCP DNS still
passes through the [transparent TCP listener](#linux-tcp-admission) first.
DNS and proxy listeners back off from 100 ms to 1 s on repeated `EMFILE` or
`ENFILE` errors.

All outbound dialing takes a `xudao-proxy::Dialer` carrying the socket mark and
the engine resolver. Proxy server hostnames, including Hysteria2 server names,
use `resolve_proxy_server`; DIRECT target domains use `resolve_direct`. TLS SNI
and WebSocket `Host` continue to use the original hostnames. Protocol unit tests
without an injected resolver fall back to `tokio::net::lookup_host`.

Fake-IP routing: when a destination IP belongs to the fake-IP range, the engine
replaces the target host with the mapped domain (keeping the port) before rule
selection and dialing. An unmapped fake IP is rejected with a clear error and is
never dialed. Real DNS answers still populate the IP-to-domain map, but the
destination IP is kept for dialing.

#### Strict DNS

Set `enable = true` and `strict = true` under `[dns]` (mihomo YAML: `dns.enable`
and `dns.strict`). `strict` and `respect_rules` are independent booleans, both
`false` by default. Strict mode requires DNS to be enabled after any TOML
overrides (`[dns-strict-disabled]`). `xudao check --strict` only treats load
warnings as errors; it does not enable DNS protection or test connectivity.

This standalone TOML assumes a separate SOCKS5 proxy on `127.0.0.1:1080` that
can reach `1.1.1.1` over TCP/53. Both endpoints are IP literals, so no bootstrap
lookup is needed. `#edge` sends DNS through the proxy even though the final
rule sends application traffic directly.

```toml
version = 1

[inbounds.mixed]
listen = "127.0.0.1:7890"

[outbounds.edge]
type = "socks5"
server = "127.0.0.1"
port = 1080

[dns]
enable = true
listen = "127.0.0.1:1053"
strict = true
nameservers = ["tcp://1.1.1.1:53#edge"]

[[rules]]
type = "match"
target = "DIRECT"
```

Point clients at `127.0.0.1:1053` or test with
`dig @127.0.0.1 -p 1053 example.org A` and repeat with `+tcp`.
Use a fresh name when testing proxy failure: hosts, fake-IP and cached answers
may need no upstream exchange. The example does not install
[Linux transparent capture](#55-tun-datapath-mapping-linux).

- Strict mode requires a proxy for every upstream exchange for a client name or
  target, including `DIRECT` and VLESS XUDP targets. It ignores
  `direct_nameservers` for these lookups. It does not change the traffic route.
- A matching YAML `nameserver-policy` is final, even if empty or exhausted.
  Without a match, xudao tries `nameservers` (YAML `nameserver`), then `fallback`.
  In either case xudao skips `#DIRECT` and any rule, alias or group that
  selects `DIRECT`. `REJECT` and unknown selectors fail the attempt without a
  direct retry. Untagged servers, including `system`, qualify only when
  [endpoint routing](#dns-upstream-routing) selects a proxy.
- A configuration can load without a usable proxy. With **either** `strict` or
  `respect_rules` enabled, the UDP and TCP listener returns `SERVFAIL` for
  ordinary single-question queries if eligible upstreams are exhausted or
  resolution times out. An internal lookup fails without dialing the target.
  At debug level, check the DNS route, bootstrap path and failure code (for
  example `E_DNS_POLICY`).

When neither flag is enabled, an ordinary listener answers a valid
single-question query with `SERVFAIL` when every available upstream fails its
query for a transient reason or the request deadline expires. `NXDOMAIN`,
permanent errors, and malformed queries keep their existing behavior.

**Before enabling strict DNS**, check [HTTP provider bootstrap](#provider-refresh)
and supply local files or matching caches for [managed geo data](#automatic-acquisition-on-linux).
`respect_rules` alone does not impose these download restrictions.

**Limits:** This is not a kill switch. It protects DNS handled by xudao, not
excluded forwarded traffic, application-managed DoH/DoT or other resolvers
outside capture. It does not change Android VPN capture. Plain DNS stays
plaintext beyond the proxy; use DoH, DoT or DoQ for encryption to the resolver.
Direct bootstrap can disclose infrastructure names.

#### DNS upstream routing

**Upgrading:** `respect-rules: true` was previously ignored. Existing profiles
that set it now route untagged upstreams even with `strict` off. Review the
routes for each resolver, including system servers. `respect_rules` alone
allows `DIRECT`; only `strict` requires a proxy.

By default, untagged servers are direct. `respect_rules = true` (YAML
`respect-rules: true`) routes untagged upstreams by the **DNS server endpoint**,
not by the name in the question. In `rule` mode xudao matches the server's
hostname or literal IP, port and transport (UDP for UDP/DoQ, TCP for
TCP/DoT/DoH), without first resolving the hostname or copying client
metadata. `global` uses `GLOBAL`;
`direct` selects `DIRECT`. For example, to replace `#edge` above, enable
`respect_rules`, remove the suffix and put an `ip-cidr` rule for `1.1.1.1/32`
targeting `edge` before the final `match`. Without that rule, `DIRECT` fails
strict DNS.

After the last `#`, use at most one selector. A named outbound or nested group
such as `#edge` overrides mode and rules. `#RULES` requests endpoint routing
for this server even when `respect_rules` is off. A rule can still select a
proxy named `RULES`. `#DIRECT` permits a direct exchange only outside strict
mode. Rule-selected and strict routes keep the same final outbound across
address retries and UDP-to-TCP retry for that exchange.

Separate `key=value` hints with `&`. For example, `#edge&h3=true` selects
`edge` and leaves HTTP/3 disabled. The resolver ignores hints and warns once
for `h3` and once for other unsupported parameters, without echoing the
fragment. Multiple selectors and the TLS options `skip-cert-verify`,
`insecure`, `allow-insecure` and `no-verify` fail validation.

`system://` and `dhcp://system` are aliases for `system`. Other `dhcp://`
values fail validation. With `respect_rules` or `system#RULES`, xudao routes
each usable server from `/etc/resolv.conf` separately by IP, port and UDP
transport. Otherwise plain `system` uses direct DNS where permitted.
`system#edge` keeps `#edge` on every expanded server. Proxy-node resolution
and direct-only DNS bootstrap skip servers tagged with `#RULES`.

When selected, `rcode://<code>` returns a local response with no answer
records or upstream traffic, even in strict mode. Accepted names are
`success` (`noerror`), `format_error` (`formerr`), `server_failure` (`servfail`),
`name_error` (`nxdomain`), `not_implemented` (`notimp`) and `refused`.
`default-nameserver` and `proxy-server-nameserver` reject fixed responses
because these lookups need real addresses.

#### DNS bootstrap

Use IP literals or [hosts](#dns-hosts) entries to avoid direct bootstrap.
Otherwise configure reachable direct resolvers for infrastructure names. The
following TOML and YAML keys take lists of strings (default `[]`):

| Native `[dns]`             | mihomo `dns`              | Purpose                                                           |
| -------------------------- | ------------------------- | ----------------------------------------------------------------- |
| `proxy_server_nameservers` | `proxy-server-nameserver` | Resolve proxy node names directly, before `default_nameservers`.  |
| `default_nameservers`      | `default-nameserver`      | Bootstrap DNS server names locally; also used for proxy nodes.    |
| `direct_nameservers`       | `direct-nameserver`       | Resolve `DIRECT` targets only outside strict mode. Not bootstrap. |
| `fake_ip_filter`           | `fake-ip-filter`          | Select which names receive synthetic answers in fake-IP mode.     |

Local DNS server bootstrap uses `default_nameservers` in order. Strict mode
also tries `proxy_server_nameservers` afterward. Both modes accept direct
UDP, TCP or DoT endpoints with literal IP addresses, including `#DIRECT`.
For DoT the certificate must cover that IP. An explicit `system` expands the
system resolver list once. Proxied endpoints and DoT hostnames are skipped.

Proxied DoQ and DNS over VLESS XUDP need a numeric peer, so xudao resolves
the DNS server before opening that path. A proxy that
accepts a hostname can instead resolve it remotely. A zero-TTL bootstrap
answer can serve the current lookup but stays out of the cache.

Proxy-node lookups also keep validated positive A and AAAA answers in a separate
cache. An answer expires with its TTL, capped at 60 seconds. The cache holds
at most 256 entries. Only answers with at most 16 addresses are cached, and a
larger answer is still returned in full. Errors, zero TTL answers, and
unvalidated answers are not stored, and an ordinary DNS cache flush clears the
cache. It is separate from ordinary targets, client queries, and DNS-server
bootstrap.

When several connections resolve the same proxy node at the same time, they may
share the first A-query result from the first DNS server set. The wait lasts at
most 250 ms from the first registration, and a timeout or no cacheable valid
answer lets each query continue independently.

In strict mode, the infrastructure lists and regular servers stay separate.
Client and target queries never use the bootstrap lists. Proxy nodes cannot
fall back to regular servers. There are no implicit public resolvers; missing
required bootstrap fails the lookup.

Outside strict mode, proxy nodes can fall back to direct entries in the regular
list. If `nameservers` is empty, xudao uses `default_nameservers` or, if that
list is also empty, `1.1.1.1` and `8.8.8.8`. Local DNS server bootstrap uses
those public defaults only when `default_nameservers` is absent or empty.
If a nonempty list has no usable server or all attempts fail, bootstrap fails.

Native TOML also accepts hyphenated aliases for these keys, `respect_rules` and
`fake_ip_filter_mode`, and singular forms of the three infrastructure/target
server list keys. The regular key is **`nameservers`**, not `nameserver`.
Unknown `[dns]` keys warn even in standalone TOML. In an overlay, `false` and
`[]` explicitly override inherited flags and lists.

#### DNS transports and answers

Upstreams accept `system`, bare IPs, `udp://`, `tcp://`, `tls://` (DoT,
default port 853), `https://` (DoH, default port 443, URL path), and
`quic://host[:port]` (DoQ, default port 853). Bracket IPv6 literals when specifying
a DoQ port, as in `quic://[2001:db8::53]:8853`. DoT uses ALPN `dot`. DoH
advertises only ALPN `http/1.1` and uses `application/dns-message` POST bodies,
Content-Length and chunked responses, and a 64 KiB body cap. DoQ uses ALPN `doq`
and one bidirectional QUIC stream per query. Each stream carries a single query
and response, each with a two-byte length prefix, a zero DNS message ID, and a
65,535-byte message limit. The resolver restores the original ID before
returning the response. All three transports verify certificates with rustls
using the configured TLS roots or the default webpki roots. Direct upstreams use
5-second connect/read timeouts and honor `mark` on Linux.

For [DNS route selectors](#dns-upstream-routing), `REJECT` and unknown
selectors fail the nameserver attempt.

Plain UDP accepts both `192.0.2.53#proxy` and `udp://dns.example:5353#proxy`.
An untagged `udp://` hostname requires `respect_rules`. Otherwise use IP
literals for direct plain UDP and always for plain TCP. A proxied UDP exchange uses
the selected outbound's UDP support (see 5.4), caps DNS messages at 65,535
bytes, and applies connect and exchange timeouts. If a UDP response sets TC,
the resolver retries the same destination over TCP through the selected
outbound, with a fresh timeout for each phase. HTTP outbounds return
`E_DNS_UNSUPPORTED` for UDP. After a failed attempt, the resolver moves to the
next eligible nameserver in order.

Use `quic://dns.example:853#proxy` to send DoQ through a UDP-capable outbound.
The resolver bootstraps `dns.example` locally and passes the resulting IP to the
outbound. TLS still verifies the certificate against `dns.example`. The proxy
setup and QUIC handshake share a 5-second connect budget, and the DNS stream
has a separate 5-second read budget. Each uncached query uses a new connection
with one bidirectional stream. The resolver allows up to 64 concurrent proxied
DoQ attempts. Address retries keep the same selected outbound. If the selected
outbound fails or cannot carry UDP, the resolver moves to the next configured
nameserver. See [ADR 0019](adr/0019-proxied-doq.md).

On Android, direct DoQ, including `#DIRECT`, uses the resolver's protected UDP
socket and keeps the configured hostname as the TLS identity. Leave `mark`
unset. Proxied DoQ requires a dialer that supports protection for the selected
route. A protection failure terminates the query with `E_PROTECT`.
[Android socket protection](android-socket-protection.md)

Resolution behavior:

- `nameserver-policy` is ordered first-match-wins with exact, `+.suffix`,
  `*.suffix`, middle `*` globs (`time.*.com`), and `geosite:CODE` patterns.
  Each configured `geosite:CODE` entry is compiled into one compact matcher from
  `GeoSite.dat`, including `@attribute` filters, while preserving policy order.
  Only outside strict mode can a matched policy fall back to the regular
  nameservers and then the configured fallback list.
- YAML `nameserver-policy` expands comma-separated keys in order. For example,
  `geosite:cn,private` applies the prefix to both codes. `rule-set:` also
  applies to every name in its list.
  If the same pattern has different server lists after expansion, xudao warns
  and keeps the first list. Empty patterns fail validation. Limits are 256
  patterns per key and 4096 total, with at most 65,536 copied server
  specifications and 64 MiB of copies.
- Use `rule-set:names` or `rule-set:first,second` in YAML `nameserver-policy`
  and `fake-ip-filter`, or in native TOML `fake_ip_filter`. Configure
  `nameserver-policy` in YAML, including YAML loaded through TOML `include`.
  There is no native `nameserver_policy` table. Provider names are case-sensitive.
  Both settings together allow 256 distinct [rule providers](#rule-providers),
  4096 references and 256 KiB of referenced names. Repeated filter references
  count toward the limits but are matched only once.
- DNS reuses compiled `domain` sets, including MRS and inline data. A `classical`
  set can supply `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD` and `DOMAIN-WILDCARD`.
  In `DOMAIN-WILDCARD`, `*` spans zero or more bytes including dots and `?`
  matches one byte. For example, `*.example` matches `a.b.example` here.
  In a `domain` set or a plain `fake-ip-filter` pattern, that star matches
  exactly one label. Each classical set allows up to 256 keywords and 256
  wildcard patterns for DNS, with a separate 64 KiB limit for each category.
- DNS skips non-domain entries with a warning. Missing, unavailable, `ipcidr`
  or empty sets fail validation, as do sets with no usable domains,
  `DOMAIN-REGEX`, `GEOSITE`, nested `RULE-SET` or logical conditions.
- DNS-only file and HTTP providers follow the usual [refresh settings](#provider-refresh).
  Updates publish DNS and routing rules together. Invalid updates keep the
  previous snapshot. At startup, an uncached download through a proxy or under
  strict DNS can fail before any DNS or HTTP request if resolving its hostname
  depends on a rule set that is still loading. There is no system DNS fallback.
  Preseed trusted caches or use local providers. A literal IP avoids that lookup.
- `fake-ip-filter` and `nameserver-policy` share a matcher for the same GeoSite
  code and attribute with each other and with routing. Both support the same
  exact, suffix, keyword, and bounded regex entries.
- Outside strict mode, a configured `direct-nameserver` precedes regular and
  fallback servers for `DIRECT` targets. YAML `direct-nameserver-follow-policy`
  tries a matching policy before that list.
- YAML `dns.ipv6` controls whether proxy-server and direct hostname lookups
  request AAAA records, not IPv6 packet capture or explicit client AAAA queries.
- `fake-ip` mode allocates stable addresses from `fake-ip-range` (IPv4 only,
  first host address, bounded at 64k entries) with a TTL-bounded reverse map.
  `fake_ip_filter_mode` (YAML `fake-ip-filter-mode`) defaults to `blacklist`:
  matches such as `+.lan` use real DNS. With `whitelist` only matches get fake
  IPs. In `fake-ip-filter`, each whole-label `*` matches exactly one nonempty
  label. A bare `*` matches `printer` or `PRINTER.`. `*.example` matches
  `a.example` but excludes `example` and `a.b.example`. The same rule applies
  to interior stars such as `time.*.com`. Use `+.example` for the domain and
  all its subdomains.
  Real lookups still obey strict DNS. A answers use a 1-second TTL (clamped
  to 1-60). For names eligible for a synthetic A answer, AAAA, HTTPS, and SVCB
  queries return empty NOERROR responses, so clients cannot use real-IP hints
  from those records to bypass the synthetic mapping; such clients also do not
  receive record-based ECH or ALPN parameters from those replies. Other query
  types are forwarded. Filtered names resolve real addresses, and `redir-host`
  behavior is unchanged.
- Set the response cache capacity with YAML `dns.cache-max-size` (alias
  `cache-size`) or TOML `dns.cache_max_size` (aliases `cache_size`,
  `cache-max-size`, `cache-size`). Use one spelling and an integer from 0 to
  65,536. Omission or `0` selects 4096 entries in mihomo YAML and 8192 in
  standalone TOML. In a TOML overlay, `0` resets the size to 8192 and omission
  preserves an existing YAML DNS section's size. The separate proxy-node cache
  uses the smaller of this capacity and 256.
- Upstream replies must match the request ID and echo each question's name,
  type and class. For dialing and bootstrap, xudao uses only A or AAAA records
  for the queried name or the final name in its CNAME chain. Unrelated records
  cannot supply a destination address.
- The response cache keys on lowercased qname, qtype, qclass, and upstream-list
  identity. Entries expire with the smallest answer/authority TTL. Cache hits
  lower every answer, authority and additional record TTL to the smaller of
  its own remaining lifetime and the entry's, and never raise one. A zero TTL
  stays zero, and OPT and other pseudo-record fields keep their values.
  Fake-IP synthetic answers are not cached. `cache-algorithm` selects the
  eviction policy: `lru`
  (the default) or `arc` (Adaptive Replacement Cache). Both policies keep a
  bounded entry count, and eviction never changes TTL expiry or Fake-IP state.
  An unknown value fails configuration validation; native TOML uses
  `cache_algorithm` (alias `cache-algorithm`).
- `system` resolves `/etc/resolv.conf` at construction and ignores loopback and
  the listener's own address to avoid loops. An empty result is reported only
  when `system` is actually selected.
- UDP listener responses are truncated to the request EDNS payload size (512
  bytes minimum) with TC set; TCP listener replies remain length-prefixed.

Known DNS deviations:

- `prefer-h3` does not enable HTTP/3.
- A direct DNS dialer only accepts an IP literal. If a hostname reaches that
  path it returns a clear error instead of recursively querying itself.

#### DNS hosts

`use-hosts` enables the configured map in mihomo YAML (`hosts` at the top
level) and native TOML (`[dns.hosts]`, enabled by `use_hosts`). Quote pattern
keys in both formats. Names are ASCII case-insensitive and trailing dots are
ignored.

| Key                  | Matches                                                   |
| -------------------- | --------------------------------------------------------- |
| `example.com`        | The exact name                                            |
| `*.example.com`      | One label before `example.com`, such as `www.example.com` |
| `edge.*.example.com` | One label between `edge` and `example.com`                |
| `.example.com`       | Subdomains at any depth, excluding `example.com` itself   |
| `+.example.com`      | `example.com` and subdomains at any depth                 |

`*` can occupy multiple whole labels, as in `*.*.example.com`, and can appear
in suffix patterns such as `+.example.*`. Matching works from right to left
and tries a literal label first, then a single-label `*`,
then a suffix. An explicit apex entry or a leading-dot entry takes precedence
over the corresponding part of a `+.` entry. Configured matches take precedence
over exact entries from `/etc/hosts`, which `use-system-hosts` (`use_system_hosts`
in TOML) enables independently.

Values can be one IP address, a list of IP addresses, or a single dotted ASCII
domain alias. A and AAAA answers use the addresses of the requested family,
have a 60-second TTL, and populate the real-IP-to-domain map. If the winning
entry lacks that family, normal resolution resumes without trying a broader
hosts pattern. This preserves xudao's existing behavior. The DNS listener tries
hosts before fake-IP allocation or upstream queries.

Alias chains use the same pattern matching at each target. The resolver rejects
cycles and chains longer than 16 hops. A CNAME query returns the first alias
target. For A and AAAA, a chain that ends at a configured IP entry supplies
addresses for the original name. If the chain ends at an unconfigured name, the
listener resolves that name and includes a CNAME in its response.

Partial-label globs, `?` and bracket globs, regexes, and `geosite:` or `rule-set:`
selectors are unsupported as hosts patterns. Alias targets must be concrete
domains. The special mihomo `lan` value and lists of aliases or mixed aliases
and IP addresses are unsupported.

The [Chinese guide](i18n/zh-CN/config.md#linux-混合-tun-与-dns-劫持) covers listener
limits. Translation of hosts patterns and aliases is pending.

### 5.3 Domain sniffing and plain HTTP forwarding

TCP and UDP sniffing apply to bare-IP destinations such as transparent
captures. Explicit domain targets and fake-IP mappings supply their own
domains and bypass sniffing.

- Inspection requires `sniffer.enable` (default `false`), `parse-pure-ip` and a
  matching port. If the original mihomo YAML enables sniffing and declares HTTP,
  TLS or QUIC without DNS, omitted `parse-pure-ip` and `override-destination`
  default to `true`. Explicit values win. Native TOML and sniffers added or
  first enabled by a TOML overlay default both flags to `false`.
- Declaring DNS anywhere in the enabled block, including via an overlay, turns
  off both implied defaults for the whole block. YAML warns if `parse-pure-ip`
  is omitted. Set it explicitly to `true` to inspect DNS questions.
- `sniff.<protocol>.ports` accepts single ports and inclusive ranges such as
  `8080-8880`. In mihomo YAML a
  declared protocol with omitted ports defaults to 80 for HTTP and 443 for TLS
  or QUIC. An explicit `ports: []` disables that protocol. Native TOML adds no
  default ports. An overlay that omits ports keeps inherited lists.
- With an empty or absent `sniff` map, YAML also accepts the deprecated
  `sniffing` protocol list. A nonempty `port-whitelist` supplies shared ports.
  Otherwise protocol defaults apply. A nonempty `sniff` map takes precedence.
  Native TOML ignores both legacy keys.
- `skip-src-address` and `skip-dst-address` accept IPv4 and IPv6 addresses or
  CIDRs. A source or original destination match skips inspection before any
  payload read for sniffing, including DNS and later QUIC host changes.
  IPv4 rules also match IPv4-mapped IPv6 addresses. Invalid entries, `geoip:`,
  `rule-set:` and unknown `skip-` or `skip_` options fail validation.
- `HTTP` parses the request line and headers up to `CRLFCRLF` (8 KiB maximum)
  and uses the case-insensitive `Host` header; `CONNECT` requests are ignored.
- `TLS` parses a single TLS record carrying a ClientHello (16 KiB maximum) and
  extracts the SNI hostname; ALPN identifiers are parsed but not routed on.
  Malformed, truncated, or non-TLS records never panic and never fail the
  connection.
- `QUIC` decrypts the leading client Initial packet in the first UDP datagram
  for QUIC v1 and v2. It extracts SNI when the full ClientHello is present in
  that packet, including when split across CRYPTO frames in the packet. The
  inspection limit is 16 KiB. A partial ClientHello, unsupported version, or
  parse failure falls back to normal routing.
- `DNS` is an opt-in xudao extension for one plaintext question in the first
  UDP datagram or length-prefixed TCP frame. Its default port list is empty.
  See the configuration examples, accepted wire forms and privacy behavior.
  [DNS message sniffing](sniff-dns.md)
- `force-dns-mapping: true` gives a known real-IP-to-domain mapping precedence
  over sniffing; when no mapping exists the sniffer still runs. When false, the
  mapping is only used if sniffing produced no usable domain.
- Sniffed domains feed rule matching and connection tracking. For HTTP and TLS,
  `override-destination: true` uses that domain for dialing. An explicit
  `sniff.<protocol>.override-destination` of `true` or `false` takes precedence
  over the global flag. QUIC keeps the original IP and warns
  on an explicit QUIC override of `true`. DNS always keeps the resolver IP and port.
- `skip-domain` supports exact names, `+.suffix` (suffix and the suffix root),
  `*.suffix`, and generic `*`/`?` wildcards. A skipped sniff result is ignored,
  exactly as if sniffing had found nothing.
- TCP sniffing uses `TcpStream::peek` with an overall 500 ms budget. The relay
  forwards the ClientHello or HTTP request unchanged. A timeout or parse
  failure falls back to normal routing.

HTTP and mixed inbounds accept absolute-form requests such as
`GET http://host[:port]/... HTTP/1.1` (default port 80). The built-in engine
uses the path and query as the request target, with `/` for an empty path.
It builds an ASCII `Host` from the URL, preserving explicit ports and IPv6
brackets. Ordinary requests use `Connection: close` so the client reconnects
for the next URL. Custom `TrafficHandler` implementations keep absolute form
by default. Use `CONNECT` for TLS. An absolute `https://` URI returns
`400 Bad Request`.

With an access policy (including authentication exemptions) or proxy credentials,
xudao strips `Proxy-Authorization` and hop-by-hop headers and forwards one request
per connection. A body requires a single `Content-Length` of at most 1 MiB.
xudao rejects `Transfer-Encoding` and `Expect` on these requests. Otherwise,
the built-in engine supports larger uploads, `Expect: 100-continue`, chunked
bodies and streaming upgrades such as WebSocket. An `h2c` offer alone uses
ordinary HTTP/1.1 forwarding.

### 5.4 UDP relay

The userspace UDP path is implemented independently of transparent capture.
`xudao_proxy::udp::UdpFlow` carries the target, client address, and inbound
metadata. `TrafficHandler::handle_udp` receives a bounded `tokio::sync::mpsc`
receiver of client payloads and a bounded reply sender; both channels use capacity
256 (`UDP_CHANNEL_CAPACITY`). A flow ends when either channel closes or after 60
seconds (`UDP_IDLE_TIMEOUT`) without traffic. The relay rejects datagrams larger
than 65535 bytes and applies a 10-second send timeout.

The engine applies the same fake-IP mapping and DNS precedence as
TCP. When QUIC or DNS sniffing applies (5.3), it inspects the first datagram before
selecting a route and passes the original bytes to the relay ahead of the
queued datagrams. It evaluates rules with `Network::Udp`, resolves DIRECT
domain targets through the engine resolver, and records the flow with network
`udp`. Transparent `block_quic` still drops UDP/443 before sniffing. Unsupported
UDP outbounds return an error and send no reply.

For UDP/443 through [automatic groups](#udp-routing-in-automatic-groups), the
relay watches for two signs of QUIC trouble.

- **Before the first reply**, two QUIC v1 or v2 Initials with matching
  connection IDs sent successfully at least 200 ms apart set a deadline of
  2 seconds from the first send. A later retry can trigger it immediately.
  Expiry counts as a failure even without a backup. With another ready member,
  the relay can retire just the outbound session and log `[udp-quic-no-reply]`.
  It reselects within the group on the next client datagram, keeping the
  target, rule, sniffed domain and channels. If setup fails, the route stays
  available for a fresh datagram until the idle deadline.
- **After the first reply**, the relay checks for stalls only if it successfully
  forwarded a recognized Initial before that reply. A stall requires at least
  three successful outbound sends, spaced at least 200 ms apart and spanning
  at least 1 second, within 4 seconds of the first such send. Any valid reply
  resets the window before queue admission. Forwarding another recognized
  Initial clears the window and pauses sampling until the next reply, without
  re-enabling early retirement. If the window expires without a reply, the
  relay logs `[udp-quic-stall]` at most once per session and keeps relaying
  without migration or replay.

Silence alone, short bursts and ordinary one-way UDP cannot trigger a stall.
A reply does not guarantee continued reachability.

At debug level, `[udp-quic-no-reply]` and `[udp-quic-stall]` report the known
domain, transport, inbound type and outbound, available byte counters, and the
retry decision. They never include payload or credentials. For an automatic
route, the observer still updates `udpQuality` and path health. With
[`adaptive_quic`](#adaptive-quic-fallback), matching explicit Hysteria2 and
VLESS XUDP routes can also feed the per-host fallback cache. On explicit proxy
routes these events never trigger a retry, retire, migrate or replay the session,
or change `udpQuality`. Explicit `DIRECT` and isolated paths are excluded.

SOCKS-enabled inbounds accept `UDP ASSOCIATE` (command 0x03) and bind a UDP
relay socket on the TCP listener's address and port. A custom `udp: false`
disables both, even without authentication. HTTP-only listeners never bind UDP.
The TCP control connection stays open for the association lifetime and closes with the
association when it ends, when the client closes it, or after 60 seconds
without a datagram in either direction. The relay parses the RFC 1928 UDP
header (`RSV`, `FRAG`, `ATYP`, address, port) and drops fragmented datagrams
(`FRAG != 0`), invalid reserved bytes, unsupported address types, and datagrams
larger than 65535 bytes; malformed input never panics and never closes other
associations. Each association tracks at most 64 destination flows with the
usual bounded channels, so one association can reach many destinations.
Replies carry the destination address in the SOCKS5 UDP header, preserving the
source the client sees, and the engine's rule, fake-IP, real-IP-to-domain
mapping, and UDP sniffing paths run exactly as they do for datapath UDP flows.
SOCKS UDP has no client socket tuple, so process/UID attribution and
source-address rules behave as described in 5.6.

UDP outbound support:

| Outbound    | Status                                                                                         |
| ----------- | ---------------------------------------------------------------------------------------------- |
| `DIRECT`    | Implemented: ephemeral marked socket, resolver-ordered targets                                 |
| SOCKS5      | Implemented: UDP ASSOCIATE (command 0x03), no-auth and username/password                       |
| Shadowsocks | Implemented: legacy AEAD and 2022 (AES-128/256-GCM, ChaCha20-Poly1305)                         |
| Hysteria2   | Implemented through `rsteria2` QUIC datagrams                                                  |
| TUIC v5     | Native QUIC DATAGRAM with bounded fragmentation. [Configuration and wire test](tuic-v5.md)     |
| VLESS       | Mihomo UDP uses XUDP on ordinary VLESS and REALITY Vision. Legacy native VLESS uses command 2. |
| VMess       | Implemented: command 0x02, one AEAD chunk per datagram                                         |
| Trojan      | Implemented: command 0x03 over the configured stream transport                                 |
| HTTP        | TCP CONNECT only. UDP returns `Unsupported`                                                    |
| SSH         | TCP `direct-tcpip` only. UDP returns `Unsupported`                                             |

Trojan UDP sends one SOCKS5-addressed frame per datagram (address, big-endian
length, CRLF, payload). Frames are capped at 8192 bytes and never split; larger
datagrams return an error. Shadowsocks 2022 UDP requires a single base64 PSK;
multi-user EIH identities are not implemented.

Limitations:

- The Linux TUN reader drops fragments and IPv6 extension headers. Oversized
  TUN replies rely on kernel fragmentation. Strict `rp_filter` can drop replies
  to LAN clients (5.5). [UDP socket delivery](#udp-socket-datapath) routes local
  requests through `lo` so prerouting TPROXY can handle assignment misses.
  Raw replies must fit the path MTU. Kernel UDP NAT is pending.
- SOCKS5 UDP fragmentation (`FRAG != 0`) is rejected in both directions.
- SOCKS5 UDP first matches the exact client IP and port. Otherwise a single
  `UDP ASSOCIATE` registration with port zero for that IP receives the datagram.
  Each unauthenticated association remembers up to 64 admitted client
  endpoints until it closes. If several port-zero registrations match, all
  must be unauthenticated and exactly one must have recorded the endpoint.
  The relay drops ambiguous datagrams.
- Hysteria2 uses the proxy dialer's UDP socket for its `rsteria2` QUIC transport.
  TCP streams, UDP sessions, and health checks through the same Hysteria2
  connection share that socket's mark and interface binding. UDP sends wait for
  QUIC datagram capacity for each whole datagram or fragment. Replies keep
  flowing while an upload waits, and the ten-second UDP send deadline bounds the
  upload.
- VMess UDP uses command 0x02 and one AEAD chunk per datagram. It cannot
  represent zero-length datagrams (an empty chunk terminates the session),
  caps payloads at 65,519 bytes, and its 16-bit chunk counter allows at most
  65,536 datagrams per direction per session.
- XUDP uses a 16-bit payload length and the bounded per-flow reply queue.
  Empty outbound datagrams return `[vless-xudp-empty]` because the reference
  listener discards them. Addressed replies must match the session endpoint.
  [Reference interop](adr/0036-vless-reality-client.md#reference-verification)

[Linux UDP capture in Chinese](i18n/zh-CN/config.md#udp-套接字数据面). Translation
of the protocol-specific limits is pending.

#### Linux transparent UDP queues

The TUN and transparent socket backends use the same limits, including on
fallback. The relay admits up to 8,192 flows, with 256 slots per direction
per flow and 1,024 slots in the shared writer. Local and forwarded IPv4/IPv6
traffic and captured DNS share two fixed budgets across reloads. Neither
budget guarantees space to any one flow.

- **Ingress (32 MiB)** charges `max(64, payload.len())` bytes before copying.
  The first dequeue by the sniffer or relay releases the charge.
- **Replies (16 MiB)** charge `max(64, payload.capacity())` bytes, including
  spare capacity. One reservation covers the wait for a per-flow slot and the
  transfer to the writer, which releases it on dequeue.

When a new flow reuses the same client and destination addresses and ports,
the writer discards the previous flow's replies still in the queue. This
happens only after successful admission. A rejected flow leaves them intact.

A full flow table rejects new flows. A byte refusal or a full ingress or
writer queue drops just the arriving datagram. Discarding a queued packet
releases its reservation. The 48 MiB total limits queue reservations only.
Process RSS can be higher. The budgets exclude channel and allocator overhead,
flow state, tasks, sockets, kernel buffers, protocol state, scratch space,
replies before admission and dequeued payloads such as a sniffed first packet.
SOCKS5 inbound and Android queues are separate. [Counters](#58-control-api-compatibility) · [ADR 0054](adr/0054-linux-udp-memory.md) · [zh-CN](i18n/zh-CN/config.md#linux-透明-udp-队列)

### 5.5 TUN datapath mapping (Linux)

`tun.enable: true` starts Linux transparent capture. TCP defaults to TPROXY
and REDIRECT with optional [TCP socket delivery](#tcp-socket-datapath).
UDP defaults to a TUN. [UDP socket mode](#udp-socket-datapath)
uses the same userspace relay, fake-IP mapping and rules. Both preserve the
original destination in replies.

| Mark   | Purpose                                                               | Policy routing                                            |
| ------ | --------------------------------------------------------------------- | --------------------------------------------------------- |
| `0x1`  | TPROXY delivery or successful TCP/UDP socket assignment               | `fwmark 0x1/0x1 lookup 2023` with a local default on `lo` |
| `0x21` | Local UDP request for TCX assignment                                  | Low bit selects the same table `2023` rule                |
| `0x41` | Local TCP request for TCX assignment or TPROXY                        | Low bit selects the same table `2023` rule                |
| `0x2`  | UDP captured into a TUN                                               | `fwmark 0x2/0x2 lookup 2024` with a default via the TUN   |
| `0x4`  | Accepted transparent TCP sockets, raw UDP replies and proxy outbounds | Normal system routing, main table by default              |

Private TCP socket listeners also carry `0x4` to bypass capture on SYN-ACKs
before `accept()`. Applying `0x1` to accepted or outbound sockets would route
their traffic to loopback.

#### Mapping and deviations

- `device` (default `xudao0`) and `mtu` (default 1500) apply when the hybrid
  creates a TUN, including on fallback. An existing name prevents TUN creation.
- `stack` accepts strings such as `mips` and warns that the selection is
  ignored. Linux uses the kernel TCP stack.
- Both paths install the nftables rules and policy routes they need regardless
  of `auto-route` and `auto-redirect`. Linux does not enforce `strict-route`.
- `auto-detect-interface: true` (`auto_detect_interface = true` under `[tun]`
  in TOML) monitors routes and links in xudao's Linux network namespace.
  Without an [explicit pin](#linux-outbound-interface), it binds
  new proxy and DNS sockets for default-routed destinations. It prefers the
  lowest-metric IPv4 default in the main table.
  IPv6 shares that interface when it has an IPv6 default, and otherwise uses
  its own lowest-metric main-table default. Connected LAN, loopback,
  link-local, and more-specific routes use kernel routing. With neither a pin
  nor auto-detection, Linux chooses the interface. Only a live capture TUN is
  excluded. Socket mode leaves an interface named by `device` available for egress.
- Binding keeps the `0x4` capture-bypass mark. New sockets pick up route
  changes after the monitor refreshes. A destination requiring a default
  fails if there is no usable default for its family, for example when the
  only main-table default is an ECMP route with no single device. A global
  pin or a more-specific kernel route can provide an egress in that topology.
  Existing connections keep their device. The option covers sockets created
  by the proxy dialer or DNS resolver, including Hysteria2 QUIC.
  [Linux hybrid datapath](adr/0002-hybrid-linux-datapath.md#outbound-interface-selection)
- With `dns.enable`, local TCP/53 and UDP/53 use loopback redirects on both
  stacks. [Strict DNS](#strict-dns) applies to both but does not enable capture.
  For **forwarded** DNS, enable `tun.enable` and set
  `dns_hijack = ["any:53", "tcp://any:53"]` under `[tun]` (YAML `dns-hijack`).
  `any:53` means UDP only, like `udp://any:53`; `tcp://any:53` selects TCP.
  Other selectors warn. An empty list (default) leaves forwarded DNS out of
  the DNS service. Restart after
  changing `tun` settings, enabling/disabling DNS or changing `dns.listen`.
- Both UDP backends need a reachable DNS target and UDP capture in the query's
  address family. Forwarded TCP can relay across families through a marked
  socket. With hijack enabled, missing UDP coverage or a failed TCP TPROXY
  lookup drops the query instead of forwarding it to the requested resolver.
  These packet drops are not resolver `SERVFAIL` responses.
- Capture bypass marks apply first. Local TCP/53 and UDP/53 redirects still
  precede both built-in LAN ranges and `route_exclude_address` (YAML
  `route-exclude-address`). Even an explicitly excluded resolver is intercepted
  locally. For **forwarded** queries, both sets of exclusions apply before DNS
  capture. Forwarded replies are exempt. A UDP query from port 53 **to** port
  53 is still captured, even on an established tuple; source port alone does
  not identify a reply.
- Android VPN applies its own port 53 capture when DNS is enabled.
  [Mihomo TUN reference](https://wiki.metacubex.one/config/inbound/tun/) · [Android VPN DNS](android-udp.md)
- Without a transparent inbound, the hybrid TCP listener tries up to ten
  consecutive ports starting at `0.0.0.0:7893`. A `0.0.0.0` listener also
  binds an IPv6-only socket on the chosen port when IPv6 is available.
- Transparent TCP capture follows the bound sockets. A specific IPv4 address
  or IPv4-mapped IPv6 address captures IPv4 only. A specific native IPv6
  address captures IPv6 only. The `[::]` wildcard covers both families when
  `IPV6_V6ONLY=0` and only IPv6 when it is `1`. Local DNS redirects and UDP
  capture have separate coverage.
- When an IPv6 listener is bound, the IPv6 `fwmark 0x1/0x1` policy rule and the
  `local ::/0` route must install successfully or startup fails. If the host has
  IPv6 disabled, the implicit hybrid listener uses IPv4 only.
- Forwarded IPv6 TCP and local TCP socket delivery preserve the original
  destination as the accepted socket's local address. For IPv6 REDIRECT,
  xudao recovers the destination with `IP6T_SO_ORIGINAL_DST` at `SOL_IPV6`
  and closes the connection if recovery fails.
- Except for local DNS redirects, link-local (`fe80::/10`), unique-local
  (`fc00::/7`), multicast (`ff00::/8`) and loopback destinations bypass IPv6
  capture. The same exception applies to explicit exclusions. There is no
  NAT64/464XLAT translation.
- UDP marking starts after policy routes and rules are installed. If an
  existing interface has IPv6 enabled, hybrid startup requires an empty IPv6
  table `2024`. At IPv6 priority `110`, rules that could match mark `0x2`
  fail startup, and disjoint rules can coexist. Earlier rules retain their
  normal precedence. Rollback preserves foreign routes and rules. With IPv6
  unavailable, UDP marking covers IPv4 only.
- QUIC blocking follows the transparent inbound's `block_quic` setting. The
  implicit listener allows QUIC by default.
- For TUN replies to LAN clients, use loose (`2`) or disabled (`0`)
  `net.ipv4.conf.all.rp_filter`. The datapath disables `rp_filter` on its TUN
  interface and warns when the global value is strict.
- On shutdown, xudao closes its descriptor for the nonpersistent TUN. A
  replacement interface that reuses the same name stays in place.

The [root-only e2e harness](features.md#udp-support) `tests/netns/udp_hybrid.sh`
covers local and forwarded IPv4/IPv6 TCP, IPv6 UDP, local and forwarded TCP DNS
with multiple requests, TCP-only and UDP-only forwarded selectors, DNS policy
and marked TCP upstream traffic. It also covers dual-stack DNS with an IPv4
primary bind, forwarded UDP queries from port 53, replies and exclusions,
IPv6 UDP route conflict rollback and retry, IPv4-only fallback and cleanup.
`tests/netns/tproxy_dns.py` exercises local IPv4 and IPv6 DNS over TCP and UDP
with TUN disabled, including loopback-only extra binds, `bindv6only`, ephemeral
ports and unavailable IPv6 loopback.

[Chinese](i18n/zh-CN/config.md#linux-混合-tun-与-dns-劫持)

### 5.6 Process and UID attribution (Linux)

Both frontends support `UID`, `PROCESS-NAME` and `PROCESS-PATH`. Set
`find-process-mode` under `[general]` in native TOML, or at the top level in
mihomo YAML. Native TOML also accepts `find_process_mode`. Strict mode (the
default) requests identity when an evaluated rule condition needs it. Always
mode also requests it for dashboard display independently of the routing rules.
Off disables the Linux lookup. An unknown mode is a native TOML load error
and produces a warning in the mihomo frontend.

The packaged service can identify a local login user's executable through a
capability-free observer. Availability depends on the original socket tuple,
namespace, procfs permissions and the search budget. [Linux process attribution](linux-process.md)

On Android 14 (API 34) and later, the VPN service registers UID lookup for
its assigned interface addresses. The forwarder queries `getConnectionOwnerUid`
once per eligible TCP connection or UDP flow using the original socket tuple.
Only the UID is available. If lookup fails, UID conditions do not match and
ordinary routing continues. [Android UID lookup](android-owner-uid.md) · [VPN service library](android-service.md) · [Chinese](i18n/zh-CN/config.md#android-vpn-应用-uid)

The full Simplified Chinese translation of the Linux guidance is pending.

### 5.7 In-process reload

SIGHUP loads and validates the configuration file, builds a complete new
`EngineState`, and publishes it atomically
([ADR 0007](adr/0007-zero-downtime-reload.md)). There is no `exec` and no
process restart. New TCP connections and UDP flows use the new snapshot;
established flows keep the snapshot they started with. Rules, outbounds, proxy
groups, sniffer settings, mode, geo data, provider definitions, and the eBPF
rule-map plan apply in process. With the same DNS listener, `strict`,
`respect_rules`, upstreams, policies, bootstrap and fake-IP filters apply to
subsequent queries, including on persistent TCP connections. In-flight queries
keep their resolver and routes through fallback and UDP-to-TCP retries.
Connection tracking, health history, the real-IP-to-domain
map, and valid selector choices survive a reload.

For forwarded TC and local TCP DIRECT, xudao stages an eligible kernel plan
before the userspace snapshot swap and activates it afterwards only in `rule`
mode. UDP socket delivery stays active independently of the rule plan.
See [section 4.1](#41-ebpf-fast-path) for prerequisites, failure behavior
and flow retention.

An invalid reload keeps the previous snapshot and logs the error. The daemon
rejects changes to `max_tcp_connections` and the following settings until restart.

- the set, names, listen addresses, protocols, UDP settings or
  [access policy](#controller-and-proxy-access) of non-transparent inbounds
- the set, names, listen addresses, or `block_quic` of transparent inbounds;
- any `tun` change;
- any `[ebpf]` change (`enable`, `interfaces`, `local_tcp`, `udp_socket`,
  `tcp_socket`, `require`, or `max_rules`);
- enabling or disabling the DNS listener or changing its listen address;
- a change to the derived outbound socket mark.

API listen-address or secret changes are rejected before reload. The tracing
log-level filter is installed once; a `log_level` change is reflected through
the API but takes effect only after a process restart. Changes to the
[outbound interface pin](#linux-outbound-interface) apply to new flows on reload.

On a full Linux daemon reload, both resolvers must use fake-IP with the same
IPv4 network and prefix length to transfer state. The new resolver inherits
eligible mappings in both directions, the allocation cursor and unexpired
address reservations. It rechecks filters, hosts and capacity. Reload can
shorten a mapping's lifetime but cannot extend it. Even after a TTL reduction,
discarded addresses stay reserved until all outstanding A answers expire.
The engine publishes the reverse map before DNS can issue new answers.
Changing the pool or switching fake-IP on or off starts fresh. `profile.store_fake_ip`
(YAML `profile.store-fake-ip`) controls disk persistence only. The handoff works
even without a profile store. [ADR 0052](adr/0052-fake-ip-reload.md)

A named provider update takes the same generation lock. It preserves listeners
and peer polling deadlines. A changed payload rebuilds DNS policy, dialers
and health loops. Provider-only and scheduled geo updates share the live
fake-IP allocator, preserving mappings and reservations. [Live provider updates](provider-live-updates.md)

[Linux reload in Chinese](i18n/zh-CN/config.md#linux-配置重载)

### 5.8 Control API compatibility

The control API supports dashboard reads, selector and mode changes, provider
updates, DNS queries, and DNS and fake-IP cache flushes. `GET /configs` reports `mode`, `log-level`, `port`,
`http-port` (an xudao alias for the HTTP inbound), `socks-port`, `mixed-port`,
`allow-lan`, `bind-address`, `ipv6`, `unified-delay`, `tcp-concurrent`,
`find-process-mode`, `interface-name`, `routing-mark`, and `sniffing`.
`secret` is intentionally omitted. `tun`, `redir-port`, and `tproxy-port` are
omitted because TUN runtime state is not exposed and the hybrid transparent
inbound cannot distinguish REDIRECT from TPROXY.

`GET /group` and `GET /group/` return `{"proxies":[...]}` with one object per
active group. `GET /group/<name>` and `GET /group/<name>/` match group names
exactly, except for the case-insensitive `GLOBAL` alias. A missing group or
a standalone outbound returns 404. `GET /proxies/<name>` returns one proxy or
group. Group objects include `type`, `now`, `all`, `alive`, `delay`, `history`,
`hidden`, `udp`, and an optional `icon`. For a nested group, `now` names its
selected member. `delay` and `history` come from the final outbound on that
member's TCP path. A missing measurement gives `0` for `delay`.
`GET /proxies/<name>/delay` probes the selected route and returns
`{"delay":<ms>}` or 504 on failure. `GET /group/<name>/delay` returns a
name-to-delay map and reports failed or untested members as `0`. Dashboard
probes share the 16-probe concurrency limit with scheduled health checks.

Both delay endpoints accept the following query parameters. Invalid `timeout`
or `expected` values and raw queries longer than 8 KiB return 400.

- `url` selects the HTTP(S) target and defaults to the health-check URL.
- `timeout` sets a deadline of 1–60,000 ms and defaults to 5,000 ms. A group
  shares the deadline across all members and their wait for a probe slot.
- `expected` accepts up to 28 exact HTTP status codes or inclusive ranges
  with endpoints in 100–599. Use `/` or `,` to separate entries, as in
  `200/204,400-404`. Use `*` or an empty value to accept any status. An
  omitted `expected` accepts any 2xx status.

`GET /providers/proxies/<name>` and `GET /providers/rules/<name>` return the
same metadata as the list endpoints. GET and PUT prefer exact provider names,
then the first ASCII case-insensitive match in sorted name order. PUT returns
204 after a successful update. For `vehicleType: Inline` it returns 204 without
changing data. `GET /providers/proxies/<name>/healthcheck`
waits for an explicit check of the provider's nodes. Enabled schedules also
probe nodes outside any group. Lazy schedules start on first use. A group can
reuse compatible provider results as described in section 4. [Live provider updates](provider-live-updates.md)

`GET /connections` returns one snapshot with `downloadTotal`, `uploadTotal`,
`memory`, `udpQuality` and a `connections` array. Each entry contains a string
ID, connection metadata, byte counters, a start timestamp, the selected route
path in `chains` and rule information. Source and destination ports are strings.
`metadata.type` uses mihomo labels for each flow. HTTP forwarding is `HTTP`,
HTTP CONNECT is `HTTPS`, and SOCKS5 TCP and UDP are `Socks5`. Linux transparent
TCP reports `Redir` when the recovered destination differs from the accepted
endpoint and `TProxy` when the socket retains the destination on a port other
than the listener port. Both Linux transparent UDP paths and Android VPN TCP
and UDP report `Tun`.
Untyped callers and ambiguous Linux transparent TCP delivery report `Unknown`.
WebSocket upgrades send a complete snapshot immediately and then every
`interval` milliseconds.
The default is 1,000 ms, and values outside 250–60,000 ms return 400. An empty
tracker yields `connections: []`. The HTTP DELETE methods can still close all
tracked connections or one by its ID.

On all platforms, HTTP and WebSocket `/connections` snapshots include the
top-level `udpQuality` object. Its five counters aggregate application UDP/443
events in [automatic groups](#udp-routing-in-automatic-groups) for the lifetime
of the engine and survive reloads.

| Counter              | Event                                                                                   |
| -------------------- | --------------------------------------------------------------------------------------- |
| `firstReplies`       | First valid reply per session before queue admission, including non-QUIC traffic        |
| `setupFailures`      | Transient setup transport error or UDP negotiation refusal                              |
| `unansweredInitials` | QUIC Initial retry deadline expired without a reply, even if the session stayed open    |
| `quicStalls`         | Suspected [post-reply stall](#54-udp-relay), at most once per session                   |
| `relayFailures`      | Transient I/O error, send timeout or XUDP peer error before or after the first reply    |

A single session can record a reply, a stall and a relay error, so the totals
do not count unique connections. They are independent of Linux `udpQueues`
and cannot prove packet loss or HTTP progress inside QUIC.

All `/connections` snapshots also include a top-level `quicFallback` object.
`enabled` reflects [`adaptive_quic`](#adaptive-quic-fallback). `activeCooldowns` counts keys
currently cooling and `maxRemainingMs` is the longest remaining cooldown, or `0`.
`quicStalls`, `unansweredInitials` and `xudpPeerErrors` count each eligible
failed session by its first detected reason, including during an active cooldown.
`xudpPeerErrors` counts only explicit XUDP peer errors after a successful
Initial send and before the first reply. `suppressedInitials` counts each
suppressed admission once, excludes retransmissions within a held admission
and does not extend cooldowns.
These values belong to the current snapshot and reset on reload. The object
carries no host identifiers.

All `/connections` snapshots also include engine-lifetime `hysteria2Udp`
counters. `fragmentedSends` counts multi-fragment sends once the final fragment
is accepted. `fragmentsReceived` counts valid fragments entering reassembly,
including duplicates. `reassembled` counts complete messages rebuilt from
fragments. `reassemblyDrops` counts incomplete messages dropped by reassembly
resource limits, on expiry, on conflict or as an orphaned tail. It does not
count full inbound session queues. `queueDrops` counts inbound datagrams dropped
because a session queue was full. `udpQuality` is unchanged.

On Linux, `/connections` HTTP and WebSocket snapshots include a top-level `tcpAdmission`
object. `limit` is the [effective TCP limit](#linux-tcp-admission). `active`
counts occupied slots, including pending handshakes absent from `connections`.
`accepted` counts successful slot acquisitions, `rejected` counts sockets
closed at capacity and `handshakeTimeouts` counts only expired inbound handshakes.
`emfile` and `enfile` count proxy accept failures due to process and system
file limits respectively. Counters survive reloads.

Linux HTTP and WebSocket snapshots also include a top-level `udpQueues` object
for [transparent UDP queues](#linux-transparent-udp-queues), even with no active
flows. The same access controls apply. `ingress` and `replies` each report the
budget (`limitBytes`), current reservations (`chargedBytes`), high-water mark
(`peakBytes`) and cumulative byte refusals (`byteDrops`). At the `udpQueues`
level, `flowDrops`, `ingressSlotDrops` and `writerSlotDrops` count datagrams
dropped at a full flow table, per-flow ingress queue or shared writer queue,
respectively. Channel closure is excluded. Fields are sampled independently.
Peaks and drop counts survive reloads.

`chains` records the route taken when the flow was selected. The first element
is the leaf outbound and the remaining elements are the innermost through
outermost groups. Route resolution records canonical group names, including an
implicit `GLOBAL` selector when global mode traversed it. An ungrouped flow has
one element, for example `["DIRECT"]`. Later selector or mode changes do not
rewrite an existing flow's chain. For example, if group `Proxy` selects `Auto`
and `Auto` selects outbound `node-a`, the entry reports
`["node-a","Auto","Proxy"]`. `rule` and `rulePayload` keep their existing
values. [ADR 0046](adr/0046-connection-chains.md)

`GET /memory` returns one `{"inuse":<resident-bytes>,"oslimit":0}` snapshot on
Linux and Android. WebSocket upgrades send that object immediately and then
once per second. Both endpoints share a process RSS sample from
`/proc/self/status` for up to 500 ms. If RSS is unavailable, `/connections`
reports `memory: 0` and HTTP `/memory` reports an error.

Each controller shares eight WebSocket slots between `/connections` and
`/memory`. `/traffic` and `/logs` each have eight separate slots. A full pool
returns HTTP 429 on further upgrades. The controller disconnects subscribers
after a five-second frame write timeout. HTTP snapshots use no slots.
With a controller secret,
WebSocket clients for `/connections`, `/memory`, `/traffic`, and `/logs` may
send a URL-encoded `token` query parameter. A nonempty token takes precedence
over the bearer header during the upgrade. HTTP snapshots and mutations use
`Authorization: Bearer <secret>`. Without a secret, [browser origin checks](control-api.md)
cover all four WebSocket upgrades, provider refreshes, disconnects, delay and
health probes, `/dns/query`, cache flushes and routing changes. Cross-origin
requests outside the CORS allowlist receive 403 before the operation runs.
CORS cannot replace authentication.

`GET /dns/query?name=example.org&type=AAAA` exchanges an Internet-class question
through the current resolver's upstream policy, fallback and cache. The
listener handles hosts and fake-IP synthesis separately. Use a case-sensitive DNS
type mnemonic such as `A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SRV` or `TXT`.
An omitted or empty `type` selects `A`. An omitted or empty `name` selects
the DNS root. Names accept ASCII labels up to 63 bytes each and 253 bytes in
total excluding an optional final dot. Use Punycode for international names.
The raw query string is limited to 1 KiB. Invalid input returns 400. Each
controller admits up to 16 concurrent exchanges and returns 429 when busy.
DNS disabled, an exchange error or a five-second timeout returns 500 with
`code` and `message`. If the controller secret is nonempty, all reads and
flushes require it. [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/dns.go)

A completed exchange returns HTTP 200. `Status` is the numeric DNS response
code, including 3 for `NXDOMAIN`. `TC`, `RD`, `RA`, `AD` and `CD` are booleans.
`Question` contains `Name`, `Qtype` and `Qclass`. Nonempty `Answer`, `Authority`
and `Additional` arrays carry `name`, numeric `type`, `TTL` in seconds and
textual `data` for each record. Opaque RDATA uses RFC 3597 length and hex
notation.

`POST /cache/dns/flush` clears the current resolver's ordinary cached responses
and returns an empty 204, including with DNS disabled. Fake-IP mappings, the
quarantine deadline of flushed addresses and learned routing associations
survive. Both cache flush endpoints check the origin of a cross-origin browser
POST to a secretless controller. [ADR 0028](adr/0028-dashboard-dns.md)

`POST /cache/fakeip/flush` takes an empty request and uses the controller’s
configured bearer secret. With a secretless controller, a browser POST from
another origin must match the CORS allowlist or it receives `403 Forbidden`.
Success returns `204 No Content`, including when the fake-IP table is empty or
fake-IP mode is disabled. The resolver clears both mapping directions. Established flows keep their targets, and real DNS cache
entries and learned real-IP associations stay available. Flushed addresses
stay reserved for at least one current A-record TTL after the flush and
through the latest expiry of any earlier answer.
A new connection using an unmapped fake IP is rejected. Clients can resolve
the name again. If the pool has no safe address, eligible A queries receive
`SERVFAIL` until an address is available. After reload the operation targets
the newly published resolver. [ADR 0023](adr/0023-fake-ip-cache-flush.md)

The mihomo frontend applies `external-controller-cors` (5.1) with reflected
allowed origins, preflight handling that does not require the secret, and no
`Access-Control-Allow-Credentials`. CORS is off when the block is absent.
Native TOML does not expose CORS yet.

#### Dashboard proxy selection and mode switching

`GET /proxies` lists `GLOBAL`. `GET /proxies/GLOBAL` returns the target used
in `global` mode. A configured `GLOBAL` group keeps its members and selection
policy. A standalone `GLOBAL` outbound keeps its type and route.

If neither exists, xudao creates a runtime-only `Selector` named `GLOBAL`.
Its `all` list contains every other group and every outbound, including
`DIRECT` and `REJECT`, with groups in declared order followed by outbounds in
their existing order. `now` shows the current member. Without an explicit
choice, xudao keeps the previous default: the first group by name, the first
proxy by name if there are no groups, or `DIRECT` if neither exists. Valid
choices survive reload. The Linux CLI can restore them on restart with
[`profile.store-selected`](cli-profile.md#group-selection).

Only routing rules can target the generated selector, using uppercase `GLOBAL`.
Group members, fallback targets and provider download routes still require
configured targets. Explicit names remain ASCII case-insensitive. Defaults,
pins and UDP restrictions still apply. Filtering or skipping a node whose final
name matches `GLOBAL` ignoring ASCII case, including any provider prefix and
suffix, fails validation with `[implicit-global-conflict]` even if unused.
When a rule targets literal `GLOBAL`, live provider updates cannot switch it
between a configured target and the generated selector.

Group listings, including `/group` and the group entries of `/proxies`, use
the group order declared in TOML or YAML. An explicitly configured `GLOBAL`
keeps its declared position; the runtime-only `GLOBAL` is listed last. This
ordering is presentational and does not change the default route.

Set `hidden = true` in a native TOML proxy group or `hidden: true` in a mihomo
YAML proxy group to let dashboards that support the flag hide the group. The
boolean defaults to `false`. Group objects in `GET /group`, `GET /group/{name}`,
`GET /proxies` and `GET /proxies/{name}` always report `hidden`. The runtime-only
`GLOBAL` reports `false`. A configured `GLOBAL` group uses its own setting.
Hidden groups keep their API entries and order. The flag leaves nested group
references, `GLOBAL.all`, member selection and routing unchanged.

Group and proxy lists and details also report `udp` independently of `hidden`.
For outbounds, including proxy-provider members, `udp` is true only when the
transport supports UDP and the node has not explicitly disabled it. A disabled
group reports `false`. Other groups follow the current member through nested
selections, except `LoadBalance`, which reports only its own UDP setting.
The field does not guarantee that a particular UDP flow can connect.

`GET /group` lists both configured and runtime groups. `GET /group/GLOBAL`
returns the group or `404` if `GLOBAL` is a standalone outbound.

- `PUT /proxies/{name}` changes the selected member without switching modes.
  For `select`, `url-test`, and `fallback` groups, send a name from `all`, for
  example `{"name":"auto"}`. Success returns `200 OK` with `{}`.
  `PUT /proxies/GLOBAL` follows the configured group kind; a standalone
  `GLOBAL` outbound is not selectable.
- A `PUT` on a `url-test` or `fallback` group stores a fixed preference.
  `fixed` reports that member, or an empty string while the group is automatic.
  `now` previews the group's application TCP choice, which can differ from
  `fixed` during health fallback. `DELETE /proxies/{name}` clears the preference,
  resumes automatic selection and returns `204 No Content`. Only these two group
  types support it. `load-balance` groups cannot be pinned manually.
- A `url-test` group keeps a fixed preference while its member is unhealthy and
  resumes that preference when health recovers. A `fallback` group clears the
  preference after the fixed member's health checks reach the configured
  `max-failed-times` threshold and resumes automatic selection. While a fixed
  member is HTTP-dead, new flows may use the retry, confirmed backup, and UDP
  alignment described under [automatic group stability](#automatic-group-stability).
  A `url-test` preference remains stored through the outage.
- A fixed member applies to new flows; existing connections keep their member.
  For UDP, an automatic group honors the fixed member only while it is healthy,
  UDP-capable, and not cooling; otherwise the normal UDP fallback order applies.
  A `select` group uses its chosen member as-is.
- `PATCH /configs` accepts `{"mode":"global"}`, `{"mode":"rule"}` or
  `{"mode":"direct"}`. Success returns `204 No Content`, including when the
  requested mode is already active. Only new TCP connections and UDP flows
  use the changed route. The configuration file stays unchanged.

Dashboard mutations, including `DELETE`, check the configured bearer secret.
`PUT` and `PATCH` bodies are limited to 8 KiB. Each controller allows up to 8
queued or running dashboard mutations in total. Excess requests receive
`429 Too Many Requests`.

`PUT` and `PATCH` accept `application/json`, `text/plain` (including
MetaCubeXD's `text/plain;charset=UTF-8`) and requests without `Content-Type`.
Keep the controller secret and CORS allowlist in place. Errors include a stable
`code` and a redacted English `message`.

xudao serializes mode changes with reloads and publication of provider updates.
Before leaving `rule`, it suspends optional forwarded TC and local TCP fast
paths. They stay inactive in `global` and `direct`, even during rollback.
On return to `rule`, xudao restores an eligible plan for the current rules
when possible. As with reload, once xudao suspends an active eBPF plan,
new UDP `DIRECT` flows use the userspace relay until the daemon restarts, even
after switching back to `rule`.

Switching also works after optional eBPF fallback with no attachments.
If the requested mode conflicts with `ebpf.require = true` or
xudao cannot switch safely, PATCH returns `409 Conflict`. Rejected requests
leave the active mode and routing unchanged.
[ADR 0045](adr/0045-dashboard-switching.md)

The Chinese translation covers [dashboard switching](i18n/zh-CN/config.md#仪表盘代理选择与模式切换)
and [connection and memory snapshots](i18n/zh-CN/config.md#仪表盘连接和内存快照).
The rest of section 5.8 is pending translation.

### 5.9 Outbound TCP dialing

`tcp-concurrent`, `keep-alive-idle`, `keep-alive-interval`, and `unified-delay`
are applied to the outbound socket dialer. They follow mihomo's semantics and
preserve the routing mark, socket protection, and resolver role of every
connection.

- `tcp-concurrent: true` resolves the destination once and races every address
  concurrently, keeping the first success and canceling the rest. `false`
  (default) races the IPv4 and IPv6 families, dialing addresses sequentially
  within each family and keeping the first success. A single address is dialed
  directly.
- The whole hostname dial shares one connect budget, so a dead address cannot
  multiply the timeout by the number of resolved addresses. With
  `tcp-concurrent: false`, proxy-server and ordinary `DIRECT` dialing give each
  non-final IP of a family one to two seconds, capped by the time remaining, and
  the last IP the rest of the original 10-second budget, so a stalled first
  address cannot hide a later one. Duplicate addresses are removed in resolver
  order before dialing. No extra concurrent sockets are opened. An attempt with
  no budget left is skipped before its socket is created and still reported as
  a timeout. Provider download `DIRECT` family dialing keeps its existing
  policy. A healthy address after a slow one is reached sooner. Ordinary
  sequential `DIRECT` dialing gives a first non-final address that exhausted
  its own slice one final attempt when every later address was actively
  refused, the candidates share one address family, and the original 10-second
  deadline still has more time than the slice. The attempt stays within the
  original budget, reuses the same socket policy, and replays no application
  bytes. Single addresses, dual-family or concurrent dials, `DIRECT` family
  downloads, proxy servers, resolution and socket-policy failures, operating
  system timeouts, and other errors do not retry. A slow first address can
  still fail when a later address does not refuse promptly or no slice remains.
- `keep-alive-idle` and `keep-alive-interval` are seconds. Setting either value
  enables `SO_KEEPALIVE` and writes the corresponding `TCP_KEEPIDLE` or
  `TCP_KEEPINTVL`. Omitting both enables keep-alive with operating-system
  defaults, and a value of `0` leaves that parameter at the OS default.
  Keep-alive is disabled on Android regardless of the setting, matching mihomo.
- `unified-delay: false` (default) measures a health check from before the
  outbound connection through the first response, including connection and
  protocol handshakes. `unified-delay: true` first warms the connection, then
  reports the time of a second `HEAD` request on that connection, excluding
  connection establishment. If the second request fails on an HTTP health-check
  URL, the first response and its full elapsed time are reported.

Sequential budget sharing follows
[ADR 0065](adr/0065-automatic-proxy-stability.md), which covers proxy-server
fallback. Ordinary `DIRECT` targets extend that approach.

These options are read from the mihomo frontend. Native TOML does not expose
them yet.

## 6. Canonical semantics

- **Rule order:** first match wins unless the rule type documents otherwise.
- **Proxy groups:** health checks are side-effect free and do not rewrite the
  configured member list. `default-selected` or `default_selected` applies at
  startup, and
  `max-failed-times` uses consecutive failures with reset on success.
- **DNS:** fake-IP and redir-host behavior is explicit in config; no hidden
  fallback that changes routing.
- **Sniffing:** sniffing is advisory. A failed or skipped sniff falls back to
  the configured DNS mapping behavior and never discards or blocks traffic.
- **TUN:** missing privileges fail at validation/startup, not mid-traffic.
- **Linux eBPF** is enabled by default. Invalid topology fails validation.
  See [4.1](#41-ebpf-fast-path) for per-path prerequisites and fallback.
- **Transparent capture** sends unsupported rules to userspace. Datagrams with
  missing or invalid original-destination metadata are dropped.
- **Reload:** new flows use the atomically published snapshot; existing TCP
  connections and UDP flows keep the snapshot they started with. Listener,
  TCP limit, TUN, eBPF topology, DNS-listen, outbound-mark, API, and log-filter
  changes require a process restart (5.7). With eBPF enabled, the compiled rule maps
  reload in process; the `[ebpf]` topology itself does not.
- **Runtime mode:** `PATCH /configs` changes `mode` for new connections through
  the control API. Existing connections keep their outbound selection, and the
  change is not written back to the configuration file.

## 7. Validation

Validation produces stable error codes and paths:

```text
E_CONFIG_PARSE       malformed TOML/YAML
E_CONFIG_SCHEMA      unknown/invalid field
E_CONFIG_SECURITY    insecure or conflicting security setting
E_CONFIG_UNSUPPORTED known mihomo feature not implemented
E_CONFIG_BOUNDS      file/depth/alias/regex limit exceeded
```

A validation report lists warnings (unknown keys, ignored deprecated keys) and
errors. Startup and reload use the same validator.

## 8. Compatibility tests

- A self-contained mihomo corpus lives in `tests/compat/mihomo/`: one
  directory per scenario with a `config.yaml` plus any provider files or
  committed HTTP provider caches. It covers the documented inbound, outbound,
  group, DNS hosts patterns and aliases, TUN, rule, rule-provider,
  proxy-provider, GEOIP/GEOSITE, eBPF, sniffer port mappings, Hysteria2 port
  hopping, HTTP/1.1 camouflage, HTTP/2, gRPC, VLESS TLS profiles and REALITY
  Vision configuration, and outbound TCP multiplexing with `h2mux`, `smux`,
  and `yamux`. The corpus includes skip cases for `smux` with HTTP
  transports, XTLS flow without REALITY, VLESS certificate pins, legacy VMess,
  and unknown mux protocols. It also covers the warning for `udp: true` on
  TCP-only HTTP nodes. The GeoSite regex fixture ships its own database.
  Its companion reload test selects an invalid DNS regex and checks the
  active rules and mixed listener.
  [GeoSite fixture](../tests/compat/mihomo/geosite-regex/config.yaml)
- `cargo xtask compat --suite mihomo` (also a separate `compat` CI job) loads
  every fixture through the public `xudao-config` loader and asserts semantic
  outcomes: normalized fields, rule kinds and order, provider counts, and the
  documented warnings. It is not byte-for-byte YAML equality and needs no
  network, root, eBPF, or external services. Every fixture directory must have
  a matching assertion test.
- Negative tests: unsupported active features, duplicate keys, oversized input,
  alias bombs, invalid regex.
- `tests/interop/run-mihomo.sh` exercises live mihomo listeners for TCP, TLS,
  WebSocket, gRPC, and UDP. It includes Trojan gRPC clean close and sing-mux
  `smux`, `h2mux`, and `yamux` over TCP/TLS and WebSocket with and without padding.
  The in-process HTTP/2 tests and an independent Go TLS peer cover VMess and
  VLESS H2 PUT. Mihomo implements PUT only as a client. [Go peer runner](../tests/interop/run-h2-go-peer.sh) · [Protocol interop tests](features.md#protocol-interop-tests)
- Sing-box peer tests and `xudao config convert` round-trip tests remain planned.

## 9. Open questions

1. Final TOML table/key naming and whether `version` is an integer or SemVer.
2. Whether `proxies`/`proxy-groups` stay map-like in TOML or become arrays with
   explicit `name` fields.
3. Exact mihomo compatibility level per release; publish a support matrix.
4. Environment-variable expansion syntax and secret-file precedence.
5. Whether the API can rewrite config or only reload it.
