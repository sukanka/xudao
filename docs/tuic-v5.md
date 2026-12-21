# TUIC v5 outbound

[Simplified Chinese](i18n/zh-CN/tuic-v5.md)

TUIC v5 is a userspace outbound for TCP and native QUIC DATAGRAM UDP. Each
TCP flow uses one bidirectional stream and supports TCP half-close. Each
fixed-target UDP association uses QUIC DATAGRAM frames and requires the peer
to negotiate DATAGRAM support. Both open a separate QUIC connection and
carry the engine-selected IPv4, IPv6, or domain target. The peer resolves
domain targets.

## Configuration

These examples describe a loopback peer with synthetic credentials. The
peer's certificate must satisfy the [TLS requirements](#tls-and-authentication).

### Native TOML

```toml
[outbounds.tuic-loopback]
type = "tuic"
server = "127.0.0.1"
port = 10443
uuid = "11111111-1111-4111-8111-111111111111"
password = "example-only-tuic"
sni = "tuic.example"
alpn = ["h3"]
udp_relay_mode = "native"
```

### Inline Mihomo YAML

```yaml
proxies:
  - name: tuic-loopback
    type: tuic
    server: 127.0.0.1
    port: 10443
    uuid: "11111111-1111-4111-8111-111111111111"
    password: "example-only-tuic"
    sni: tuic.example
    alpn: [h3]
    udp-relay-mode: native
    udp: true
```

### Mihomo proxy providers

Use the same `proxies:` document as the contents of `./tuic-nodes.yaml`. The
main configuration can load it as a file provider.

```yaml
proxy-providers:
  local-tuic:
    type: file
    path: ./tuic-nodes.yaml

proxy-groups:
  - name: local-relay
    type: select
    use: [local-tuic]
```

An HTTP proxy provider cache accepts the same node document. Inline nodes and
retained provider nodes undergo the same TUIC validation. A rejected provider
update keeps the current routing snapshot and any last-good HTTP cache.
[Provider configuration](config.md#5-mihomo-yaml-frontend)

The server must be a hostname or IP literal, and the UDP port must be in
1–65535. Both formats default to `h3` for ALPN and `native` for UDP relay.
In YAML, `udp: true` is optional.

## TLS and authentication

The peer must negotiate QUIC with TLS 1.3 and ALPN `h3`, and present a
certificate that validates against the bundled public WebPKI roots. The
configured `sni` sets the TLS identity. When omitted, `server` supplies that
identity. A DNS identity is sent as SNI and checked against the certificate's
DNS names. An IP identity requires a matching IP subject alternative name
(SAN) and omits DNS SNI. DNS lookup results supply dial addresses only.

TUIC v5 authentication uses a non-nil UUID and a nonempty password of at most
1,024 UTF-8 bytes. The authentication command carries the UUID and a TLS
exporter value derived from the exact password bytes. TUIC v5 has no
authentication acknowledgment, so a peer's refusal can surface on relay I/O.

## Native UDP limits

TUIC fragments payloads to fit the connection's QUIC DATAGRAM size limit.
These bounds apply to each fixed-target UDP association.

| Limit                      | Value                                                         |
| -------------------------- | ------------------------------------------------------------- |
| Relayed UDP payload        | 65,507 bytes and 64 TUIC fragments per packet                 |
| Outgoing TUIC frame        | At most 1,200 bytes, further limited by the connection        |
| Outer QUIC UDP payload     | At most 1,400 bytes                                           |
| Incomplete packets         | At most four, retaining at most 128 KiB of fragments in total |
| Incomplete packet lifetime | Two seconds                                                   |

The sender rejects a payload that exceeds the limits before sending any
fragments. The receiver drops duplicate, malformed, and over-limit fragments.
The ordinary 60-second UDP flow idle timeout applies.

TCP flows and UDP associations share 128 process-wide endpoint slots, including
connections being established or drained. Setup has a ten-second budget and
tries up to four peer addresses, with two seconds per handshake. Each flow
uses CUBIC congestion control, a 30-second QUIC idle timeout and ten-second
TUIC heartbeats when the peer negotiates DATAGRAM. TCP also enables QUIC keepalive.
The stream and connection windows are 256 KiB. Each DATAGRAM buffer is 128 KiB.

## Linux and protected VPN mode

The engine resolves TUIC server hostnames through its proxy-server DNS policy,
which skips fake-IP and proxied upstreams. TUIC can itself be selected for
proxied DNS using the engine's ordinary TCP and UDP routes. A failed TUIC
route returns an error without a direct fallback.
[DNS configuration](config.md#52-dns-resolver-and-engine-integration)

On Linux, the same UDP socket setup carries both TCP and UDP relays. The
dialer applies the engine's outbound socket mark before binding. Transparent
capture exempts that mark, so a TUIC peer on UDP/443 works with
`block_quic = true` when the socket carries the outbound mark. The inbound
setting still blocks captured client UDP/443 traffic.

In protected mode, including Android `VpnService`, each TCP flow and UDP
association uses a UDP socket approved before bind. Each peer address attempt
requires fresh approval. Quinn sends and receives one datagram at a time on
that socket without opening probe sockets. A missing or revoked protector,
refusal or an explicit routing mark (including zero) ends the dial with
`E_PROTECT` without trying another address.
[Android socket protection](android-socket-protection.md)

## Rejected options

TUIC validation rejects the following settings when they request unsupported
behavior. Option names below use Mihomo YAML spelling.

- TUIC v4 `token`, `udp: false`, `udp-relay-mode: quic`, `udp-over-stream`
  and its version override, and any ALPN list other than `[h3]`.
- `skip-cert-verify: true`, `disable-sni: true`, certificate-name overrides
  other than `sni`, fingerprints, client certificates or keys, and ECH.
- 0-RTT (`reduce-rtt`), `fast-open`, endpoint `ip` overrides, port hopping,
  `dialer-proxy`, alternate transports, `smux`, and camouflage.
- Per-node `routing-mark` and transport tuning such as
  `congestion-controller`, `heartbeat-interval`, `request-timeout`,
  `max-open-streams`, `max-udp-relay-packet-size`, and
  `max-datagram-frame-size`.

## Loopback interoperability test

From the repository root, run the script with Mihomo **v1.19.34** and
the locked Rust dependencies available in Cargo’s local cache.

```sh
MIHOMO_BIN=/usr/bin/mihomo tests/interop/run-tuic-v5.sh
```

The harness uses a loopback Mihomo listener and local TCP and UDP echo peers.
Its temporary CA is trusted by the test client only. The cases cover TCP
echo and half-close, peer-side resolution of a domain target, small and
fragmented native UDP echo, a proxied DNS exchange, and refusal with wrong credentials, wrong SNI,
or an untrusted CA.
[ADR 0029](adr/0029-tuic-v5-outbound.md)
