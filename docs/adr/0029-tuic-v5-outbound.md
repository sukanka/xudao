# 0029 TUIC v5 outbound

- Status: proposed
- Date: 2026-12-10
- Related: [0007](0007-zero-downtime-reload.md), [0011](0011-android-vpnservice.md),
  [0012](0012-ebpf-proxied-redirect.md), [0019](0019-proxied-doq.md),
  [0020](0020-provider-fetch-routing.md)

## Context

TUIC v5 carries TCP streams and UDP datagrams over QUIC. The engine already
selects an outbound for each flow and passes it a `Target` and `Dialer`.
DoQ already uses Quinn and rustls. Keep TUIC in the userspace outbound layer
and build its framing from the public specification. Use Mihomo as the wire
reference under the project's licensing policy. [TUIC v5 specification](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md) · [Licensing](../licensing.md)

## Decision

### Configuration and engine integration

Add `type = "tuic"` under native TOML `[outbounds.<name>]` and `type: tuic`
to Mihomo YAML `proxies` entries. The same YAML conversion handles nodes in
file and HTTP-cache proxy providers. Both frontends produce one validated
`TuicOutbound` configuration. Require a valid server hostname or IP literal,
a nonzero UDP port, a non-nil UUID, and a nonempty password of at most 1,024
UTF-8 bytes. Use the exact password bytes. An optional `sni` must be a valid
TLS identity and overrides the default. Omitted or explicit `alpn = ["h3"]` and
`udp_relay_mode = "native"` select the supported defaults. YAML uses
`alpn: [h3]` and `udp-relay-mode: native` and accepts `udp: true`.
[Mihomo 1.19.34 outbound options](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tuic.go)

Reject known unsupported options when they request a behavior change. These
include v4 `token`, `udp: false`, `udp-relay-mode: quic` (TUIC unidirectional
stream relay), Mihomo `udp-over-stream` and its version override, non-`h3`
ALPN, `skip-cert-verify: true`, `disable-sni: true`, `name-cert-verify`,
`fingerprint`, `client-fingerprint`, `certificate`, `private-key`, `ech-opts`,
0-RTT (`reduce-rtt`), `fast-open`, endpoint `ip` overrides, port hopping,
`dialer-proxy`, transport or smux overrides, and camouflage. Use fixed Quinn
defaults for congestion control and the release limits below for transport
settings. Reject tuning overrides such as `congestion-controller`,
`heartbeat-interval`, `request-timeout`, `max-open-streams`,
`max-udp-relay-packet-size`, `max-datagram-frame-size` and `routing-mark`.
Keep the existing warnings for genuinely unknown keys. Apply known
option checks before the generic warning path. Parse and validate retained
provider nodes through the same converter. A bad node fails candidate
validation and keeps the live snapshot and any last-good HTTP cache. Report
stable errors with the node and offending field. Redact credentials and
exporter output from errors, logs and debug output.

Convert the canonical configuration in `xudao-core` and dispatch through
`xudao-proxy`'s existing `Outbound::connect` and `Outbound::connect_udp`. Put
QUIC setup and protocol framing in one TUIC module. Use the same entry points
for ordinary routing, group and provider health checks, provider fetch
selectors and proxied DNS. Keep TUIC UDP on the ordinary userspace path and
include literal TUIC server addresses in the engine's fast-path endpoint
exclusions. A hostname keeps the existing conservative rule for unknown endpoint
addresses. Established flows retain the configuration that opened them.

### QUIC, TLS and socket policy

Use the workspace Quinn 0.11, rustls 0.23 with ring, and the existing `uuid`
crate. Quinn is already a workspace dependency through DoQ and a proxy test
dependency. Use its Rust QUIC and TLS implementations with no new protocol
dependency. Require QUIC with TLS 1.3, public WebPKI roots, and negotiated
ALPN `h3`. A DNS `sni` value, or the configured server hostname by default,
is both SNI and the certificate identity. For an IP identity, verify its IP
SAN and omit DNS SNI. An address returned by the resolver never changes the
TLS identity. Disable early data. [Quinn API](https://docs.rs/quinn/0.11.12/quinn/struct.Connection.html)

Resolve only the TUIC peer with `Dialer::resolve_proxy_addresses`. This
uses the engine's proxy-server DNS policy, which skips fake-IP and proxied
upstreams and avoids resolving the proxy through itself. IP literals need no
lookup. Try addresses in resolver order on transport failures before sending
TUIC commands. Identity and protection failures end the attempt. A terminal
setup or relay failure fails the selected route without a direct dial or
replay of application data. [Dialer](../../crates/xudao-proxy/src/dialer.rs) · [Proxy-server DNS](../../crates/xudao-dns/src/resolver.rs)

On Linux, obtain the family-matched UDP socket from `Dialer::bind_udp`,
which applies the engine's `SO_MARK` before bind, and pass that socket to
`quinn::Endpoint::new`. Mark failure aborts setup. The capture rules exempt
that outbound mark, including when the peer uses UDP/443.
[Linux capture rules](../../crates/xudao-datapath/src/nft.rs)

#### Amendment of 2026-12-21 for protected sockets

Enable `SocketPath::Tuic` for TCP and native UDP under an active protector.
Reject a missing registration or any explicit mark, including zero, before
peer resolution. For each address attempt, `Dialer::bind_udp` must obtain
approval on the new fd before bind. Refusal or revocation during approval
returns `E_PROTECT` and ends the dial without an address retry.

When protection is required, give that socket to
`Endpoint::new_with_abstract_socket` for single-datagram I/O. Quinn's native
backend opens extra GSO/GRO probe sockets and remains exclusive to unprotected
operation. Discard oversized UDP packets even if the receive buffer would
truncate them to the advertised 1,400-byte limit. Keep the same TLS identity,
congestion control, relay targets and flow limits on both paths. The existing
JNI dialer UDP capability covers this constructor. A TUIC-only list can meet
[ADR 0073](0073-android-subscription-routing.md)'s usable proxy requirement.
[Android socket protection](../android-socket-protection.md)

### Wire behavior and limits

Use one QUIC connection and one endpoint per TCP flow or fixed-target UDP
association. After the verified handshake, open one client unidirectional
stream and write `Authenticate` (`05 00`), followed by the 16 raw UUID bytes
and 32 bytes from `Connection::export_keying_material`. The exporter uses the
current TLS connection, the raw UUID as label and the raw password bytes
as context. Finish the stream before sending relay commands. TUIC has no
authentication acknowledgment. Peer refusal can surface on subsequent I/O
and must fail the flow. [TUIC v5 authentication](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md#authenticate)

Encode target addresses with the TUIC v5 address tags and limit domain names
to 255 encoded bytes in both relay paths.

- **TCP.** Open one client bidirectional stream. Write `Connect` (`05 01`)
  with the engine-selected `Target` as a TUIC domain, IPv4 or IPv6 address
  and port, then carry raw bytes through `AsyncRead` and `AsyncWrite`.
  Map write shutdown to QUIC FIN and leave the read half open for the peer.
- **UDP.** Use one fixed association ID on the connection and send `Packet`
  (`05 02`) in native QUIC DATAGRAM frames. Preserve the engine target as
  supplied, including a domain for peer-side resolution. Fragment to fit
  Quinn's current datagram limit, accounting for the header and the address
  on fragment zero. Later fragments use the `None` address tag. Receive into
  the existing `UdpSession` contract. Require the association and source port
  to match. For a literal target also require the source IP to match after
  IPv4-mapped normalization. For a domain accept the authenticated peer's
  resolved IP or the same domain on that port. Route TCP and UDP with the
  engine's existing fake-IP and sniffing decisions. [TUIC v5 relay flow](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md#protocol-flow)

Use fixed release limits, with no waiting list for additional connections.

| Resource | Limit and behavior |
| --- | --- |
| Endpoints and connections | 128 process-wide admission slots across nodes and reloads, including dials and drains. Try admission before DNS and fail fast at capacity. A draining attempt keeps its slot until the endpoint is idle. |
| Setup and streams | 10 seconds total for DNS, up to four address attempts, handshake, auth and stream setup. Cap each peer handshake at two seconds within that budget. Allow zero peer-initiated streams and one client bidirectional stream per TCP flow. Set Quinn stream and connection receive and send windows to at most 256 KiB each. |
| DATAGRAM buffering | 128 KiB each for Quinn's send and receive buffers. Cap outgoing TUIC frames at 1,200 bytes and advertise and enforce a 1,400-byte maximum QUIC UDP payload. Require negotiated DATAGRAM support for UDP. |
| UDP payload and reassembly | 65,507 payload bytes per packet, 64 fragments per packet, at most four incomplete packets and 128 KiB of retained fragment data per association. Expire incomplete packets after two seconds. Check command length, version, size, address and fragment metadata before retaining bytes. Drop duplicates, malformed or over-limit input. Reject an oversized outbound packet before sending fragments. |
| Flow lifetime | Retain the engine's 60-second UDP idle timeout. Use a 30-second QUIC idle timeout and send TUIC heartbeat datagrams every 10 seconds while the flow is live, with QUIC keepalive for peers without DATAGRAM support on a TCP flow. On drop, cancel heartbeats and close the endpoint. Allow up to 250 ms for final TCP delivery or best-effort UDP `Dissociate` before closing, then retain admission while Quinn drains. |

Keep reassembly state on the UDP session so a canceled receive can resume it.
Reuse bounded scratch space and yield during bursts of discarded frames.
Use one cleanup owner per endpoint so setup errors, timeouts, cancellation
and reload all observe the same admission bound. Each retry acquires a slot
while any preceding endpoint is still draining.

### Verification and documentation

1. Exercise TOML, inline Mihomo YAML, file and seeded HTTP-provider YAML
   through their loaders. Check failed refresh or reload after an invalid
   UUID or active unsupported option. Test the runtime through its normal TCP
   and UDP entry points, including preserved domain/IP targets, proxy-server
   DNS, a proxied DNS exchange and socket mark application. Exercise protected
   TCP and UDP on loopback, including fresh approvals on retries, refusal,
   revocation and oversized packets. Use local fixtures for bad fragments, bounds,
   saturation, timeout, close and cancellation.
2. Use the dedicated [`run-tuic-v5.sh`](../../tests/interop/run-tuic-v5.sh)
   harness to launch the installed Mihomo **1.19.34** as a real `type: tuic`
   v5 UDP listener on loopback, with a `users` map and ephemeral credentials.
   Keep the reference, TCP and UDP echo peers, and any DNS fixture on
   loopback. Use an isolated home, a hosts mapping for the test domain, and
   fixture-only DIRECT rules with a final REJECT. Use a temporary CA and
   DNS-SAN leaf with an explicit client SNI. Add an env-gated protocol test
   in the proxy crate so its crate-local test hook can inject the root into
   the normal verified rustls builder. Check UDP listener readiness
   independently of the existing TCP probes. Bound startup and test time and
   clean up the process and fixtures. [Mihomo 1.19.34 listener](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/inbound/tuic.go)
3. Require xudao-to-Mihomo TCP echo and half-close, a domain target resolved
   by the peer, and native UDP echo for small and fragmented payloads. Use
   distinct peer and echo ports. Check that wrong credentials, wrong SNI, and
   an untrusted CA produce no traffic at the echo targets. Record the binary
   version and case results from this run before claiming interoperability.
4. Ship `docs/tuic-v5.md` and `docs/i18n/zh-CN/tuic-v5.md` with equivalent TOML,
   YAML and provider examples, TLS requirements, UDP limits, Linux marking,
   Android capability, unsupported options and the loopback interop command.
   Link both guides from their respective configuration references.

## Consequences

Each flow pays for its own QUIC handshake. This keeps credentials, resolver
context, socket policy and UDP reassembly scoped to that flow. Linux provides
verified TUIC v5 TCP and native UDP once the acceptance tests pass. Protected
VPN mode trades UDP batching for control over every fd. Shared QUIC connections and
unidirectional-stream UDP would add lifecycle and receive dispatch state and
can be evaluated independently.
