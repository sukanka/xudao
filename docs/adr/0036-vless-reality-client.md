# 0036 VLESS REALITY client transport

- Status: proposed
- Date: 2026-12-11
- Related: [0011](0011-android-vpnservice.md), [0016](0016-http2-stream-transports.md), [Licensing](../licensing.md)

## Context

Mihomo accepts VLESS outbounds with `reality-opts`. xudao skips those outbounds in
inline YAML and proxy providers. The requested compatibility case contains 20
such outbounds. A synthetic profile exercises the reference implementation.
The set of transport, flow, packet encoding, hybrid key share, and ClientHello
profile values required by the 20 outbounds still needs a sanitized inventory.

REALITY authenticates the ClientHello using the ephemeral TLS key share and
configured X25519 public key. The resulting key authenticates the peer
certificate. The TLS stack must also verify the peer's TLS 1.3
CertificateVerify and Finished before releasing a stream. The
`client-fingerprint` option controls the offered ClientHello profile, including
cipher suites, groups, key shares, and extensions. The separate `fingerprint`
option describes the peer certificate. Mihomo uses the same profile selector
for conventional TLS and REALITY. [Mihomo TLS adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/vmess/tls.go) · [Mihomo REALITY client](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/reality.go) · [Mihomo profile selector](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/utls.go)

## Decision

Keep REALITY outbounds unsupported until an approved TLS backend can provide
both authenticated REALITY and the required ClientHello profiles. Consider a
maintained, published rustls extension or a reviewed, pinned fork that retains
rustls's record and handshake implementation. Require a pre-transcript
ClientHello hook, access to the associated X25519 key agreement, and a
connection-local authentication result. Review security update ownership,
licensing, the Rust 1.88 dependency graph, and Android builds before adding a
fork or dependency.

On an approved backend, use the existing protected outbound `Dialer`, TLS
handshake deadline, and VLESS framing appropriate to the selected flow.
Validate the URL-safe base64 public key as exactly 32 decoded bytes, an optional
short ID as even-length hexadecimal up to eight decoded bytes, and the server
name and profile before dialing. Bind the REALITY proof to the connection and
reject noncontributory key agreements. A valid ordinary TLS cover certificate
must never authorize VLESS bytes. Keep the normal TLS verifier for ordinary
VLESS and preserve the transport's ALPN and buffer bounds. Require a wire
fixture for each supported profile, accounting for GREASE and extension order
randomization, and use the same profile selector for ordinary VLESS TLS once
its transport coverage has been tested.

Treat XTLS Vision, VLESS UDP packet encoding, and hybrid key shares as separate
wire requirements. The aggregate sanitized inventory determines which are
required. Test the relevant combinations before admitting them into the model.
The [Mihomo reference fixture](../../tests/interop/run-mihomo-reality.py) uses
synthetic credentials, a local TLS cover, and the Mihomo VLESS listener. A future
xudao transport must pass the same successful exchanges and reject incorrect
public keys or short IDs while the cover remains verifiable. Add a local proxy
path test for every additional transport or flow admitted by config.

## Reference verification

Run with Mihomo 1.19.34, Python 3.10 or later, OpenSSL, and `iproute2`.
The network namespace contains only loopback. Set `MIHOMO` to select a
specific reference executable if needed.

```sh
unshare -Urn sh -c 'ip link set lo up && python3 tests/interop/run-mihomo-reality.py'
```

The reference passed TCP echo with `chrome` and `firefox`, `chrome` with
`support-x25519mlkem768: true`, and `chrome` with `xtls-rprx-vision`.
Incorrect public keys and short IDs were rejected while a regular TLS client
could verify the cover through the same listener. The test verifies the
reference behavior. The xudao corpus checks that the frontend skips a REALITY
node with a valid public key and omits its identifiers from the warning.

## Alternatives

- Registry `rustls` 0.23.48 can supply verification policy and key exchange
  providers. Its public client API lacks the pre-transcript ClientHello
  modification needed to insert the authenticated session ID. Rewriting the
  bytes after encoding would also change the peer's handshake transcript.
  [rustls client handshake](https://docs.rs/crate/rustls/0.23.48/source/src/client/hs.rs)
- Clash Rust 0.11.0 uses patched rustls and tokio-rustls from Git. The workspace
  denies unapproved Git sources. The pinned rustls fork's verifier delegates to
  ordinary certificate verification on an authentication miss, and the caller
  accepts the resulting TLS stream without checking a REALITY authentication
  result. The converter ignores `client-fingerprint`. These behaviors need
  changes before reuse. [Clash Rust dependencies](https://github.com/Watfaq/clash-rs/blob/0.11.0/Cargo.toml) · [Clash Rust converter](https://github.com/Watfaq/clash-rs/blob/0.11.0/clash-lib/src/proxy/converters/vless.rs) · [Fork verifier](https://github.com/Watfaq/rustls/blob/e2812c48a982a3db6a2abec62377ff7ff285046b/rustls/src/client/reality.rs)
- `shoes` 0.3.2 has an MIT-licensed Rust REALITY client. The crates.io package
  keeps its REALITY transport private and builds one ClientHello with a fixed
  extension set. Extracting it would bring a separate TLS 1.3 implementation
  into xudao and still require implementing and verifying the browser profiles.
  [Shoes library](https://docs.rs/crate/shoes/0.3.2/source/src/lib.rs) · [Shoes client](https://docs.rs/crate/shoes/0.3.2/source/src/reality/reality_client_connection.rs)
- Mihomo's uTLS is the profile reference and provides a maintained Go TLS
  implementation. Production reuse would require a Go runtime and an async
  bridge that preserves dialer ownership, deadline and cancellation behavior,
  Android socket protection, and packaging requirements. The reference fixture
  can use the existing executable without adding production dependencies.

## Consequences

The 20 REALITY outbounds remain outside the supported set. Plain VLESS still
uses the existing TLS path and its `client-fingerprint` setting is reported as
ignored. Shared browser profile work belongs in the stream TLS backend, with
ordinary TLS tests for hostname and certificate verification and per-transport
ALPN. Certificate pinning work can be reviewed independently.
