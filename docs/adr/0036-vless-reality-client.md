# 0036 VLESS REALITY client transport

- Status: accepted
- Date: 2026-12-11
- Related: [0011](0011-android-vpnservice.md), [0016](0016-http2-stream-transports.md), [Licensing](../licensing.md)

## Context

The sanitized compatibility inventory contains 20 VLESS REALITY outbounds.
All use raw TCP with `xtls-rprx-vision` and multiplexing disabled. They
use X25519 and a short ID. Twelve select Safari 26.3 and eight select iOS 14.
The ordinary VLESS TLS outbounds in the same inventory use Chrome 133,
Safari 26.3, and iOS 14 across raw TCP and WebSocket.

REALITY authenticates the ClientHello using the ephemeral TLS key share and
configured X25519 public key. The resulting key authenticates the peer
certificate. The TLS stack must also verify the peer's TLS 1.3
CertificateVerify and Finished before releasing a stream. The
`client-fingerprint` option controls the offered ClientHello profile, including
cipher suites, groups, key shares, and extensions. The separate `fingerprint`
option describes the peer certificate. Mihomo uses the same profile selector
for conventional TLS and REALITY. [Mihomo TLS adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/vmess/tls.go) · [Mihomo REALITY client](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/reality.go) · [Mihomo profile selector](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/utls.go)

## Decision

Pin the crates.io release of `shaped-rustls` at `0.23.4600`, based on rustls
`0.23.46`. Use its pre-transcript ClientHello finalizer and fixed X25519
hook with a freshly generated key per handshake. AWS-LC supplies the key
agreement and cryptography. The ordinary Chrome and Safari profiles offer
independently generated X25519MLKEM768 and X25519 shares. For REALITY, remove
the hybrid group and share from the selected profile, matching Mihomo's
default `support-x25519mlkem768: false`. Enable Brotli and zlib
certificate decompression for the profiles that advertise them. The fork
declares Rust 1.85 and `Apache-2.0 OR ISC OR MIT`. Use a local Tokio adapter
over the fork's record engine. Its reads stop at each TLS record boundary so
Vision can switch directions independently on the existing TCP socket.
[Published fork](https://docs.rs/crate/shaped-rustls/0.23.4600) · [Pinned source](https://github.com/aimalygin/shaped-rustls/tree/474a31b7cb158a681970d048734abc7d7b4d1adc)

Use the existing protected outbound `Dialer`, ten-second TLS handshake
deadline, and VLESS framing appropriate to the selected flow.
Validate the URL-safe base64 public key as exactly 32 decoded bytes, an optional
short ID as even-length hexadecimal up to eight decoded bytes, and the server
name and profile before dialing. Use the configured SNI when present and the
server hostname otherwise, matching Mihomo's raw TCP TLS adapter. An IP server
requires an explicit DNS cover name.
[Mihomo VLESS outbound](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/vless.go)

Bind the REALITY proof to the connection and reject noncontributory key
agreements. Use Mihomo's `1.8.2` authentication
version and verify the TLS peer's Ed25519 key against the connection's
HMAC-SHA512 proof. Require a full TLS 1.3 handshake through CertificateVerify
and Finished. Reject HelloRetryRequest and disable resumption and early data
for REALITY. Reject authentication failures at the TLS layer, including
when ordinary WebPKI would accept the cover certificate. Ordinary VLESS uses
WebPKI roots and hostname verification. Explicit `skip-cert-verify` bypasses
trust and hostname checks and retains handshake signature verification. Browser
TCP uses the profile's ALPN and WebSocket offers `http/1.1`.

Use wire fixtures for the supported profiles and account for GREASE and
Chrome's extension-order randomization. Verify ordinary TLS trust and hostname
checking with a local CA. Qualify the admitted transport and flow combinations
against a reference peer, including rejection of incorrect REALITY public
keys and short IDs while a regular TLS client can verify the cover.

## Reference verification

The wire harness exited with status 0 after all 20 xudao cases and all 20
Mihomo client cases passed against Mihomo 1.19.34 VLESS listeners. The run used
only synthetic credentials and local peers in a loopback-only Linux network
namespace. It covered these transport and profile combinations.

- Ordinary VLESS TLS over TCP and WebSocket with `chrome` (Chrome 133),
  `safari` (Safari 26.3), and `ios` (iOS 14). Echo succeeded against the
  self-signed peer with `skip-cert-verify: true`. With certificate verification
  enabled, both clients rejected the untrusted certificate before reaching the
  VLESS target.
- VLESS REALITY over TCP with `xtls-rprx-vision` and the `safari` and `ios`
  profiles. Plain echo passed. With inner TLS 1.3, the harness confirmed the
  Vision direct transition in both directions by finding matching inner TLS
  ciphertext on the outer TCP connection. Both clients rejected a wrong
  X25519 public key and a wrong short ID. A regular TLS client verified the
  cover through the same listener, and the cover received no VLESS data.

The decoded ClientHello profile fields captured from xudao matched Mihomo in
all covered cases after accounting for ephemeral values, GREASE, and Chrome's
shuffled extension order. [Wire harness](../../tests/interop/run-vless-wire.py)

From the repository root containing the harness, run with Python 3.10 or later,
OpenSSL, and `iproute2`. Set `XUDAO` to the prebuilt xudao executable and `MIHOMO`
to the Mihomo 1.19.34 executable.

```sh
XUDAO=/path/to/prebuilt/xudao MIHOMO=/path/to/mihomo unshare -Urn sh -c \
    'ip link set lo up && python3 -B tests/interop/run-vless-wire.py'
```

The earlier Mihomo-only fixture passed REALITY TCP echo with `chrome` and
`firefox`, `chrome` with `support-x25519mlkem768: true`, and `chrome` with
`xtls-rprx-vision`. It also confirmed rejection of incorrect public keys and
short IDs and verified the TLS cover.
[Mihomo-only fixture](../../tests/interop/run-mihomo-reality.py)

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
- The published `xray-rs` 3.5.1 VLESS outbound uses the REALITY settings to
  select the server name, then calls the regular TLS connector. That dial path
  provides no REALITY transcript or certificate authentication.
  [Published VLESS outbound](https://docs.rs/crate/xray-rs/3.5.1/source/proxy/vless/outbound/outbound.rs)
- The published `meow-transport` and `meow-proxy` 0.31.0 expose `TlsLayer`
  with authenticated REALITY and a `VlessAdapter` with Vision. The REALITY
  handshake checks the certificate proof and CertificateVerify. Both packages
  require Rust 1.91, above the workspace's 1.88 baseline. The REALITY
  `safari` profile uses the Safari 16.0 table, whose cipher ordering and
  advertised protocol versions differ from Mihomo's Safari 26.3.
  [TLS API](https://docs.rs/crate/meow-transport/0.31.0/source/src/tls.rs) · [REALITY handshake](https://docs.rs/crate/meow-transport/0.31.0/source/src/reality_tls.rs) · [Safari table](https://docs.rs/crate/meow-transport/0.31.0/source/src/reality_hello.rs) · [VLESS adapter](https://docs.rs/crate/meow-proxy/0.31.0/source/src/vless_adapter.rs) · [Transport manifest](https://docs.rs/crate/meow-transport/0.31.0/source/Cargo.toml) · [Proxy manifest](https://docs.rs/crate/meow-proxy/0.31.0/source/Cargo.toml)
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

Servers requiring a REALITY `minClientVer` above `1.8.2` or an
X25519MLKEM768 REALITY share require separate compatibility work.

Track upstream rustls advisories manually for the pinned base because RustSec
matches the package name `rustls`. Upstream 0.23.47 fixes a TLS server early-data
path, QUIC paths, and a buffered TLS 1.2 write that could falsely report success
at key exhaustion. The adapter detects that last case by requiring an
application-data record after a nonempty TLS 1.2 write. The 0.23.48 changes cover
provider preferences and QUIC configuration. This backend is a TCP client with
early data disabled and profile-controlled key shares. Review subsequent fixes
against those entry points and update the pin as the fork publishes rebases.
[rustls 0.23.47](https://github.com/rustls/rustls/releases/tag/v/0.23.47) · [rustls 0.23.48](https://github.com/rustls/rustls/releases/tag/v/0.23.48)

Run the focused proxy suite with `cargo test -p xudao-proxy profile_tls` and
the local Mihomo fixture above. Validate the integrated lockfile with Rust
1.88 and verify the Android build and 16 KB library alignment.
