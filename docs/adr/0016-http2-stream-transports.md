# 0016: HTTP stream transports

- Status: accepted
- Date: 2026-12-09

## Context

VMess, VLESS, and Trojan use a shared TCP/TLS/WebSocket dialer. HTTP camouflage,
HTTP/2, and gRPC can carry the same protocol byte streams and preserve the
outbound DNS, socket, and TLS policies.

## Decision

Map YAML `network: http` and native `http` to mihomo's HTTP/1.1 camouflage for
VMess and VLESS. The initial request carries the first proxy write in its body.
The transport consumes one response head, then relays raw bytes. The supported
methods are GET and POST. [Mihomo HTTP transport](https://github.com/MetaCubeX/mihomo/blob/Meta/transport/vmess/http.go)

Map `network: h2` and native `h2` to mihomo's HTTP/2 PUT transport for VMess
and VLESS, including the host list, path, and `Accept-Encoding: identity`.
`network: grpc` and native `grpc` use the Gun service path and protobuf bytes
message inside the gRPC envelope. VMess, VLESS, and Trojan support gRPC.
[Mihomo HTTP/2 transport](https://github.com/MetaCubeX/mihomo/blob/Meta/transport/vmess/h2.go) · [Mihomo Gun transport](https://github.com/MetaCubeX/mihomo/blob/Meta/transport/gun/gun.go)

Use `h2` 0.4 with the existing locked `http` 1.x and `bytes` 1.x families.
The locked versions of `h2` and `bytes` are MIT. `http` and the new transitive
dependency `fnv` offer MIT and Apache-2.0 licenses. Both licenses are compatible
with GPL-3.0-only. Open one bidirectional HTTP/2 stream per transport connection.
Require ALPN `h2` with TLS and use prior-knowledge HTTP/2 for cleartext.
The adapter bounds header lists, DATA buffering, and gRPC message sizes.
Response headers are read independently of request writes so the peer can wait
for the proxy handshake before responding.

## Consequences

Proxy handshakes and UDP commands use the supported transports through
`AsyncRead` and `AsyncWrite`. Each HTTP transport uses a dedicated proxy
session. Sing-mux `smux` remains available for TCP and WebSocket transports.
gRPC connection pooling, heartbeat tuning, and compression are outside this
change. [ADR 0015](0015-outbound-smux.md)
