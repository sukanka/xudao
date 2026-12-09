# 0016: HTTP/2 stream transports

- Status: accepted
- Date: 2026-12-09

## Context

VMess, VLESS, and Trojan already use a shared TCP/TLS/WebSocket dialer. HTTP/2
and gRPC can carry the same protocol byte streams and preserve the existing
outbound DNS, socket, and TLS policies.

## Decision

Use `h2` 0.4 with the existing locked `http` 1.x and `bytes` 1.x families. The locked versions of
`h2` and `bytes` are MIT. `http` and the new transitive dependency `fnv` are
dual-licensed MIT and Apache-2.0. Both licenses are compatible with GPL-3.0-only. Open one bidirectional
HTTP/2 stream per transport connection. Require ALPN `h2` with TLS and use
prior-knowledge HTTP/2 when the outbound permits cleartext. The stream adapter
owns the connection driver and bounds header lists, DATA buffering, and gRPC
message sizes. Response headers are read independently of request writes so the
peer can wait for the proxy handshake before sending its response.

The YAML `network: http` form uses the requested HTTP/2 POST tunnel and accepts
the relevant `http-opts` configuration shapes. Mihomo itself uses HTTP/1.1
camouflage for `network: http` and defines a separate `network: h2` dialect.
`network: grpc` uses mihomo's Gun service path and protobuf bytes message inside
the standard gRPC envelope. Native TOML maps to the same transport choices.

## Consequences

Existing proxy handshakes and UDP commands can use the new transports through
`AsyncRead` and `AsyncWrite`. HTTP peers need to support the HTTP/2 POST tunnel.
gRPC pooling and compression are outside this change.
