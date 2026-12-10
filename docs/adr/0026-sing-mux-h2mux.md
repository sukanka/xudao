# 0026: Support sing-mux h2mux for outbound TCP multiplexing

- Status: accepted
- Date: 2026-12-10

[ADR 0033](0033-sing-mux-yamux.md) adds explicit `yamux` selection.

## Context

[ADR 0015](0015-outbound-smux.md) introduced outbound sing-mux with smux v1.
Mihomo defaults to `h2mux` when `smux.protocol` is omitted or empty.

## Decision

Support `h2mux` and `smux` in native TOML and Mihomo YAML, with `h2mux` as
the default. Limit multiplexing to TCP payloads on existing VMess AEAD, VLESS,
and Trojan outbounds over TCP or WebSocket. UDP continues to use dedicated
transport paths. Preserve existing option validation and pool limits.

Each h2mux session opens one physical stream through the outbound's existing
authentication and transport to `sp.mux.sing-box.arpa:444`. The sing-mux
preface uses protocol ID 2 and version 0 without padding or version 1 with
the padding flag and initial padding. When requested, sing-mux padding wraps
the physical stream carrying the HTTP/2 session.

Each TCP flow opens an HTTP/2 `CONNECT` stream with authority `localhost`.
Its request body starts with the zero-valued 16-bit sing-mux TCP flags and
the target Socksaddr. The successful HTTP response carries a separate
sing-mux status byte and, on failure, a length-prefixed error message.
Read this status before delivering response data and allow request data to
flow before the status arrives, so servers can defer success until they
have return data.

Keep physical sessions, concurrent streams, pending opens, and buffering
bounded. Respect HTTP/2 flow control and return receive credit as bytes are
consumed. Keep stream opening and idle session lifetimes bounded. Cancel a
dropped logical stream without closing other streams on its session, and
retire failed sessions so a later dial can replace them within the pool cap.

## Consequences

Servers must support the selected sing-mux protocol. Existing explicit
`smux` settings continue to select smux v1. The proxy's existing
`SmuxPool::new` constructor also continues to select smux v1.

## References

- [sing-mux v0.3.12 handshake and stream format](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/protocol.go)
- [sing-mux v0.3.12 HTTP/2 implementation](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/h2mux.go)
