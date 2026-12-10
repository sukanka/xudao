# 0015: Use sing-mux with smux v1 for outbound TCP multiplexing

- Status: accepted
- Date: 2026-12-09

[ADR 0026](0026-sing-mux-h2mux.md) adds `h2mux` as the configuration default.

## Context

Mihomo wraps an outbound TCP connection to `sp.mux.sing-box.arpa:444` in
sing-mux. The selected `smux` protocol uses Go smux v1 for framing. The pool
must preserve the existing proxy dial path and bound the resources shared
between unrelated TCP flows.

## Decision

Implement the smux v1 framing and the sing-mux handshake in `xudao-proxy`,
including optional sing-mux padding. The implementation is GPL-3.0-only and
uses the MIT-licensed `tokio-util` for bounded channel sender polling. VMess
AEAD, VLESS, and Trojan use the same authenticated transport stack to reach a
sing-mux server. Each TCP flow opens a logical stream with its own destination. UDP continues to use each
protocol's dedicated UDP path.

The configuration frontends share validation. An omitted protocol selects
`h2mux` in Mihomo 1.19.34. The original smux-only implementation rejected
this default until ADR 0026 added support. With `smux`
selected and the connection cap omitted or zero, xudao bounds Mihomo's
uncapped allocation policy at 16 physical connections. Per-session stream and
queue limits still apply.

## Consequences

The proxy server must understand the sing-mux destination and protocol. Session
replacement happens on demand. In-flight streams fail when their session dies,
and subsequent dials can open a replacement. Smux v1 has session-level
backpressure, so a blocked reader can delay other streams sharing that session.

## References

- [Mihomo sing-mux adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/singmux.go)
- [Mihomo sing-mux client defaults](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/client.go)
- [Mihomo sing-mux wire format](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/protocol.go)
- [Go smux wire format](https://github.com/xtaci/smux/blob/master/frame.go)
