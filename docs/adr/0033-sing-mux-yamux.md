# 0033: Support sing-mux Yamux for outbound TCP multiplexing

- Status: accepted
- Date: 2026-12-10

## Context

Mihomo 1.19.34 offers Yamux alongside the protocols in ADRs 0015 and 0026.
Yamux adds per-stream flow control to the existing sing-mux TCP envelope.

## Decision

Accept explicit `smux.protocol = "yamux"` in native TOML and `protocol: yamux`
in Mihomo YAML for VMess AEAD, VLESS, and Trojan over TCP or WebSocket.
Omitted and empty values select `h2mux`. Failed Yamux opens follow the existing
pool retry policy and use Yamux on every attempt. UDP uses dedicated transports.

Use crates.io `yamux` 0.14.1 from Parity Technologies (Apache-2.0 OR MIT) and
`tokio-util`'s existing MIT-licensed compatibility adapter. The Yamux release
uses Rust edition 2021 and publishes no `rust-version`. The default workspace
MSRV stays at Rust 1.88 and the pinned CI check covers the resolved dependency.

The outer connection and dialer context use the same authentication, DNS,
TLS, socket policies, and connection cap as smux and h2mux. Sing-mux protocol
ID 1 uses the existing versioned session preface and optional padding for the
first 16 records in each direction. The TCP request starts with zero flags
and a destination Socksaddr. The response starts with the same status and
optional error message as h2mux. Request data can flow while the peer is
preparing a response.

One driver per physical connection polls Yamux and serializes stream creation.
The pool enforces the configured concurrent stream limit and pending-open
budget. Configure a 256 KiB Yamux receive window per stream, with an aggregate
limit of 256 KiB times the configured stream cap. Stream shutdown sends FIN
and the read side can continue until peer EOF. Dropping a stream releases its
lease and lets the driver handle its cleanup. Driver shutdown releases the
transport and any protocol relay before the physical slot can be reused. The
Yamux library ends the connection on peer GOAWAY. A later dial can establish a
new session.

## References

- [ADR 0015](0015-outbound-smux.md)
- [ADR 0026](0026-sing-mux-h2mux.md)
- [Mihomo sing-mux adapter](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/singmux.go)
- [Go sing-mux Yamux session](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/session.go)
- [Rust yamux 0.14.1](https://crates.io/crates/yamux/0.14.1)
