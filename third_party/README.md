# Third-party source and notices

The VLESS ClientHello tables adapt uTLS `v1.9.0-alpha.1` (BSD-3-Clause). The Vision padding code adapts `shoes` `0.3.2` (MIT). Each notice records the upstream revision, local changes, and license. [uTLS notice](utls/README.md) · [Vision notice](vless-vision/README.md)

`rsteria2` 0.1.1 is distributed under the MIT license. The source and license come from the crates.io archive with SHA-256 `1abe0be87d7e1a8450a64dba96a009906f5b8a5a5cbe87f6770d3d34d71da9bf`, upstream revision `63fb8e43827a698bcc7321477492b3c7a2bdc226`. The private Cargo manifest contains the release's library dependencies. The library is formatted with `cargo fmt`. The functional changes in `config.rs`, `connect.rs`, and `transport/tls.rs` pass an application-supplied rustls server certificate verifier from `Config` to the QUIC handshake. xudao uses it for Hysteria2 certificate pins and handshake signatures. [Upstream package](https://crates.io/crates/rsteria2/0.1.1) · [License](rsteria2/LICENSE)

The vendored source also carries these Hysteria2 datagram fixes.

- `protocol.rs` reassembles interleaved UDP fragments with limited per-session state and rejects conflicting metadata, oversized payloads, and fragment counts that cannot be encoded. Malformed indices and zero counts are rejected before dispatch and do not increment reassembly drops. Expiry is checked before packet IDs are released.
- `udp.rs`, `protocol.rs`, `client.rs`, and `lib.rs` add optional per-session aggregate counters for fragmented sends, fragments received, reassembly, reassembly drops, and session-queue drops. A shared QUIC connection can carry independent counters per dialer.
- `udp.rs` and `client.rs` release UDP sessions when the QUIC connection closes, report the close reason after queued replies are delivered, report datagrams that cannot be split, and preserve transport errors on send.
- `udp.rs` makes `UdpSession::send` asynchronous so whole datagrams and fragments wait for Quinn send-buffer space without evicting earlier datagrams. xudao applies its existing UDP send timeout to the entire operation.
- `udp.rs` and `lib.rs` expose `UdpSender` so the relay can receive replies while a send waits for capacity on the same session. The original `UdpSession` owns reply registration and fragment reassembly.
- `transport/socket.rs` splits batched Salamander receives into individual datagrams before unmasking, using reusable scratch sized from the inner socket.
