# uTLS ClientHello profiles

The browser profile tables in
`crates/xudao-proxy/src/profile_tls/hello/profiles.rs` adapt the
[uTLS preset tables](https://github.com/MetaCubeX/utls/blob/89a07ad380e263f7c3b406a3f7beb2a70dea263c/u_parrots.go)
from `github.com/metacubex/utls v1.9.0-alpha.1` at commit
`89a07ad380e263f7c3b406a3f7beb2a70dea263c`. The Go module checksum in
mihomo v1.19.34 is `h1:0tE4Pi5eoGnhEvS+ZZvVhEpZh5Ugo2nDQM+69g4SFaM=`.
That release maps the `chrome`, `safari`, and `ios` selectors to Chrome 133,
Safari 26.3, and iOS 14 through the uTLS auto-profile constants.

The Rust tables retain the preset cipher, group, signature, version, and
extension order. The Rust planner uses shaped-rustls for TLS and adapts the
uTLS GREASE placement, Chrome extension shuffle, ECH GREASE, and padding
behavior.

Mihomo supplies the HTTP/1.1-only WebSocket ALPN override and removes
X25519MLKEM768 from supported groups and key shares for classic REALITY.
[Mihomo TLS helpers](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/utls.go)

In ordinary Chrome and Safari profiles, uTLS generates separate X25519 keys for
the classical and hybrid shares. The Rust provider delegates both exchanges
to AWS-LC and leaves the hybrid component reuse optimization disabled.
[uTLS key-share generation](https://github.com/MetaCubeX/utls/blob/89a07ad380e263f7c3b406a3f7beb2a70dea263c/u_parrots.go#L3134)

The adapted tables are from the BSD-3-Clause source. The upstream license is
in [LICENSE](LICENSE).
