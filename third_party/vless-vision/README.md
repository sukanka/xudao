# VLESS Vision provenance

The padding layout and length calculation in
`crates/xudao-proxy/src/vless/vision.rs` are adapted from
[`shoes` 0.3.2, `src/vless/vision_pad.rs`](https://github.com/cfal/shoes/blob/11ec08cdca1b8eb21c526a92a39658426a0a2bdb/src/vless/vision_pad.rs).
The upstream source is MIT-licensed. Its full license is in
[`LICENSE-shoes`](LICENSE-shoes).

The adaptation uses the workspace's random-number API, a reusable output
buffer, and zero-filled padding. The writer puts an empty CONTINUE frame
after the VLESS request header and limits each subsequent frame to 8 KiB,
including its command, lengths, and padding.

The VLESS flow addon, Vision commands and TCP switch timing were checked
against the published `shoes` 0.3.2 and `meow-proxy` 0.31.0 sources and
Mihomo 1.19.34. The framing state machine, inner TLS inspection, and async
transport integration are xudao implementations.
