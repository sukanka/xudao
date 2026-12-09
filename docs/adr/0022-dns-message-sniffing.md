# 0022. DNS question names as flow metadata

- Status: accepted
- Date: 2026-12-10
- Related: [Original destination](0002-hybrid-linux-datapath.md) and
  [flow snapshots](0007-zero-downtime-reload.md)

## Context

A DNS question identifies the name a client wants to look up. The transport peer is
the resolver. Reusing the HTTP/TLS destination override for DNS would send the
request to the queried host and could disclose it to a third party. A single
resolver flow can also carry questions about many unrelated hosts.

Mihomo documents HTTP, TLS and QUIC sniffers. Its `force-dns-mapping` setting
concerns traffic identified through DNS mappings. xudao's YAML frontend exposes DNS
message inspection as an explicit extension.
[Mihomo domain sniffing](https://wiki.metacubex.one/en/config/sniff/)

## Decision

- Require an enabled sniffer, `parse-pure-ip`, and an explicit DNS destination port
  or range. Apply the existing fake-IP, explicit target, real-IP mapping and
  `skip-domain` policies before publishing a question name.
- Classify a userspace flow once, using its first client datagram or first complete
  length-prefixed TCP message within the peek budget. Accept a bounded, unambiguous
  Internet-class query. An unsupported or malformed message follows the ordinary
  routing fallback.
- Supply the normalized question name to domain rules and live connection tracking.
  Preserve the resolver IP and port in the outbound target for every DNS result,
  including when `override-destination` is enabled. Relay all request and reply
  bytes in order.
- Keep this observation local to the flow. The sniffer neither learns resolver-IP
  associations from queries nor issues lookups or logs payloads. The DNS listener
  and hijack path retain their own handling.

## Consequences

Enabling the extension can expose the first queried name to a dashboard and change
the outbound for the entire resolver flow. Later questions share that route and
metadata. A TCP peek timeout, a skipped name or a parse failure still permits
ordinary relay. The user guide specifies accepted wire forms and examples for both
configuration frontends. [DNS message sniffing](../sniff-dns.md)

The proxy crate validates the wire message. The engine selects the route and
supplies the resolver target to the outbound.
[DNS parser](../../crates/xudao-proxy/src/sniff/dns.rs) ·
[Engine](../../crates/xudao-core/src/engine.rs)
