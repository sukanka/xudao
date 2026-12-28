# DNS message sniffing

On an explicitly configured resolver port, xudao can use the first plaintext DNS
question on a flow for domain rules and the live connection's `host` field. The
selected outbound receives the client's original resolver IP and port, including
with `override-destination` enabled. For example, a rule for `example.org` can
select a proxy for a query sent to `192.0.2.53:53`. That proxy receives
`192.0.2.53:53` as its destination.

## Configuration

Add the following to a native TOML configuration. The port list applies to both UDP
and TCP. Each entry is a port number or an inclusive range such as `"5300-5302"`.

```toml
[sniffer]
enable = true
parse-pure-ip = true
skip-domain = ["+.private.example"]

[sniffer.sniff.DNS]
ports = [53]
```

The equivalent xudao YAML configuration uses the same sniffer keys.

```yaml
sniffer:
  enable: true
  parse-pure-ip: true
  skip-domain: ['+.private.example']
  sniff:
    DNS:
      ports: [53]
```

`DNS` is an xudao extension. Mihomo documents `HTTP`, `TLS` and `QUIC` and rejects
`sniff.DNS` in its v1.19.34 configuration check. Its `force-dns-mapping` setting
concerns sniffing traffic with DNS mappings.
[Mihomo domain sniffing](https://wiki.metacubex.one/en/config/sniff/)

## Eligibility and privacy

- The default DNS port list is empty. Inspection requires `enable`, an explicit
  `parse-pure-ip` set to `true` and a matching DNS port. Adding DNS to an enabled
  mihomo sniffer also affects the [defaults for other protocols](config.md#53-domain-sniffing-and-plain-http-forwarding).
  The DNS service's own listener and hijacked requests
  follow their usual resolver path. This option applies to flows delivered to the
  proxy engine.
- Explicit domain targets and fake-IP mappings already identify the peer and bypass
  inspection. For a bare IP, xudao's `force-dns-mapping` gives a known real-IP
  mapping precedence. Otherwise a usable question takes precedence, with the mapping
  as fallback. A mapping miss still allows an eligible sniff.
- `skip-src-address` and `skip-dst-address` accept IPv4 and IPv6 addresses or
  CIDRs. If the source or original resolver address matches, the sniffer skips
  inspection before reading the question. Unsupported exclusions fail validation.
- `skip-domain` checks the normalized question using xudao's existing exact,
  `+.suffix`, `*` and `?` patterns. A match discards the sniff result.
- A dashboard reading live connections can see an accepted question in `host`. The
  connection destination, destination IP and port still identify the resolver. The
  sniffer keeps the name local to this flow. It issues no lookup, adds no IP-to-name
  association, and writes neither the question nor packet contents to logs.
- The first message determines the route and metadata for the lifetime of the flow.
  Later questions, including ones for different names, share that route. A miss on
  the first message also stands.

## Wire format and fallback

UDP inspection borrows the first client datagram. TCP inspection peeks at the
two-byte big-endian length and waits for the whole first frame within the existing
500 ms sniff budget. The maximum DNS message is 4096 bytes, excluding the TCP
prefix. Pipelined TCP frames and queued datagrams are relayed in order. Whenever the
selected rule permits relay, the outbound receives the original bytes.

The parser accepts a standard query with exactly one Internet-class question, zero
answer and authority records, and either zero additional records or one root-owned
EDNS(0) OPT. Allowed header flags are RD, AD and CD. EDNS may set DO. The parser
checks the OPT length and each option's framing and skips the option values.
Ordinary lookup types, including A, AAAA, TXT, HTTPS and ANY, are eligible. Reserved
types 0 and 65535, OPT and meta-types 249–254 are excluded.

Each QNAME label occupies 1–63 octets. The complete name fits in 255 wire octets
including the root terminator. Accepted text uses ASCII letters, digits, hyphens and
underscores, with no leading or trailing hyphen in a label. The routing form is
lowercase without a final dot. Root-only names, IP literals, binary labels and
embedded dots are skipped. A compression pointer in the sole question has no prior
name to reference and is rejected without traversal.
[RFC 1035](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4) ·
[RFC 9619](https://www.rfc-editor.org/rfc/rfc9619)

Responses, truncated or incomplete frames, trailing bytes within a DNS message,
malformed EDNS data and unsupported message forms fall back to ordinary routing.
Encrypted DNS protocols such as DoH, DoT and DoQ do not expose their questions to
this parser.
[EDNS(0)](https://www.rfc-editor.org/rfc/rfc6891) ·
[DNS over TCP](https://www.rfc-editor.org/rfc/rfc7766)

The detailed zh-CN translation is pending.
[Architecture decision](adr/0022-dns-message-sniffing.md)
