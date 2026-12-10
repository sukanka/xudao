# 0019 Proxied DNS-over-QUIC upstreams

- Status: accepted
- Date: 2026-12-10
- Deciders: xudao maintainers

## Context

Direct DoQ uses Quinn for QUIC and rustls for authentication. A
`quic://host:port#selector` upstream needs the configured outbound to carry the
same QUIC datagrams. Resolver bootstrap and outbound routing already have
separate paths. A DNS upstream must be usable while the proxy server itself is
being resolved.

## Decision

- Resolve the upstream hostname with the existing DoQ bootstrap path. It uses
  hosts mappings, cached addresses, and plain direct bootstrap nameservers.
  Give the selected outbound the resulting IP address and keep the original
  name for TLS verification. Proxy-server lookups continue to skip proxied
  nameservers.
- Open a UDP session through the DNS dialer for each proxied connection attempt.
  The engine resolves the selector and opens the selected outbound exactly as
  it does for proxied UDP DNS. Retrying another bootstrap address requires a
  known outbound so the resolver can reuse that group member. A failed
  outbound fails the attempt. Normal nameserver ordering still applies, and
  `#DIRECT` keeps direct DoQ behavior.
- Use Quinn's abstract UDP socket with a fixed peer and bounded datagram
  queues. Cap relayed datagrams at 1,200 bytes, disable path MTU probing over
  the relay, and let QUIC recover from queue overflow as packet loss.
- Use one connection and one bidirectional stream per query. Apply the existing
  connect budget to both proxy setup and the QUIC handshake, and the existing
  read budget to the DNS stream. Limit concurrent proxied DoQ attempts per
  resolver, including a short background drain to deliver QUIC closes. Dropping
  a query in progress drops its relay and UDP session.

## Consequences

The proxy only needs to carry UDP datagrams to a fixed IP and port. The TLS
session is between the resolver and the DoQ server, with the same ALPN, trust
roots, name checks, and DNS framing as direct DoQ. Relay state expires with the
query and its close grace period. Each uncached query incurs a new connection
handshake, and the concurrency limit can cause an attempt to fail under load.

In Android protected mode, direct DoQ gives Quinn the resolver's already
protected and bound socket through a single-datagram adapter. This avoids the
native backend's GSO/GRO probe sockets. Proxied DoQ still relies on the selected
outbound to protect the sockets it opens. [Android socket protection](../android-socket-protection.md)

The Chinese configuration documentation update is pending.

## Alternatives

A loopback relay would require additional OS sockets and address handling.
Connection pooling would require isolating connections by outbound selection and
managing eviction and reload lifetimes. The per-query abstract socket reuses the
existing UDP path and keeps its lifetime tied to the selected outbound session.
