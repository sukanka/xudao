# 0028: Dashboard access to the current DNS resolver

- Status: accepted
- Date: 2026-12-10

## Context

Mihomo v1.19.34 sends dashboard questions to its default resolver. The DNS
listener also has a separate job of synthesizing hosts and fake-IP answers.
[Upstream query handler](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/dns.go)

## Decision

Each authorized query takes one snapshot of the enabled resolver. It exchanges
one Internet-class question through the existing nameserver policy, fallback,
outbound dialer and response cache. Admission and a five-second deadline bound
dashboard work. The reply exposes the DNS response code, flags and records.

An authorized DNS flush clears the ordinary response cache on the current
resolver. The resolver keeps its fake-IP allocator, address reservations and
learned routing associations. Both flush endpoints share the controller's
origin check for a secretless browser POST. [Fake-IP flush](0023-fake-ip-cache-flush.md)

## Consequences

An in-flight exchange can finish on the snapshot it acquired or repopulate a
flushed cache. Subsequent requests use the published configuration. A client
holding a synthesized address can continue using its mapping after an ordinary
DNS flush. [Control API](../config.md#58-control-api-compatibility)
