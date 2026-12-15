# 0061: Linux domain-aware network policy

- Status: accepted
- Date: 2026-12-15
- Deciders: xudao maintainers
- Related: [0003](0003-compiled-rule-sets.md),
  [0007](0007-zero-downtime-reload.md), [0008](0008-process-metadata.md),
  [0022](0022-dns-message-sniffing.md), [0047](0047-mihomo-dropin.md),
  [0055](0055-udp-group-routing.md), [0059](0059-dns-leak-protection.md)
- Implementation: [rule matching](../../crates/xudao-rules/src/rule.rs),
  [engine routing](../../crates/xudao-core/src/engine.rs),
  [sniffer settings](../../crates/xudao-core/src/sniffer.rs),
  [real-IP map](../../crates/xudao-dns/src/domain_map_linux.rs),
  [tracking](../../crates/xudao-core/src/tracker.rs),
  [connections API](../../crates/xudao-api/src/live.rs)

## Context

Linux flows often arrive with a bare IP. Names can come from an explicit target,
fake-IP, sniffing (HTTP `Host`, TLS SNI, QUIC SNI), a DNS question, or real DNS
history. Domain rules are two-valued, so a missing name is false, and the real-IP
map keeps one name per IP, so a shared IP can silently select the wrong policy.

This ADR adds a Linux-only layer that fixes shared-IP ambiguity by default and
gives opt-in strictness for new TCP and UDP flows. It does not touch Android or
other platforms. It adds no kernel fast path. It does not claim the mihomo YAML
frontend reproduces the previous latest-write selection.

## Decision

### Names and precedence

Use at most one routing name, in this order:

1. Explicit domain or fake-IP. Both are authoritative and keep present destination
   semantics.
2. `force-dns-mapping` with an unambiguous real-IP mapping, before sniffing.
3. An accepted sniff: HTTP `Host`, TLS SNI, QUIC SNI, or a DNS question as metadata
   only.
4. Real DNS history.

DNS history and DNS questions never rewrite the dial destination. Only fake-IP and
`override-destination` do.

### Shared-IP ambiguity (Linux default)

Multiple candidates are the names for the flow's IP in one DNS history set. Keep a
bounded, normalized set with independent TTLs. Overflow persists until the omitted
evidence expires. A domain-independent definite rule earlier in order always wins,
even under overflow. If all candidates yield the same first-match named policy, use
it once without fabricating a hostname. Otherwise apply `ambiguous_domain`, then
`unknown_domain`, then ordinary no-domain rules. This default applies in Rule mode
with or without `[routing]`. Provenance is additive `/connections` metadata, never
candidate lists.

### Missing names

A missing name uses `unknown_domain` only when conservative three-valued ordered
matching cannot prove one target across unseen names. It covers `DOMAIN`,
`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, domain `RULE-SET`, `GEOSITE`, and
`AND`/`OR`/`NOT`. It returns a target only when every possibility agrees. An earlier
definite match wins. Otherwise the flow falls to `unknown_domain`, or to ordinary
no-domain rules when unset.

### Strict mode

`[routing] strict = true` is opt-in and requires `unknown_domain`. It counts unseen
risk even for single or unanimous DNS. A single DNS name that stays uncertain uses
`unknown_domain`. Multiple names, including a unanimous set, use `ambiguous_domain`,
then `unknown_domain`. An invariant policy routes normally.

### Conflicts

A conflict is an accepted HTTP, TLS, or QUIC name absent from the live, untruncated,
non-empty DNS set. The sniff wins by default. In Rule mode, a configured
`conflicting_metadata` always suppresses destination rewrite on a conflict, even
when an earlier rule already proved the policy from the original tuple. Its
outbound applies only when the policy remains unresolved. Without
`conflicting_metadata`, ordinary sniffing applies.

### Configuration

Native TOML only, with optional overlays on an included mihomo YAML
([0047](0047-mihomo-dropin.md)). The YAML schema is unchanged. `ambiguous_domain`,
`unknown_domain`, and `conflicting_metadata` name an outbound or group. `strict` is
boolean. All four settings take effect only in Rule mode. Direct and Global modes
are unchanged. Validate before applying. An invalid reload keeps the prior snapshot
([0007](0007-zero-downtime-reload.md)).

## Consequences

Linux gains deterministic shared-IP handling and explicit domain policy without
mode or kernel changes. The default can differ from the previous latest-write
selection. P0 is the initial implementation. The roadmap is a plan. Three-valued
evaluation must match ordered first-match for fully known names.

## Limitations

Sniffing is best effort. Encrypted ClientHello and truncated DNS can hide names, so
the flow falls back to DNS history, `unknown_domain`, or ordinary rules. HTTP/2 and
HTTP/3 connection coalescing let multiple origins share one encrypted connection
even with a visible original SNI, and routing cannot split them midstream.

## Roadmap

- **P0 (initial):** the decision above.
- **P1 (plan):** enforce privacy, region, and budget constraints first, then rank
  by bounded passive feedback. Use no direct probes and no fallback outside the
  allowlist. Handle an empty set safely. Reuse Linux process and UID evidence
  ([0008](0008-process-metadata.md)).
- **P2 (plan):** PAC or app API with pools per policy.
- **P3 (plan):** wider Linux integration.

## Non-goals

- Android or other platforms.
- mihomo YAML schema changes.
- `GLOBAL` or `DIRECT` changes.
- Kernel fast paths.
- Active probing, speculative resolution, or destination rewriting from DNS
  association.
- Candidate lists.

## Alternatives

- **One chosen name:** rejected. Unseen names silently change policy and shared IPs
  misroute.
- **All DNS names authoritative:** rejected. It overrides explicit and sniffed
  evidence.
- **Rewrite from DNS history:** rejected. It changes dialing.
- **Probe before routing:** rejected. It adds traffic and leak risk.
