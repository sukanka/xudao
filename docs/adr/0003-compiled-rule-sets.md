# 0003: Compiled rule sets instead of eager per-entry rules

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers

[ADR 0017](0017-bounded-geosite-regex.md) updates the GeoSite regex behavior.

## Context

The mihomo-compatible loader expanded every rule-provider domain, GEOSITE
domain, and GeoIP CIDR into a separate `Rule` value. A real desktop
configuration with 72 configured rules produced 364,488 `Rule` objects. Each
object duplicated its target string, and `Engine::new` cloned the whole rule
vector into `RuleEngine` while retaining another copy in `Config`.

The release process used about 428 MB RSS before `/rules`, 598 MB shortly
after startup, and 891 MB after serializing the expanded rule list. Mihomo
1.19.34 served the same configuration in about 280 MB and reported 72
configured rules through `/rules`.

The expansion was also an API compatibility problem: mihomo reports one
`RuleSet`, `GeoSite`, or `GeoIP` entry per configured rule, not hundreds of
thousands of generated `DOMAIN-SUFFIX` or `IPCIDR` entries.

## Decision

Compile each bulk rule into one compact, shareable matcher:

- `DomainMatcher` stores exact, suffix, and keyword values separately as
  `Box<str>`. Exact and suffix vectors are sorted with an ASCII
  case-insensitive comparator and searched with binary search. Suffix matching
  only visits label boundaries. Keywords use a small linear scan. The match
  path does not lowercase or allocate.
- `IpMatcher` stores `IpNet` values and currently uses a linear scan. Country
  sets such as GeoIP CN are small enough for this; a prefix trie can replace it
  if larger sets appear.
- Matchers are wrapped in `Arc` and shared by every rule that uses the same
  provider or geo code.
- A rule provider with `domain` behavior becomes one `RuleSet` rule with a
  suffix matcher. An `ipcidr` provider becomes one `RuleSet` rule with an IP
  matcher and `no-resolve`. A `classical` provider still expands its individual
  entries in place because those providers are normally small and may contain
  arbitrary rule types.
- `GEOSITE,code` and `GEOSITE,code@attr` become one `GeoSite` rule with a
  compiled exact/suffix/keyword matcher. Attribute filtering and the existing
  warning for skipped regex entries are preserved.
- `GEOIP,code` and `GEOIP,code,no-resolve` become one `GeoIP` rule with a
  compiled IP matcher. `LAN` and `PRIVATE` use the same compiled matcher without
  requiring `geoip.dat`. The configured `no-resolve` flag is preserved.
- Logical `AND`/`OR`/`NOT` rules may contain the compiled geo rules directly.
- Providers are loaded once and their compiled matcher is cached in
  `ProviderSet`. Geo matchers are compiled once per code in a load.
- `RuleEngine` takes ownership of the rules and exposes them. The engine no
  longer keeps a second copy in `Config`.

Configured rule order and target selection are unchanged.

The control API now follows mihomo's configured-rule shape:

- `RULE-SET`: type `RuleSet`, payload is the provider name.
- `GEOSITE`: type `GeoSite`, payload is the code including `@attr`.
- `GEOIP`: type `GeoIP`, payload is the code.

## Consequences

- The real 72-rule configuration now keeps 72 rules in memory. Provider and geo
  data are stored once as packed matcher values instead of once per rule with a
  duplicated target.
- `/rules` is small again and no streaming response is needed.
- Domain suffix and exact matching cost is proportional to the number of labels
  in the query domain and the logarithm of the set size. Keyword and IP matching
  remain linear within their sets.
- GEOSITE regex entries are still unsupported and skipped with a warning.
- Rule providers are still loaded eagerly. A configuration that references
  every provider will still retain the compiled sets for every referenced
  provider, but not one `Rule` per entry.
- Decoding geo databases still creates a temporary decoded representation
  during load. That peak is bounded and released before the engine starts.
- The compiled matchers are userspace-only. The eBPF fast path is unaffected
  and continues to punt unsupported rules.
- The corresponding `README.zh-CN.md` and `zh-CN` documentation updates are
  pending; this ADR and the English documents are canonical for now.

## Alternatives

- **Keep eager expansion and intern targets:** reduces duplicated target
  strings but still allocates hundreds of thousands of `Rule` values and still
  returns a misleading `/rules` response.
- **Lowercase domains per match:** simpler comparisons, but allocates on the hot
  path. Sorting with a case-insensitive comparator avoids it.
- **Hash sets for domains:** constant-time exact lookup, but suffix matching
  would still need label enumeration and an allocation per suffix unless a
  custom map is used.
- **Prefix trie for IP sets:** lower lookup cost for large sets, but more code
  and memory overhead today. GeoIP country sets are small.
- **Lazy provider compilation:** would spread loading into the hot path or
  first use and complicate atomic configuration validation.
