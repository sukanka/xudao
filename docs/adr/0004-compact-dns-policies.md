# 0004: Compact DNS geosite policies and bounded health probes

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0003](0003-compiled-rule-sets.md)

[ADR 0017](0017-bounded-geosite-regex.md) updates the GeoSite regex behavior.

## Context

Compiled rule sets removed the main rule-expansion memory cost, but a live
release with `/etc/mihomo/config.yaml` still settled around 528-544 MB RSS while
mihomo used about 280 MB. Two structures remained disproportionate:

1. `build_dns_policy` expanded `geosite:CN` into 110,177
   `(String, Vec<String>)` nameserver-policy entries. Every entry cloned the
   nameserver value list, and `PolicySet` then copied each domain into a
   `HashMap` keyed by domain. This duplicated the CN domain set and created
   roughly 110,000 map entries for one configured policy rule.
   `fake-ip-filter: geosite:PRIVATE` similarly expanded 133 entries.
2. `Engine::check_group` created a new `Semaphore::new(16)` for every group.
   With 42 groups, startup could run roughly 672 HTTP probes concurrently.
   Each probe can allocate TLS/HTTP buffers and connection state. The probes
   finish, but allocator-retained pages kept steady-state RSS high.

## Decision

Compile DNS geosite entries once and keep one ordered policy rule per
configured code:

- `ResolverOptions.geosites` is `HashMap<String, Arc<DomainMatcher>>`, keyed by
  the code without the `geosite:` prefix.
- `PolicySet` stores geosite rules as
  `(configured_index, Arc<DomainMatcher>, Arc<NameserverSet>)`. Matching checks
  the compiled matcher and compares the configured index with other exact,
  suffix, wildcard, and glob matches, preserving first-match-wins ordering.
- `DomainSet` stores `Vec<Arc<DomainMatcher>>` for `fake-ip-filter`. Boolean
  matching checks the compiled matchers after the ordinary pattern indexes.
- `xudao-core` compiles one matcher per DNS geosite code with
  `GeoSiteData::matcher`, so `nameserver_policy` keeps the configured pattern
  (`geosite:CN`) instead of expanded domains.
- `xudao-dns` depends on `xudao-rules` to reuse `DomainMatcher`. The dependency
  is acyclic: `xudao-rules` does not depend on the DNS crate.

Geosite keyword, suffix, and exact entries keep their existing matcher
semantics. Attribute filtering, missing-geosite warnings, and regex skipping are
preserved. Non-geosite policy patterns keep the existing exact, `+.suffix`,
`*.suffix`, and middle-glob behavior.

Health probes now use one `Arc<Semaphore>` owned by `Engine`, shared by every
group. The limit is `MAX_CONCURRENT_HEALTH_PROBES = 16`. Sixteen is the previous
per-group bound, so worst-case in-flight probe memory stays close to one old
group's burst rather than scaling with the number of groups. `check_group`
acquires a permit before it clones the outbound, URL, or dialer, and it keeps at
most 16 `JoinSet` tasks alive. Targets still waiting for a permit retain only
their name. Per-group scheduling, intervals, URL-test selection, and health-state
updates are unchanged.

## Consequences

- `geosite:CN` in a DNS policy is one `PolicySet` candidate with one compiled
  matcher, not 110,177 map entries. The nameserver list is stored once in an
  `Arc<NameserverSet>`.
- The same compiled matcher is shared by policy and fake-IP-filter entries for
  the same code within a resolver.
- In the read-only real-config check, peak RSS fell from about 159 MB on the
  previous commit to about 123 MB, while the configured rule count stayed at 72.
- DNS policy matching for geosites uses the sorted exact/suffix binary searches
  and linear keyword scan from `DomainMatcher`.
- Startup health probes are globally bounded. Large group sets may take longer
  to complete their first round than with per-group concurrency, but memory use
  is bounded and probe traffic is less bursty.
- Mapping DNS geosite codes still requires decoding `GeoSite.dat` during engine
  construction. The decoded database is released after the compact matchers are
  built.
- The `zh-CN` documentation updates for this decision are pending.

## Alternatives

- **Keep per-domain expansion and intern strings:** reduces some duplication but
  still creates 110,000 ordered policy candidates and map entries.
- **Store only a suffix list in DNS:** simpler, but loses geosite keyword and
  exact semantics and would duplicate matcher logic already in `xudao-rules`.
- **Use a per-group probe semaphore with a smaller limit:** still multiplies by
  the number of groups and does not bound total memory.
- **Fully serialize health probes:** minimal memory, but unnecessarily delays
  startup and periodic checks when only a small number of probes are slow.
