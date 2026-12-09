# 0017: Bounded GeoSite regular expressions

- Status: accepted
- Date: 2026-12-09
- Related: [0003](0003-compiled-rule-sets.md), [0004](0004-compact-dns-policies.md)

## Context

V2Ray GeoSite databases mix exact, suffix, keyword, and regular expression
entries. Skipping the regex entries left gaps in routing rules and DNS policies
that referenced otherwise supported GeoSite groups.

## Decision

Filter entries by `@attribute` before compiling them. Compile the selected
regex entries into one Rust `RegexSet` per code and attribute combination. Each
set accepts up to 512 entries, 2 KiB per pattern, and 64 KiB of combined pattern
text. The regex engine gets a 1 MiB compiled size limit and a 512 KiB lazy DFA
cache limit. Invalid syntax, unsupported syntax, and exceeded limits reject the
configuration with the affected GeoSite code. A failed reload keeps the active
snapshot.

Keep exact, suffix, and keyword lookups ahead of the regex set. Regex matching
uses the ASCII-lowercased hostname without a final root dot. Mixed-case input
uses a stack buffer bounded by the DNS hostname length. Patterns retain their
case and can use inline flags. Routing and DNS keep their configured first-match
ordering and share compiled matchers for the same code and attribute.

## Consequences

Codes without regex entries keep their existing indexed lookups. A regex-bearing
code performs one boolean set search when its other entries miss. Rust regex
syntax covers the regex entries in the GeoSite data checked during development.
Go-specific constructs such as `\Q...\E` can require rewriting for Rust syntax.

The configuration guide covers these limits in [English](../config.md#geo-data) and [Simplified Chinese](../i18n/zh-CN/geosite.md).
