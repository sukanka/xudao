use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use regex::{RegexSet, RegexSetBuilder};
use thiserror::Error;

#[cfg(target_os = "linux")]
pub(super) mod domain;
mod ingress;
pub use ingress::{InboundUsers, IngressFacts};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("tcp") {
            Some(Self::Tcp)
        } else if value.eq_ignore_ascii_case("udp") {
            Some(Self::Udp)
        } else {
            None
        }
    }
}

const MAX_DOMAIN_REGEXES: usize = 512;
const MAX_DOMAIN_REGEX_BYTES: usize = 2 * 1024;
const MAX_DOMAIN_REGEX_SET_BYTES: usize = 64 * 1024;
const MAX_COMPILED_REGEX_BYTES: usize = 1024 * 1024;
const REGEX_DFA_CACHE_BYTES: usize = 512 * 1024;
const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_DOMAIN_WILDCARD_BYTES: usize = MAX_HOSTNAME_BYTES;
const MAX_DOMAIN_WILDCARDS: usize = 256;
const MAX_DOMAIN_WILDCARD_SET_BYTES: usize = 64 * 1024;
const MAX_LOGICAL_DEPTH: usize = 32;
const MAX_PROVIDER_WILDCARD_LABELS: u8 = 8;
const MAX_PROVIDER_HOST_LABELS: usize = 128;
const MAX_PROVIDER_TRIE_NODES: usize = 262_144;
const MAX_PROVIDER_TRIE_PATTERNS: usize = 131_072;
const MAX_PROVIDER_MATCH_VISITS: u32 = 16_384;
const MAX_RANGE_SEGMENTS: usize = 28;
const MAX_PROCESS_PATTERN_BYTES: usize = 512;
const MAX_PROCESS_VALUE_BYTES: usize = 4096;
const MAX_PROCESS_REGEX_BYTES: usize = 1024;
const MAX_PROCESS_REGEX_COMPILED_BYTES: usize = 256 * 1024;

/// Bounded inclusive integer ranges using mihomo's range syntax.
///
/// `-` spans an inclusive range and `/` or `,` separates entries. The original
/// text is retained for `/rules` payloads. Matching scans at most
/// [`MAX_RANGE_SEGMENTS`] entries and never allocates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntRanges<T> {
    text: Box<str>,
    segments: Box<[(T, T)]>,
}

impl<T: Copy + Ord> IntRanges<T> {
    fn parse(
        text: &str,
        parse_value: impl Fn(&str) -> Option<T>,
        error: impl Fn(&str) -> RuleParseError,
    ) -> Result<Self, RuleParseError> {
        let text = text.trim();
        let mut segments = Vec::new();
        for entry in text.split(['/', ',']) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if segments.len() >= MAX_RANGE_SEGMENTS {
                return Err(error(text));
            }
            let mut bounds = entry.split('-');
            let (start, end) = match (bounds.next(), bounds.next(), bounds.next()) {
                (Some(start), None, None) => (start, start),
                (Some(start), Some(end), None) => (start, end),
                _ => return Err(error(text)),
            };
            let (Some(start), Some(end)) = (parse_value(start.trim()), parse_value(end.trim()))
            else {
                return Err(error(text));
            };
            segments.push(if start <= end {
                (start, end)
            } else {
                (end, start)
            });
        }
        if segments.is_empty() {
            return Err(error(text));
        }
        Ok(Self {
            text: text.into(),
            segments: segments.into_boxed_slice(),
        })
    }

    /// Original range text, used for the configured-rule payload.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn contains(&self, value: T) -> bool {
        self.segments
            .iter()
            .any(|(start, end)| *start <= value && value <= *end)
    }

    /// The single value when the range set contains exactly one value.
    pub fn single(&self) -> Option<T> {
        match self.segments.as_ref() {
            [(start, end)] if start == end => Some(*start),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

impl IntRanges<u16> {
    /// Parse port ranges. Port zero keeps the existing positive-port rule.
    pub fn ports(text: &str) -> Result<Self, RuleParseError> {
        let ranges = Self::parse(
            text,
            |value| value.parse::<u16>().ok(),
            |text| RuleParseError::InvalidPort(text.to_string()),
        )?;
        if ranges.segments.iter().any(|(start, _)| *start == 0) {
            return Err(RuleParseError::InvalidPort(ranges.text.to_string()));
        }
        Ok(ranges)
    }
}

impl IntRanges<u32> {
    pub fn uids(text: &str) -> Result<Self, RuleParseError> {
        Self::parse(
            text,
            |value| value.parse::<u32>().ok(),
            |text| RuleParseError::Invalid(format!("invalid UID: {text}")),
        )
    }
}

#[derive(Debug, Error)]
pub enum DomainRegexError {
    #[error("more than {MAX_DOMAIN_REGEXES} regex entries")]
    TooMany,
    #[error("regex entry {index} exceeds {MAX_DOMAIN_REGEX_BYTES} bytes")]
    PatternTooLarge { index: usize },
    #[error("combined regex pattern text exceeds {MAX_DOMAIN_REGEX_SET_BYTES} bytes")]
    PatternsTooLarge,
    #[error("compiled regex set exceeds the {MAX_COMPILED_REGEX_BYTES}-byte limit")]
    CompiledTooLarge,
    #[error("regex set contains invalid or unsupported syntax")]
    InvalidSyntax,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainWildcardError {
    #[error("more than {MAX_DOMAIN_WILDCARDS} domain wildcard entries")]
    TooMany,
    #[error("combined domain wildcard pattern text exceeds {MAX_DOMAIN_WILDCARD_SET_BYTES} bytes")]
    PatternsTooLarge,
}

/// Invalid mihomo rule-provider domain pattern.
#[derive(Debug, Error)]
pub enum ProviderPatternError {
    #[error("domain provider pattern is empty")]
    Empty,
    #[error("domain provider pattern exceeds {MAX_HOSTNAME_BYTES} bytes")]
    TooLong,
    #[error("domain provider pattern has an empty label")]
    EmptyLabel,
    #[error("domain provider pattern contains an unsupported character")]
    InvalidCharacter,
    #[error("domain provider pattern has more than {MAX_PROVIDER_WILDCARD_LABELS} wildcard labels")]
    TooManyWildcards,
    #[error("domain provider wildcard must occupy a whole label")]
    UnsupportedWildcardPosition,
    #[error("domain provider wildcard trie exceeds its resource limit")]
    CapacityExceeded,
}

#[derive(Debug, Clone)]
struct DomainRegexSet(RegexSet);

impl PartialEq for DomainRegexSet {
    fn eq(&self, other: &Self) -> bool {
        self.0.patterns() == other.0.patterns()
    }
}

impl Eq for DomainRegexSet {}

impl DomainRegexSet {
    fn matches(&self, domain: &str) -> bool {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() || domain.len() > MAX_HOSTNAME_BYTES {
            return false;
        }
        if !domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return self.0.is_match(domain);
        }

        // Fold the hostname, leaving case-sensitive patterns and inline flags intact.
        let mut buffer = [0; MAX_HOSTNAME_BYTES];
        let normalized = &mut buffer[..domain.len()];
        normalized.copy_from_slice(domain.as_bytes());
        normalized.make_ascii_lowercase();
        std::str::from_utf8(normalized).is_ok_and(|domain| self.0.is_match(domain))
    }
}

/// Compiled mihomo `DOMAIN-WILDCARD` pattern.
///
/// Upstream lowercases the pattern and the rule host, then matches the whole
/// hostname with `*` (zero or more bytes, including label separators) and `?`
/// (exactly one byte). The pattern is bounded at configuration load; matching
/// walks bytes without allocating and packs only the last `*` for backtracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WildcardMatcher {
    pattern: Box<str>,
}

impl WildcardMatcher {
    pub fn new(pattern: &str) -> Result<Self, RuleParseError> {
        if pattern.is_empty() {
            return Err(RuleParseError::Invalid(
                "DOMAIN-WILDCARD pattern is empty".to_string(),
            ));
        }
        let too_long = || {
            RuleParseError::Invalid(format!(
                "DOMAIN-WILDCARD pattern exceeds {MAX_DOMAIN_WILDCARD_BYTES} bytes"
            ))
        };
        if pattern.len() > MAX_DOMAIN_WILDCARD_BYTES {
            return Err(too_long());
        }
        let pattern = xudao_common::domain::normalize_labels(pattern);
        if pattern.len() > MAX_DOMAIN_WILDCARD_BYTES {
            return Err(too_long());
        }
        Ok(Self {
            pattern: pattern.into_boxed_str(),
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn matches(&self, domain: &str) -> bool {
        if domain.len() > MAX_HOSTNAME_BYTES {
            return false;
        }
        let bytes = domain.as_bytes();
        if !bytes.iter().any(|byte| byte.is_ascii_uppercase()) {
            return wildcard_match(self.pattern.as_bytes(), bytes);
        }

        let mut buffer = [0; MAX_HOSTNAME_BYTES];
        let normalized = &mut buffer[..bytes.len()];
        normalized.copy_from_slice(bytes);
        normalized.make_ascii_lowercase();
        wildcard_match(self.pattern.as_bytes(), normalized)
    }
}

/// Match one lowercase pattern against one lowercase hostname.
///
/// This follows mihomo's `component/wildcard` matcher: `*` matches zero or
/// more bytes and `?` matches exactly one byte. The pattern and hostname are
/// already bounded by the caller, so the linear scan stays bounded.
fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star: Option<usize> = None;
    let mut star_text = 0usize;
    while text_index < text.len() {
        let matched = match pattern.get(pattern_index) {
            Some(b'*') => {
                star = Some(pattern_index);
                star_text = text_index;
                pattern_index += 1;
                continue;
            }
            Some(b'?') => true,
            Some(byte) => *byte == text[text_index],
            None => false,
        };
        if matched {
            pattern_index += 1;
            text_index += 1;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }
    while pattern.get(pattern_index) == Some(&b'*') {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

/// Compiled mihomo `PROCESS-NAME-WILDCARD`/`PROCESS-PATH-WILDCARD` pattern.
///
/// The pattern is lowercased at configuration load and matching folds ASCII
/// case without allocating. `*` matches zero or more bytes and `?` exactly one
/// byte, following mihomo's wildcard component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessWildcard {
    pattern: Box<str>,
}

impl ProcessWildcard {
    fn new(pattern: &str, kind: &str) -> Result<Self, RuleParseError> {
        if pattern.is_empty() {
            return Err(RuleParseError::Invalid(format!("{kind} pattern is empty")));
        }
        if pattern.len() > MAX_PROCESS_PATTERN_BYTES {
            return Err(RuleParseError::Invalid(format!(
                "{kind} pattern exceeds {MAX_PROCESS_PATTERN_BYTES} bytes"
            )));
        }
        Ok(Self {
            pattern: pattern.to_ascii_lowercase().into_boxed_str(),
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn matches(&self, value: &str) -> bool {
        if value.len() > MAX_PROCESS_VALUE_BYTES {
            return false;
        }
        wildcard_match_ignore_ascii_case(self.pattern.as_bytes(), value.as_bytes())
    }
}

/// Case-folded wildcard match. The pattern is already lowercase.
fn wildcard_match_ignore_ascii_case(pattern: &[u8], text: &[u8]) -> bool {
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star: Option<usize> = None;
    let mut star_text = 0usize;
    while text_index < text.len() {
        let matched = match pattern.get(pattern_index) {
            Some(b'*') => {
                star = Some(pattern_index);
                star_text = text_index;
                pattern_index += 1;
                continue;
            }
            Some(b'?') => true,
            Some(byte) => *byte == text[text_index].to_ascii_lowercase(),
            None => false,
        };
        if matched {
            pattern_index += 1;
            text_index += 1;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }
    while pattern.get(pattern_index) == Some(&b'*') {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

/// Compiled mihomo `PROCESS-NAME-REGEX`/`PROCESS-PATH-REGEX` pattern.
///
/// mihomo compiles these expressions case-insensitively. The bounded Rust
/// regex engine replaces the reference's backtracking engine; unsupported
/// syntax fails configuration load instead of matching differently later.
#[derive(Debug, Clone)]
pub struct ProcessRegex {
    pattern: Box<str>,
    regex: regex::Regex,
}

impl PartialEq for ProcessRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for ProcessRegex {}

impl ProcessRegex {
    fn new(pattern: &str, kind: &str) -> Result<Self, RuleParseError> {
        if pattern.is_empty() {
            return Err(RuleParseError::Invalid(format!("{kind} pattern is empty")));
        }
        if pattern.len() > MAX_PROCESS_REGEX_BYTES {
            return Err(RuleParseError::InvalidRegex(format!(
                "{kind} pattern exceeds {MAX_PROCESS_REGEX_BYTES} bytes"
            )));
        }
        let regex = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(MAX_PROCESS_REGEX_COMPILED_BYTES)
            .build()
            .map_err(|error| RuleParseError::InvalidRegex(format!("{kind}: {error}")))?;
        Ok(Self {
            pattern: pattern.into(),
            regex,
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn matches(&self, value: &str) -> bool {
        value.len() <= MAX_PROCESS_VALUE_BYTES && self.regex.is_match(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ProviderPrefix {
    Exact,
    Plus,
    Sub,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderNode {
    literal: BTreeMap<Box<str>, u32>,
    wildcard: Option<u32>,
    terminal: bool,
    apex: bool,
    sub: bool,
    visits: u32,
    literal_max: u32,
}

impl Default for ProviderNode {
    fn default() -> Self {
        Self {
            literal: BTreeMap::new(),
            wildcard: None,
            terminal: false,
            apex: false,
            sub: false,
            visits: 1,
            literal_max: 0,
        }
    }
}

/// Indexed mihomo rule-provider patterns with whole-label `*` wildcards.
///
/// Labels are inserted right to left, so matching walks the hostname suffix
/// once. `*` consumes exactly one label, a `+` prefix permits zero or more
/// extra leading labels, and a `.` prefix requires at least one. Literal
/// children use a `BTreeMap` so distinct siblings insert and look up in
/// logarithmic time, and node growth, pattern count and match work are each
/// bounded by an explicit limit. Insert also maintains the tight visit bound
/// `V(node) = 1 + V(wildcard) + max(V(literal))`; a pattern whose admission
/// would push `V(root)` past the visit limit is rejected, so accepted tries
/// are traversed completely without a runtime step check. Matching normalizes
/// ASCII case once and performs no allocation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProviderTrie {
    nodes: Vec<ProviderNode>,
    patterns: usize,
}

impl ProviderTrie {
    fn insert(
        &mut self,
        pattern: &str,
        prefix: ProviderPrefix,
    ) -> Result<(), ProviderPatternError> {
        if self.terminal_already_set(pattern, prefix) {
            return Ok(());
        }
        if self.patterns >= MAX_PROVIDER_TRIE_PATTERNS {
            return Err(ProviderPatternError::CapacityExceeded);
        }
        if self.nodes.is_empty() {
            self.nodes.push(ProviderNode::default());
        }
        let added = u32::try_from(self.new_node_count(pattern)).unwrap_or(u32::MAX);
        if self.nodes[0].visits.saturating_add(added) > MAX_PROVIDER_MATCH_VISITS {
            return Err(ProviderPatternError::CapacityExceeded);
        }
        let mut path = [0u32; MAX_PROVIDER_HOST_LABELS];
        let mut path_len = 1usize;
        let mut node = 0u32;
        for label in pattern.rsplit('.') {
            node = if label == "*" {
                match self.nodes[node as usize].wildcard {
                    Some(child) => child,
                    None => {
                        let child = self.new_node()?;
                        self.nodes[node as usize].wildcard = Some(child);
                        child
                    }
                }
            } else {
                self.literal_child(node, label)?
            };
            path[path_len] = node;
            path_len += 1;
        }
        match prefix {
            ProviderPrefix::Exact => self.nodes[node as usize].terminal = true,
            ProviderPrefix::Plus => self.nodes[node as usize].apex = true,
            ProviderPrefix::Sub => self.nodes[node as usize].sub = true,
        }
        for position in (1..path_len).rev() {
            let parent = path[position - 1];
            let child = path[position];
            let child_visits = self.nodes[child as usize].visits;
            let wildcard = self.nodes[parent as usize].wildcard;
            let wildcard_visits = wildcard.map_or(0, |child| self.nodes[child as usize].visits);
            let parent = &mut self.nodes[parent as usize];
            if wildcard != Some(child) && child_visits > parent.literal_max {
                parent.literal_max = child_visits;
            }
            parent.visits = 1u32
                .saturating_add(wildcard_visits)
                .saturating_add(parent.literal_max);
        }
        self.patterns = self.patterns.saturating_add(1);
        Ok(())
    }

    fn terminal_already_set(&self, pattern: &str, prefix: ProviderPrefix) -> bool {
        if self.nodes.is_empty() {
            return false;
        }
        let mut node = 0u32;
        for label in pattern.rsplit('.') {
            let next = if label == "*" {
                self.nodes[node as usize].wildcard
            } else {
                self.nodes[node as usize]
                    .literal
                    .get(label.to_ascii_lowercase().as_str())
                    .copied()
            };
            let Some(next) = next else {
                return false;
            };
            node = next;
        }
        let node = &self.nodes[node as usize];
        match prefix {
            ProviderPrefix::Exact => node.terminal,
            ProviderPrefix::Plus => node.apex,
            ProviderPrefix::Sub => node.sub,
        }
    }

    fn new_node_count(&self, pattern: &str) -> usize {
        if self.nodes.is_empty() {
            return pattern.split('.').count();
        }
        let mut node = Some(0u32);
        let mut count = 0usize;
        for label in pattern.rsplit('.') {
            let Some(current) = node else {
                count += 1;
                continue;
            };
            let next = if label == "*" {
                self.nodes[current as usize].wildcard
            } else {
                self.nodes[current as usize]
                    .literal
                    .get(label.to_ascii_lowercase().as_str())
                    .copied()
            };
            if next.is_some() {
                node = next;
            } else {
                count += 1;
                node = None;
            }
        }
        count
    }

    fn new_node(&mut self) -> Result<u32, ProviderPatternError> {
        if self.nodes.len() >= MAX_PROVIDER_TRIE_NODES {
            return Err(ProviderPatternError::CapacityExceeded);
        }
        let node =
            u32::try_from(self.nodes.len()).map_err(|_| ProviderPatternError::CapacityExceeded)?;
        self.nodes.push(ProviderNode::default());
        Ok(node)
    }

    fn literal_child(&mut self, node: u32, label: &str) -> Result<u32, ProviderPatternError> {
        let key = label.to_ascii_lowercase();
        if let Some(child) = self.nodes[node as usize].literal.get(key.as_str()) {
            return Ok(*child);
        }
        let child = self.new_node()?;
        self.nodes[node as usize]
            .literal
            .insert(key.into_boxed_str(), child);
        Ok(child)
    }

    fn matches(&self, host: &str) -> bool {
        if self.nodes.is_empty() || !valid_provider_host(host) {
            return false;
        }
        let mut buffer = [0u8; MAX_HOSTNAME_BYTES];
        let normalized = if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
            buffer[..host.len()].copy_from_slice(host.as_bytes());
            buffer[..host.len()].make_ascii_lowercase();
            match std::str::from_utf8(&buffer[..host.len()]) {
                Ok(host) => host,
                Err(_) => return false,
            }
        } else {
            host
        };
        let mut starts = [0usize; MAX_PROVIDER_HOST_LABELS];
        let mut count = 1usize;
        starts[0] = 0;
        for (index, byte) in normalized.bytes().enumerate() {
            if byte == b'.' {
                if count == MAX_PROVIDER_HOST_LABELS {
                    return false;
                }
                starts[count] = index + 1;
                count += 1;
            }
        }
        self.match_at(0, normalized, &starts, count, count as isize - 1)
    }

    fn match_at(
        &self,
        node: u32,
        host: &str,
        starts: &[usize],
        count: usize,
        index: isize,
    ) -> bool {
        let current = &self.nodes[node as usize];
        if index < 0 {
            return current.terminal || current.apex;
        }
        if current.apex || current.sub {
            return true;
        }
        let start = starts[index as usize];
        let end = if index as usize + 1 < count {
            starts[index as usize + 1] - 1
        } else {
            host.len()
        };
        let label = &host[start..end];
        if label.is_empty() {
            return false;
        }
        if let Some(child) = current.wildcard
            && self.match_at(child, host, starts, count, index - 1)
        {
            return true;
        }
        let Some(child) = current.literal.get(label) else {
            return false;
        };
        self.match_at(*child, host, starts, count, index - 1)
    }
}

/// A compact domain matcher.
///
/// Exact and suffix values are sorted with an ASCII case-insensitive comparator
/// and searched with binary search. Suffix matching checks only label
/// boundaries, so `example.com` matches `www.example.com` but not
/// `notexample.com`. Keyword values use a linear scan. Mihomo rule-provider
/// patterns add a strict-subdomain index and a bounded label trie for
/// whole-label wildcards; an optional regex set handles rule regexes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainMatcher {
    exact: Vec<Box<str>>,
    suffix: Vec<Box<str>>,
    keyword: Vec<Box<str>>,
    provider_suffix: Vec<Box<str>>,
    provider_subdomain: Vec<Box<str>>,
    provider_trie: ProviderTrie,
    wildcards: Vec<WildcardMatcher>,
    wildcard_bytes: usize,
    regex: Option<DomainRegexSet>,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_exact(&mut self, value: impl Into<Box<str>>) {
        self.exact.push(value.into());
    }

    pub fn push_suffix(&mut self, value: impl Into<Box<str>>) {
        self.suffix.push(value.into());
    }

    pub fn push_keyword(&mut self, value: impl Into<Box<str>>) {
        self.keyword.push(value.into());
    }

    /// Add a classical `DOMAIN-WILDCARD` matcher. These match whole hostnames
    /// with `*` spanning label separators, unlike provider-domain wildcards.
    pub fn push_wildcard(&mut self, matcher: WildcardMatcher) -> Result<(), DomainWildcardError> {
        if self.wildcards.len() >= MAX_DOMAIN_WILDCARDS {
            return Err(DomainWildcardError::TooMany);
        }
        let bytes = self
            .wildcard_bytes
            .checked_add(matcher.pattern().len())
            .ok_or(DomainWildcardError::PatternsTooLarge)?;
        if bytes > MAX_DOMAIN_WILDCARD_SET_BYTES {
            return Err(DomainWildcardError::PatternsTooLarge);
        }
        self.wildcards.push(matcher);
        self.wildcard_bytes = bytes;
        Ok(())
    }

    /// Add one mihomo rule-provider domain pattern.
    ///
    /// Accepts exact names, `.suffix` (strict subdomains), `+.suffix` (apex and
    /// subdomains), and whole-label `*` wildcards at any position, each with an
    /// optional leading `+`/`.` prefix. A partial-label wildcard or unsupported
    /// character is rejected instead of being broadened. Literal-only shapes
    /// reuse the exact and suffix indexes; wildcard shapes use the bounded
    /// label trie. Call [`Self::build`] before matching.
    pub fn push_provider_pattern(&mut self, pattern: &str) -> Result<(), ProviderPatternError> {
        if pattern.is_empty() {
            return Err(ProviderPatternError::Empty);
        }
        if pattern.len() > MAX_HOSTNAME_BYTES {
            return Err(ProviderPatternError::TooLong);
        }
        let normalized;
        let pattern = if pattern.is_ascii() {
            pattern
        } else {
            normalized = xudao_common::domain::normalize_labels(pattern);
            if normalized.len() > MAX_HOSTNAME_BYTES {
                return Err(ProviderPatternError::TooLong);
            }
            normalized.as_str()
        };
        let (prefix, rest) = if let Some(rest) = pattern.strip_prefix("+.") {
            (ProviderPrefix::Plus, rest)
        } else if let Some(rest) = pattern.strip_prefix('.') {
            (ProviderPrefix::Sub, rest)
        } else {
            (ProviderPrefix::Exact, pattern)
        };
        if rest.is_empty() {
            return Err(ProviderPatternError::EmptyLabel);
        }
        let mut wildcards = 0u8;
        for label in rest.split('.') {
            if label.is_empty() {
                return Err(ProviderPatternError::EmptyLabel);
            }
            if label == "*" {
                wildcards = wildcards.saturating_add(1);
                if wildcards > MAX_PROVIDER_WILDCARD_LABELS {
                    return Err(ProviderPatternError::TooManyWildcards);
                }
                continue;
            }
            if label.contains('*') {
                return Err(ProviderPatternError::UnsupportedWildcardPosition);
            }
            if !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return Err(ProviderPatternError::InvalidCharacter);
            }
        }
        if wildcards == 0 {
            match prefix {
                ProviderPrefix::Exact => self.push_exact(rest),
                ProviderPrefix::Plus => self.provider_suffix.push(rest.into()),
                ProviderPrefix::Sub => self.provider_subdomain.push(rest.into()),
            }
        } else {
            self.provider_trie.insert(rest, prefix)?;
        }
        Ok(())
    }

    /// Sort and deduplicate the accumulated values.
    pub fn build(mut self) -> Self {
        for value in self.exact.iter_mut().chain(&mut self.suffix) {
            if !value.is_ascii() {
                *value = xudao_common::domain::normalize_labels(value).into_boxed_str();
            }
        }
        sort_domain_values(&mut self.exact);
        sort_domain_values(&mut self.suffix);
        sort_domain_values(&mut self.keyword);
        sort_domain_values(&mut self.provider_suffix);
        sort_domain_values(&mut self.provider_subdomain);
        self
    }

    /// Compile the group's regex entries together and sort its literal indexes.
    pub fn build_with_regexes<'a>(
        mut self,
        patterns: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, DomainRegexError> {
        let mut bounded = Vec::new();
        let mut total_bytes = 0;
        for (index, pattern) in patterns.into_iter().enumerate() {
            if index == MAX_DOMAIN_REGEXES {
                return Err(DomainRegexError::TooMany);
            }
            if pattern.len() > MAX_DOMAIN_REGEX_BYTES {
                return Err(DomainRegexError::PatternTooLarge { index: index + 1 });
            }
            total_bytes += pattern.len();
            if total_bytes > MAX_DOMAIN_REGEX_SET_BYTES {
                return Err(DomainRegexError::PatternsTooLarge);
            }
            bounded.push(pattern);
        }

        self.regex = if bounded.is_empty() {
            None
        } else {
            bounded.sort_unstable();
            bounded.dedup();
            let set = RegexSetBuilder::new(bounded)
                .size_limit(MAX_COMPILED_REGEX_BYTES)
                .dfa_size_limit(REGEX_DFA_CACHE_BYTES)
                .build()
                .map_err(|error| match error {
                    regex::Error::CompiledTooBig(_) => DomainRegexError::CompiledTooLarge,
                    _ => DomainRegexError::InvalidSyntax,
                })?;
            Some(DomainRegexSet(set))
        };
        Ok(self.build())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.exact.len()
            + self.suffix.len()
            + self.keyword.len()
            + self.provider_suffix.len()
            + self.provider_subdomain.len()
            + self.provider_trie.patterns
            + self.wildcards.len()
            + self.regex.as_ref().map_or(0, |set| set.0.len())
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.matches_exact(domain)
            || self.matches_suffix(domain)
            || self.matches_keyword(domain)
            || self.matches_provider_suffix(domain)
            || self.matches_provider_subdomain(domain)
            || self.provider_trie.matches(domain)
            || self.wildcards.iter().any(|matcher| matcher.matches(domain))
            || self.regex.as_ref().is_some_and(|set| set.matches(domain))
    }

    fn matches_exact(&self, domain: &str) -> bool {
        !self.exact.is_empty()
            && self
                .exact
                .binary_search_by(|probe| compare_ignore_ascii_case(probe, domain))
                .is_ok()
    }

    fn matches_suffix(&self, domain: &str) -> bool {
        if self.suffix.is_empty() {
            return false;
        }

        let mut start = 0;
        loop {
            let candidate = &domain[start..];
            if self
                .suffix
                .binary_search_by(|probe| compare_ignore_ascii_case(probe, candidate))
                .is_ok()
            {
                return true;
            }
            let Some(offset) = candidate.find('.') else {
                return false;
            };
            start += offset + 1;
        }
    }

    /// Match a `+.suffix` provider pattern: apex and descendants.
    fn matches_provider_suffix(&self, domain: &str) -> bool {
        if self.provider_suffix.is_empty() || !valid_provider_host(domain) {
            return false;
        }
        let mut start = 0;
        loop {
            let candidate = &domain[start..];
            if self
                .provider_suffix
                .binary_search_by(|probe| compare_ignore_ascii_case(probe, candidate))
                .is_ok()
            {
                return true;
            }
            let Some(offset) = candidate.find('.') else {
                return false;
            };
            start += offset + 1;
        }
    }

    /// Match a `.suffix` provider pattern: descendants only, never the apex.
    fn matches_provider_subdomain(&self, domain: &str) -> bool {
        if self.provider_subdomain.is_empty() || !valid_provider_host(domain) {
            return false;
        }
        let Some(first_dot) = domain.find('.') else {
            return false;
        };
        let mut start = first_dot + 1;
        loop {
            let candidate = &domain[start..];
            if self
                .provider_subdomain
                .binary_search_by(|probe| compare_ignore_ascii_case(probe, candidate))
                .is_ok()
            {
                return true;
            }
            let Some(offset) = candidate.find('.') else {
                return false;
            };
            start += offset + 1;
        }
    }

    fn matches_keyword(&self, domain: &str) -> bool {
        self.keyword
            .iter()
            .any(|keyword| contains_ignore_ascii_case(domain.as_bytes(), keyword.as_bytes()))
    }
}

const IP_LINEAR_SCAN_LIMIT: usize = 8;

/// A compact IP/CIDR matcher.
///
/// Prefixes are stored in insertion order. Sets of up to eight prefixes and
/// sets that may overlap, nest, duplicate, or arrive out of order use the
/// original linear scan. Larger sorted disjoint sets check the first prefix,
/// then binary-search the remaining prefixes by `network()`. Queries do not
/// allocate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpMatcher {
    networks: Vec<IpNet>,
    requires_scan: bool,
}

impl IpMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, value: IpNet) {
        if !self.requires_scan
            && self
                .networks
                .last()
                .is_some_and(|previous| value.network() <= previous.broadcast())
        {
            self.requires_scan = true;
        }
        self.networks.push(value);
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    pub fn len(&self) -> usize {
        self.networks.len()
    }

    /// The stored prefixes in insertion order.
    ///
    /// Read-only view for offline consumers such as the eBPF fast-path
    /// compiler. Matching behavior is unchanged.
    pub(crate) fn prefixes(&self) -> &[IpNet] {
        &self.networks
    }

    #[inline]
    pub fn contains(&self, address: IpAddr) -> bool {
        if self.requires_scan || self.networks.len() <= IP_LINEAR_SCAN_LIMIT {
            return self
                .networks
                .iter()
                .any(|network| network.contains(&address));
        }

        let Some((first, rest)) = self.networks.split_first() else {
            return false;
        };
        if first.contains(&address) {
            return true;
        }

        contains_sorted(rest, &address)
    }
}

fn contains_sorted(networks: &[IpNet], address: &IpAddr) -> bool {
    let end = networks.partition_point(|network| network.network() <= *address);
    end > 0 && networks[end - 1].contains(address)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetBehavior {
    Domain,
    IpCidr,
    /// An `ipcidr` provider referenced with `no-resolve`. The compiled IP
    /// matcher never requests destination DNS; the provider behavior itself is
    /// still `ipcidr`.
    IpCidrNoResolve,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSetMatcher {
    Domain(Arc<DomainMatcher>),
    Ip(Arc<IpMatcher>),
    /// A source-only set must never enter destination fast-path compilation.
    SrcIp(Arc<IpMatcher>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Domain {
        value: String,
        target: String,
    },
    DomainSuffix {
        value: String,
        target: String,
    },
    DomainKeyword {
        value: String,
        target: String,
    },
    DomainRegex {
        value: String,
        matcher: Arc<DomainMatcher>,
        target: String,
    },
    DomainWildcard {
        value: String,
        matcher: WildcardMatcher,
        target: String,
    },
    IpCidr {
        value: IpNet,
        target: String,
        no_resolve: bool,
    },
    RuleSet {
        name: String,
        behavior: RuleSetBehavior,
        matcher: RuleSetMatcher,
        target: String,
    },
    SrcIpCidr {
        value: IpNet,
        target: String,
    },
    IpSuffix {
        address: IpAddr,
        bits: u8,
        value: String,
        no_resolve: bool,
        target: String,
    },
    SrcIpSuffix {
        address: IpAddr,
        bits: u8,
        value: String,
        target: String,
    },
    DstPort {
        value: IntRanges<u16>,
        target: String,
    },
    SrcPort {
        value: IntRanges<u16>,
        target: String,
    },
    InPort {
        value: IntRanges<u16>,
        target: String,
    },
    InName {
        value: String,
        target: String,
    },
    InType {
        value: String,
        target: String,
    },
    InUser {
        value: InboundUsers,
        target: String,
    },
    Dscp {
        value: IntRanges<u8>,
        target: String,
    },
    SrcMac {
        value: [u8; 6],
        target: String,
    },
    Network {
        value: Network,
        target: String,
    },
    GeoIp {
        code: String,
        no_resolve: bool,
        target: String,
    },
    GeoIpSet {
        code: String,
        matcher: Arc<IpMatcher>,
        no_resolve: bool,
        target: String,
    },
    SrcGeoIp {
        code: String,
        target: String,
    },
    SrcGeoIpSet {
        code: String,
        matcher: Arc<IpMatcher>,
        target: String,
    },
    IpAsn {
        asn: u32,
        no_resolve: bool,
        target: String,
    },
    IpAsnSet {
        asn: u32,
        matcher: Arc<IpMatcher>,
        no_resolve: bool,
        target: String,
    },
    SrcIpAsn {
        asn: u32,
        target: String,
    },
    SrcIpAsnSet {
        asn: u32,
        matcher: Arc<IpMatcher>,
        target: String,
    },
    GeoSite {
        code: String,
        target: String,
    },
    GeoSiteSet {
        code: String,
        matcher: Arc<DomainMatcher>,
        target: String,
    },
    ProcessName {
        value: String,
        target: String,
    },
    ProcessPath {
        value: String,
        target: String,
    },
    ProcessNameWildcard {
        value: String,
        matcher: ProcessWildcard,
        target: String,
    },
    ProcessPathWildcard {
        value: String,
        matcher: ProcessWildcard,
        target: String,
    },
    ProcessNameRegex {
        value: String,
        matcher: Arc<ProcessRegex>,
        target: String,
    },
    ProcessPathRegex {
        value: String,
        matcher: Arc<ProcessRegex>,
        target: String,
    },
    Uid {
        value: IntRanges<u32>,
        target: String,
    },
    And {
        rules: Vec<Rule>,
        target: String,
    },
    Or {
        rules: Vec<Rule>,
        target: String,
    },
    Not {
        rules: Vec<Rule>,
        target: String,
    },
    Match {
        target: String,
    },
}

impl Rule {
    pub fn target(&self) -> &str {
        match self {
            Self::Domain { target, .. }
            | Self::DomainSuffix { target, .. }
            | Self::DomainKeyword { target, .. }
            | Self::DomainRegex { target, .. }
            | Self::DomainWildcard { target, .. }
            | Self::IpCidr { target, .. }
            | Self::RuleSet { target, .. }
            | Self::SrcIpCidr { target, .. }
            | Self::IpSuffix { target, .. }
            | Self::SrcIpSuffix { target, .. }
            | Self::DstPort { target, .. }
            | Self::SrcPort { target, .. }
            | Self::InPort { target, .. }
            | Self::InName { target, .. }
            | Self::InType { target, .. }
            | Self::InUser { target, .. }
            | Self::Dscp { target, .. }
            | Self::SrcMac { target, .. }
            | Self::Network { target, .. }
            | Self::GeoIp { target, .. }
            | Self::GeoIpSet { target, .. }
            | Self::SrcGeoIp { target, .. }
            | Self::SrcGeoIpSet { target, .. }
            | Self::IpAsn { target, .. }
            | Self::IpAsnSet { target, .. }
            | Self::SrcIpAsn { target, .. }
            | Self::SrcIpAsnSet { target, .. }
            | Self::GeoSite { target, .. }
            | Self::GeoSiteSet { target, .. }
            | Self::ProcessName { target, .. }
            | Self::ProcessPath { target, .. }
            | Self::ProcessNameWildcard { target, .. }
            | Self::ProcessPathWildcard { target, .. }
            | Self::ProcessNameRegex { target, .. }
            | Self::ProcessPathRegex { target, .. }
            | Self::Uid { target, .. }
            | Self::And { target, .. }
            | Self::Or { target, .. }
            | Self::Not { target, .. }
            | Self::Match { target } => target,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Domain { .. } => "Domain",
            Self::DomainSuffix { .. } => "DomainSuffix",
            Self::DomainKeyword { .. } => "DomainKeyword",
            Self::DomainRegex { .. } => "DomainRegex",
            Self::DomainWildcard { .. } => "DomainWildcard",
            Self::IpCidr { .. } => "IPCIDR",
            Self::RuleSet { .. } => "RuleSet",
            Self::SrcIpCidr { .. } => "SrcIPCIDR",
            Self::IpSuffix { .. } => "IPSuffix",
            Self::SrcIpSuffix { .. } => "SrcIPSuffix",
            Self::DstPort { .. } => "DstPort",
            Self::SrcPort { .. } => "SrcPort",
            Self::InPort { .. } => "InPort",
            Self::InName { .. } => "InName",
            Self::InType { .. } => "InType",
            Self::InUser { .. } => "InUser",
            Self::Dscp { .. } => "DSCP",
            Self::SrcMac { .. } => "SrcMac",
            Self::Network { .. } => "Network",
            Self::GeoIp { .. } | Self::GeoIpSet { .. } => "GeoIP",
            Self::SrcGeoIp { .. } | Self::SrcGeoIpSet { .. } => "SrcGeoIP",
            Self::IpAsn { .. } | Self::IpAsnSet { .. } => "IPASN",
            Self::SrcIpAsn { .. } | Self::SrcIpAsnSet { .. } => "SrcIPASN",
            Self::GeoSite { .. } | Self::GeoSiteSet { .. } => "GeoSite",
            Self::ProcessName { .. } => "ProcessName",
            Self::ProcessPath { .. } => "ProcessPath",
            Self::ProcessNameWildcard { .. } => "ProcessNameWildcard",
            Self::ProcessPathWildcard { .. } => "ProcessPathWildcard",
            Self::ProcessNameRegex { .. } => "ProcessNameRegex",
            Self::ProcessPathRegex { .. } => "ProcessPathRegex",
            Self::Uid { .. } => "Uid",
            Self::And { .. } => "And",
            Self::Or { .. } => "Or",
            Self::Not { .. } => "Not",
            Self::Match { .. } => "Match",
        }
    }

    pub fn payload(&self) -> String {
        match self {
            Self::Domain { value, .. }
            | Self::DomainSuffix { value, .. }
            | Self::DomainKeyword { value, .. }
            | Self::DomainRegex { value, .. }
            | Self::DomainWildcard { value, .. }
            | Self::InName { value, .. }
            | Self::InType { value, .. } => value.clone(),
            // Payloads also appear in connection descriptions and nested rules.
            Self::InUser { .. } => "<redacted>".to_owned(),
            Self::Dscp { value, .. } => value.text().to_owned(),
            Self::SrcMac {
                value: [a, b, c, d, e, f],
                ..
            } => format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"),
            Self::IpCidr { value, .. } | Self::SrcIpCidr { value, .. } => value.to_string(),
            Self::IpSuffix { value, .. } | Self::SrcIpSuffix { value, .. } => value.clone(),
            Self::RuleSet { name, .. } => name.clone(),
            Self::DstPort { value, .. }
            | Self::SrcPort { value, .. }
            | Self::InPort { value, .. } => value.text().to_string(),
            Self::Network { value, .. } => match value {
                Network::Tcp => "tcp".to_string(),
                Network::Udp => "udp".to_string(),
            },
            Self::GeoIp { code, .. }
            | Self::GeoIpSet { code, .. }
            | Self::SrcGeoIp { code, .. }
            | Self::SrcGeoIpSet { code, .. }
            | Self::GeoSite { code, .. }
            | Self::GeoSiteSet { code, .. } => code.clone(),
            Self::IpAsn { asn, .. }
            | Self::IpAsnSet { asn, .. }
            | Self::SrcIpAsn { asn, .. }
            | Self::SrcIpAsnSet { asn, .. } => asn.to_string(),
            Self::ProcessName { value, .. }
            | Self::ProcessPath { value, .. }
            | Self::ProcessNameWildcard { value, .. }
            | Self::ProcessPathWildcard { value, .. }
            | Self::ProcessNameRegex { value, .. }
            | Self::ProcessPathRegex { value, .. } => value.clone(),
            Self::Uid { value, .. } => value.text().to_string(),
            Self::And { rules, .. } | Self::Or { rules, .. } | Self::Not { rules, .. } => {
                join_conditions(rules)
            }
            Self::Match { .. } => String::new(),
        }
    }

    pub fn no_resolve(&self) -> bool {
        match self {
            Self::IpCidr { no_resolve, .. }
            | Self::IpSuffix { no_resolve, .. }
            | Self::GeoIp { no_resolve, .. }
            | Self::GeoIpSet { no_resolve, .. }
            | Self::IpAsn { no_resolve, .. }
            | Self::IpAsnSet { no_resolve, .. } => *no_resolve,
            Self::RuleSet {
                behavior: RuleSetBehavior::IpCidrNoResolve,
                ..
            } => true,
            _ => false,
        }
    }

    pub fn ip_suffix(
        value: &str,
        target: String,
        src: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleParseError> {
        let prefix = value
            .parse::<IpNet>()
            .map_err(|error| RuleParseError::InvalidCidr(format!("{value}: {error}")))?;
        // Keep the host bits. The length selects the low bits of the address.
        let address = prefix.addr();
        let bits = prefix.prefix_len();
        let value = value.to_owned();
        Ok(if src {
            Self::SrcIpSuffix {
                address,
                bits,
                value,
                target,
            }
        } else {
            Self::IpSuffix {
                address,
                bits,
                value,
                no_resolve,
                target,
            }
        })
    }

    /// Compile one process wildcard predicate at configuration load time.
    pub fn process_name_wildcard(
        value: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, RuleParseError> {
        let value = value.into();
        let matcher = ProcessWildcard::new(&value, "PROCESS-NAME-WILDCARD")?;
        Ok(Self::ProcessNameWildcard {
            value,
            matcher,
            target: target.into(),
        })
    }

    /// Compile one process path wildcard predicate at configuration load time.
    pub fn process_path_wildcard(
        value: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, RuleParseError> {
        let value = value.into();
        let matcher = ProcessWildcard::new(&value, "PROCESS-PATH-WILDCARD")?;
        Ok(Self::ProcessPathWildcard {
            value,
            matcher,
            target: target.into(),
        })
    }

    /// Compile one process name regular expression at configuration load time.
    pub fn process_name_regex(
        value: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, RuleParseError> {
        let value = value.into();
        let matcher = Arc::new(ProcessRegex::new(&value, "PROCESS-NAME-REGEX")?);
        Ok(Self::ProcessNameRegex {
            value,
            matcher,
            target: target.into(),
        })
    }

    /// Compile one process path regular expression at configuration load time.
    pub fn process_path_regex(
        value: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, RuleParseError> {
        let value = value.into();
        let matcher = Arc::new(ProcessRegex::new(&value, "PROCESS-PATH-REGEX")?);
        Ok(Self::ProcessPathRegex {
            value,
            matcher,
            target: target.into(),
        })
    }

    /// Compile one bounded `DOMAIN-REGEX` predicate at configuration load time.
    ///
    /// The pattern uses the same limits, hostname normalization, and compiled
    /// representation as GeoSite regex entries. Logical conditions pass an
    /// empty target; only the enclosing logical rule carries a target.
    pub fn domain_regex(
        value: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, RuleParseError> {
        let value = value.into();
        if value.is_empty() {
            return Err(RuleParseError::Invalid(
                "DOMAIN-REGEX pattern is empty".to_string(),
            ));
        }
        let matcher = DomainMatcher::new()
            .build_with_regexes([value.as_str()])
            .map_err(|error| RuleParseError::InvalidRegex(error.to_string()))?;
        Ok(Self::DomainRegex {
            value,
            matcher: Arc::new(matcher),
            target: target.into(),
        })
    }

    pub fn parse_mihomo(input: &str) -> Result<Self, RuleParseError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleParseError::Empty);
        }

        let fields = split_fields(input)?;
        let kind = fields[0].to_ascii_uppercase();

        match kind.as_str() {
            "AND" | "OR" | "NOT" => {
                require_len(&fields, 3)?;
                let rules = parse_condition_list(fields[1], 0)?;
                if rules.is_empty() {
                    return Err(RuleParseError::Invalid(
                        "logical rule has no conditions".to_string(),
                    ));
                }
                if kind == "NOT" && rules.len() != 1 {
                    return Err(RuleParseError::Invalid(
                        "NOT rule requires exactly one condition".to_string(),
                    ));
                }
                let target = require_target(fields[2])?;
                Ok(match kind.as_str() {
                    "AND" => Self::And { rules, target },
                    "OR" => Self::Or { rules, target },
                    _ => Self::Not { rules, target },
                })
            }
            "MATCH" => {
                require_len(&fields, 2)?;
                Ok(Self::Match {
                    target: require_target(fields[1])?,
                })
            }
            "DOMAIN" => {
                require_len(&fields, 3)?;
                Ok(Self::Domain {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-SUFFIX" => {
                require_len(&fields, 3)?;
                Ok(Self::DomainSuffix {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-KEYWORD" => {
                require_len(&fields, 3)?;
                Ok(Self::DomainKeyword {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-WILDCARD" => {
                require_len(&fields, 3)?;
                let value = require_value(fields[1])?;
                Ok(Self::DomainWildcard {
                    matcher: WildcardMatcher::new(&value)?,
                    value,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-REGEX" => {
                let (value, index) = join_domain_regex(&fields)?;
                if index + 1 != fields.len() {
                    return Err(RuleParseError::Invalid(
                        "DOMAIN-REGEX expects a pattern and a target".to_string(),
                    ));
                }
                Self::domain_regex(value, require_target(fields[index])?)
            }
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "IP-ASN" | "SRC-IP-ASN"
            | "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP" | "SRC-GEOIP" | "IN-TYPE" | "IN-USER"
            | "DSCP" | "SRC-MAC" | "MAC-ADDRESS" | "SRC-MAC-ADDRESS" | "MAC" => {
                parse_predicate(&kind, &fields, false)
            }

            "DST-PORT" => {
                require_len(&fields, 3)?;
                Ok(Self::DstPort {
                    value: IntRanges::ports(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "SRC-PORT" => {
                require_len(&fields, 3)?;
                Ok(Self::SrcPort {
                    value: IntRanges::ports(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "IN-PORT" => {
                require_len(&fields, 3)?;
                Ok(Self::InPort {
                    value: IntRanges::ports(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "IN-NAME" => {
                require_len(&fields, 3)?;
                Ok(Self::InName {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "NETWORK" => {
                require_len(&fields, 3)?;
                let network = Network::parse(fields[1])
                    .ok_or_else(|| RuleParseError::InvalidNetwork(fields[1].to_string()))?;
                Ok(Self::Network {
                    value: network,
                    target: require_target(fields[2])?,
                })
            }
            "GEOSITE" => {
                require_len(&fields, 3)?;
                Ok(Self::GeoSite {
                    code: require_value(fields[1])?.to_ascii_uppercase(),
                    target: require_target(fields[2])?,
                })
            }
            "PROCESS-NAME" => {
                require_len(&fields, 3)?;
                Ok(Self::ProcessName {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "PROCESS-PATH" => {
                require_len(&fields, 3)?;
                Ok(Self::ProcessPath {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "PROCESS-NAME-WILDCARD" => {
                require_len(&fields, 3)?;
                Ok(Self::process_name_wildcard(
                    require_value(fields[1])?,
                    require_target(fields[2])?,
                )?)
            }
            "PROCESS-PATH-WILDCARD" => {
                require_len(&fields, 3)?;
                Ok(Self::process_path_wildcard(
                    require_value(fields[1])?,
                    require_target(fields[2])?,
                )?)
            }
            "PROCESS-NAME-REGEX" => {
                require_len(&fields, 3)?;
                Ok(Self::process_name_regex(
                    require_value(fields[1])?,
                    require_target(fields[2])?,
                )?)
            }
            "PROCESS-PATH-REGEX" => {
                require_len(&fields, 3)?;
                Ok(Self::process_path_regex(
                    require_value(fields[1])?,
                    require_target(fields[2])?,
                )?)
            }
            "UID" => {
                require_len(&fields, 3)?;
                Ok(Self::Uid {
                    value: IntRanges::uids(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            other => Err(RuleParseError::UnsupportedType(other.to_string())),
        }
    }

    /// Collect the UID/process metadata this rule can consume.
    fn collect_metadata_requirements(&self, requirements: &mut MetadataRequirements) {
        match self {
            Self::Uid { .. } => requirements.uid = true,
            Self::ProcessName { .. }
            | Self::ProcessPath { .. }
            | Self::ProcessNameWildcard { .. }
            | Self::ProcessPathWildcard { .. }
            | Self::ProcessNameRegex { .. }
            | Self::ProcessPathRegex { .. } => requirements.process = true,
            Self::And { rules, .. } | Self::Or { rules, .. } | Self::Not { rules, .. } => {
                for rule in rules {
                    rule.collect_metadata_requirements(requirements);
                }
            }
            _ => {}
        }
    }

    pub fn matches(&self, flow: &Flow<'_>) -> bool {
        self.matches_with_process(flow, &mut || {})
    }

    /// Ordered evaluation used by lazy destination resolution and process
    /// demand. The caller passes a mutable effective flow: the immutable
    /// resolved memo is copied into it only when the first plain destination
    /// ASN predicate that needs it is reached, so following predicates and
    /// siblings see it while earlier conditions never do.
    fn eval(&self, flow: &mut Flow<'_>, context: EvalContext) -> Eval {
        match self {
            Self::IpCidr {
                value, no_resolve, ..
            } => ip_predicate(flow, context, *no_resolve, false, |address| {
                value.contains(&address)
            }),
            Self::IpSuffix {
                address,
                bits,
                no_resolve,
                ..
            } => ip_predicate(flow, context, *no_resolve, false, |ip| {
                suffix_matches(ip, *address, *bits)
            }),
            Self::IpAsn { .. } | Self::SrcIpAsn { .. } => Eval::Decided(false),
            Self::IpAsnSet {
                matcher,
                no_resolve,
                ..
            } => ip_predicate(flow, context, *no_resolve, true, |address| {
                matcher.contains(unmap_ip(address))
            }),
            Self::SrcIpAsnSet { matcher, .. } => Eval::Decided(
                flow.src_ip
                    .is_some_and(|address| matcher.contains(unmap_ip(address))),
            ),
            Self::GeoIpSet {
                matcher,
                no_resolve,
                ..
            } => ip_predicate(flow, context, *no_resolve, false, |address| {
                matcher.contains(address)
            }),
            Self::RuleSet {
                matcher: RuleSetMatcher::Ip(matcher),
                behavior,
                ..
            } => ip_predicate(
                flow,
                context,
                *behavior == RuleSetBehavior::IpCidrNoResolve,
                false,
                |address| provider_ip_contains(matcher, address),
            ),
            Self::ProcessName { value, .. } => {
                if !context.process_ready && flow.process_name.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(flow.process_name.is_some_and(|process| process == value))
            }
            Self::ProcessPath { value, .. } => {
                if !context.process_ready && flow.process_path.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(flow.process_path.is_some_and(|path| path == value))
            }
            Self::ProcessNameWildcard { matcher, .. } => {
                if !context.process_ready && flow.process_name.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(
                    flow.process_name
                        .is_some_and(|process| matcher.matches(process)),
                )
            }
            Self::ProcessPathWildcard { matcher, .. } => {
                if !context.process_ready && flow.process_path.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(flow.process_path.is_some_and(|path| matcher.matches(path)))
            }
            Self::ProcessNameRegex { matcher, .. } => {
                if !context.process_ready && flow.process_name.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(
                    flow.process_name
                        .is_some_and(|process| matcher.matches(process)),
                )
            }
            Self::ProcessPathRegex { matcher, .. } => {
                if !context.process_ready && flow.process_path.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(flow.process_path.is_some_and(|path| matcher.matches(path)))
            }
            Self::Uid { value, .. } => {
                if !context.process_ready && flow.uid.is_none() {
                    return Eval::NeedsProcess;
                }
                Eval::Decided(flow.uid.is_some_and(|uid| value.contains(uid)))
            }
            Self::And { rules, .. } => {
                let mut unknown = false;
                for rule in rules {
                    match rule.eval(flow, context) {
                        Eval::Decided(false) => return Eval::Decided(false),
                        Eval::Decided(true) => {}
                        Eval::Unknown => unknown = true,
                        demand => return demand,
                    }
                }
                if unknown {
                    Eval::Unknown
                } else {
                    Eval::Decided(true)
                }
            }
            Self::Or { rules, .. } => {
                let mut unknown = false;
                for rule in rules {
                    match rule.eval(flow, context) {
                        Eval::Decided(true) => return Eval::Decided(true),
                        Eval::Decided(false) => {}
                        Eval::Unknown => unknown = true,
                        demand => return demand,
                    }
                }
                if unknown {
                    Eval::Unknown
                } else {
                    Eval::Decided(false)
                }
            }
            Self::Not { rules, .. } => match rules.as_slice() {
                [rule] => match rule.eval(flow, context) {
                    Eval::Decided(value) => Eval::Decided(!value),
                    Eval::Unknown => Eval::Unknown,
                    demand => demand,
                },
                _ => Eval::Decided(false),
            },
            other => Eval::Decided(other.matches(flow)),
        }
    }

    fn matches_with_process(&self, flow: &Flow<'_>, find_process: &mut impl FnMut()) -> bool {
        match self {
            Self::Domain { value, .. } => flow
                .domain
                .is_some_and(|domain| domain.as_bytes().eq_ignore_ascii_case(value.as_bytes())),
            Self::DomainSuffix { value, .. } => flow
                .domain
                .is_some_and(|domain| domain_suffix_matches(domain, value)),
            Self::DomainKeyword { value, .. } => flow.domain.is_some_and(|domain| {
                contains_ignore_ascii_case(domain.as_bytes(), value.as_bytes())
            }),
            Self::DomainRegex { matcher, .. } => {
                flow.domain.is_some_and(|domain| matcher.matches(domain))
            }
            Self::DomainWildcard { matcher, .. } => {
                flow.domain.is_some_and(|domain| matcher.matches(domain))
            }
            Self::IpCidr { value, .. } => {
                flow.dst_ip.is_some_and(|address| value.contains(&address))
            }
            Self::RuleSet { matcher, .. } => match matcher {
                RuleSetMatcher::Domain(matcher) => {
                    flow.domain.is_some_and(|domain| matcher.matches(domain))
                }
                RuleSetMatcher::Ip(matcher) => flow
                    .dst_ip
                    .is_some_and(|address| provider_ip_contains(matcher, address)),
                RuleSetMatcher::SrcIp(matcher) => flow
                    .src_ip
                    .is_some_and(|ip| provider_ip_contains(matcher, ip)),
            },
            Self::IpSuffix { address, bits, .. } => flow
                .dst_ip
                .is_some_and(|ip| suffix_matches(ip, *address, *bits)),
            Self::SrcIpSuffix { address, bits, .. } => flow
                .src_ip
                .is_some_and(|ip| suffix_matches(ip, *address, *bits)),
            Self::SrcIpCidr { value, .. } => {
                flow.src_ip.is_some_and(|address| value.contains(&address))
            }
            Self::DstPort { value, .. } => value.contains(flow.dst_port),
            Self::SrcPort { value, .. } => value.contains(flow.src_port),
            Self::InPort { value, .. } => value.contains(flow.inbound_port),
            Self::InName { value, .. } => flow
                .inbound
                .is_some_and(|name| name.eq_ignore_ascii_case(value)),
            Self::InType { value, .. } => flow.ingress.inbound_type.is_some_and(|kind| {
                value.split('/').any(|item| {
                    let item = item.trim();
                    item.eq_ignore_ascii_case(kind)
                        || (item == "SOCKS"
                            && (kind.eq_ignore_ascii_case("SOCKS4")
                                || kind.eq_ignore_ascii_case("SOCKS5")))
                })
            }),
            Self::InUser { value, .. } => flow
                .ingress
                .in_user
                .is_some_and(|user| value.0.split('/').any(|item| item.trim() == user)),
            Self::Dscp { value, .. } => flow.ingress.dscp.is_some_and(|code| value.contains(code)),
            Self::SrcMac { value, .. } => flow.ingress.mac == Some(*value),
            Self::Network { value, .. } => flow.network == *value,
            Self::GeoIp { .. }
            | Self::SrcGeoIp { .. }
            | Self::GeoSite { .. }
            | Self::IpAsn { .. }
            | Self::SrcIpAsn { .. } => false,
            Self::GeoIpSet { matcher, .. } => {
                flow.dst_ip.is_some_and(|address| matcher.contains(address))
            }
            Self::SrcGeoIpSet { matcher, .. } => flow.src_ip.is_some_and(|ip| matcher.contains(ip)),
            Self::IpAsnSet { matcher, .. } => flow
                .dst_ip
                .is_some_and(|address| matcher.contains(unmap_ip(address))),
            Self::SrcIpAsnSet { matcher, .. } => flow
                .src_ip
                .is_some_and(|address| matcher.contains(unmap_ip(address))),
            Self::GeoSiteSet { matcher, .. } => {
                flow.domain.is_some_and(|domain| matcher.matches(domain))
            }
            Self::ProcessName { value, .. } => {
                find_process();
                flow.process_name.is_some_and(|process| process == value)
            }
            Self::ProcessPath { value, .. } => {
                find_process();
                flow.process_path.is_some_and(|path| path == value)
            }
            Self::ProcessNameWildcard { matcher, .. } => {
                find_process();
                flow.process_name
                    .is_some_and(|process| matcher.matches(process))
            }
            Self::ProcessPathWildcard { matcher, .. } => {
                find_process();
                flow.process_path.is_some_and(|path| matcher.matches(path))
            }
            Self::ProcessNameRegex { matcher, .. } => {
                find_process();
                flow.process_name
                    .is_some_and(|process| matcher.matches(process))
            }
            Self::ProcessPathRegex { matcher, .. } => {
                find_process();
                flow.process_path.is_some_and(|path| matcher.matches(path))
            }
            Self::Uid { value, .. } => {
                find_process();
                flow.uid.is_some_and(|uid| value.contains(uid))
            }
            Self::And { rules, .. } => {
                !rules.is_empty()
                    && rules
                        .iter()
                        .all(|rule| rule.matches_with_process(flow, find_process))
            }
            Self::Or { rules, .. } => rules
                .iter()
                .any(|rule| rule.matches_with_process(flow, find_process)),
            Self::Not { rules, .. } => match rules.as_slice() {
                [rule] => !rule.matches_with_process(flow, find_process),
                _ => false,
            },
            Self::Match { .. } => true,
        }
    }
}

#[derive(Clone, Copy)]
struct EvalContext {
    allow_ip: bool,
    memo: Option<IpAddr>,
    ip_failed: bool,
    process_ready: bool,
}

/// Decide one destination-IP predicate in ordered evaluation.
///
/// A destination address decides the predicate directly. Without one,
/// `no_resolve` misses immediately; otherwise a resolved memo is copied into
/// the effective flow and only the first reached predicate requests one lookup.
/// After that attempt, a reached `IP-ASN` demand stays fail-closed, an ordinary
/// predicate is decided false, and an intentionally suppressed lookup stays
/// unknown for every predicate.
/// `fail_closed` marks an `IP-ASN` condition, whose failed lookup stops routing.
fn ip_predicate(
    flow: &mut Flow<'_>,
    context: EvalContext,
    no_resolve: bool,
    fail_closed: bool,
    mut decide: impl FnMut(IpAddr) -> bool,
) -> Eval {
    match flow.dst_ip {
        Some(address) => Eval::Decided(decide(address)),
        None if no_resolve => Eval::Decided(false),
        None => match context.memo {
            Some(address) => {
                flow.dst_ip = Some(address);
                Eval::Decided(decide(address))
            }
            None if context.allow_ip => Eval::NeedsIp(fail_closed),
            // Nothing can be looked up again. A reached IP-ASN demand keeps its
            // fail-closed outcome; an ordinary predicate is decided false from
            // the failed attempt; a suppressed rewrite lookup is unknown so a
            // negated condition cannot become true without evidence.
            None if context.ip_failed && fail_closed => Eval::NeedsIp(true),
            None if context.ip_failed => Eval::Decided(false),
            None => Eval::Unknown,
        },
    }
}

#[derive(Clone, Copy)]
enum Eval {
    Decided(bool),
    NeedsIp(bool),
    NeedsProcess,
    Unknown,
}

/// Mutable match state kept by the engine for one flow. The resolved address
/// memo is immutable during a pass and copied into a fresh effective flow only
/// when a requiring predicate is reached.
#[derive(Clone, Copy, Default)]
pub struct OrderedMatch {
    pub start: usize,
    pub memo: Option<IpAddr>,
    pub allow_ip: bool,
    /// The one destination lookup already completed without an address. An
    /// ordinary predicate is decided false from it; a reached `IP-ASN` demand
    /// stays fail-closed.
    pub ip_failed: bool,
    pub process_ready: bool,
}

/// Progress of the ordered lazy matcher.
pub enum RouteStep<'a> {
    Matched(&'a Rule),
    /// The reached destination predicate needs one lookup. `fail_closed` is
    /// true for an `IP-ASN` condition, whose failed lookup stops routing; a
    /// plain destination predicate keeps mihomo's single-attempt miss instead.
    NeedsIp {
        index: usize,
        fail_closed: bool,
    },
    NeedsProcess {
        index: usize,
    },
    NoMatch,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetadataRequirements {
    /// At least one rule matches on the client UID.
    pub uid: bool,
    /// At least one rule matches on the process name or executable path.
    pub process: bool,
}

impl MetadataRequirements {
    pub fn is_empty(self) -> bool {
        !self.uid && !self.process
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Flow<'a> {
    pub ingress: IngressFacts<'a>,
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub src_ip: Option<IpAddr>,
    pub src_port: u16,
    pub inbound: Option<&'a str>,
    pub inbound_port: u16,
    pub network: Network,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub uid: Option<u32>,
}

fn suffix_matches(ip: IpAddr, address: IpAddr, bits: u8) -> bool {
    let equal_bits = match (ip, address) {
        (IpAddr::V4(ip), IpAddr::V4(pattern)) => {
            (ip.to_bits() ^ pattern.to_bits()).trailing_zeros()
        }
        (IpAddr::V6(ip), IpAddr::V6(pattern)) => {
            (ip.to_bits() ^ pattern.to_bits()).trailing_zeros()
        }
        _ => return false,
    };
    equal_bits >= u32::from(bits)
}

fn unmap_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// Rule-provider IP sets accept both an IPv4-mapped IPv6 destination and an
/// explicitly mapped IPv6 network. Native IP-CIDR rules keep their raw
/// comparison, and genuine IPv6 destinations are never unmapped.
fn provider_ip_contains(matcher: &IpMatcher, address: IpAddr) -> bool {
    if matcher.contains(address) {
        return true;
    }
    let unmapped = unmap_ip(address);
    unmapped != address && matcher.contains(unmapped)
}

fn parse_condition_list(input: &str, depth: usize) -> Result<Vec<Rule>, RuleParseError> {
    if depth >= MAX_LOGICAL_DEPTH {
        return Err(RuleParseError::Invalid(format!(
            "logical rule nesting exceeds {MAX_LOGICAL_DEPTH} levels"
        )));
    }
    let text = input.trim();
    if !text.starts_with('(') || !text.ends_with(')') {
        return Err(RuleParseError::Invalid(
            "logical rule conditions must be parenthesized".to_string(),
        ));
    }
    if text.len() < 2 {
        return Err(RuleParseError::Invalid(
            "logical rule conditions are empty".to_string(),
        ));
    }
    parse_condition_groups(strip_condition_wrapper(text), depth)
}

/// Strip one enclosing pair only when it wraps the whole condition list.
///
/// A flat nested list such as `(DOMAIN,a),(DOMAIN,b)` has no single wrapper,
/// so it is returned unchanged for the group scanner.
fn strip_condition_wrapper(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                let Some(next) = depth.checked_sub(1) else {
                    return text;
                };
                depth = next;
                if depth == 0 {
                    return if index + 1 == bytes.len() {
                        &text[1..bytes.len() - 1]
                    } else {
                        text
                    };
                }
            }
            _ => {}
        }
    }
    text
}

fn parse_condition_groups(inner: &str, depth: usize) -> Result<Vec<Rule>, RuleParseError> {
    let mut rules = Vec::new();
    let mut level = 0usize;
    let mut start = None;
    for (index, ch) in inner.char_indices() {
        match ch {
            '(' => {
                if level == 0 {
                    start = Some(index);
                }
                level += 1;
            }
            ')' => {
                if level == 0 {
                    return Err(RuleParseError::Invalid(
                        "unbalanced ')' in logical rule".to_string(),
                    ));
                }
                level -= 1;
                if level == 0 {
                    let Some(start_index) = start.take() else {
                        return Err(RuleParseError::Invalid(
                            "malformed logical rule condition".to_string(),
                        ));
                    };
                    rules.push(parse_condition(&inner[start_index..=index], depth)?);
                }
            }
            ',' if level == 0 => {
                if start.is_some() {
                    return Err(RuleParseError::Invalid(
                        "unterminated logical rule condition".to_string(),
                    ));
                }
            }
            other if level == 0 && !other.is_whitespace() => {
                return Err(RuleParseError::Invalid(
                    "logical rules require parenthesized conditions".to_string(),
                ));
            }
            _ => {}
        }
    }

    if level != 0 || start.is_some() {
        return Err(RuleParseError::Invalid(
            "unbalanced parentheses in logical rule".to_string(),
        ));
    }
    if rules.is_empty() {
        return Err(RuleParseError::Invalid(
            "logical rule has no conditions".to_string(),
        ));
    }
    Ok(rules)
}

fn parse_condition(input: &str, depth: usize) -> Result<Rule, RuleParseError> {
    if depth >= MAX_LOGICAL_DEPTH {
        return Err(RuleParseError::Invalid(format!(
            "logical rule nesting exceeds {MAX_LOGICAL_DEPTH} levels"
        )));
    }
    let text = input.trim();
    if !text.starts_with('(') || !text.ends_with(')') {
        return Err(RuleParseError::Invalid(
            "logical rule condition must be parenthesized".to_string(),
        ));
    }
    if text.len() < 2 {
        return Err(RuleParseError::Invalid(
            "logical rule condition is empty".to_string(),
        ));
    }

    let fields = split_fields(&text[1..text.len() - 1])?;
    let kind = fields[0].to_ascii_uppercase();
    let target = String::new();

    match kind.as_str() {
        "AND" | "OR" | "NOT" => {
            let Some((_, payload)) = text[1..text.len() - 1].split_once(',') else {
                return Err(RuleParseError::Invalid(
                    "logical rule condition expects `TYPE,conditions`".to_string(),
                ));
            };
            let rules = parse_condition_list(payload.trim(), depth + 1)?;
            if kind == "NOT" && rules.len() != 1 {
                return Err(RuleParseError::Invalid(
                    "NOT rule requires exactly one condition".to_string(),
                ));
            }
            Ok(match kind.as_str() {
                "AND" => Rule::And { rules, target },
                "OR" => Rule::Or { rules, target },
                _ => Rule::Not { rules, target },
            })
        }
        "DOMAIN" => {
            require_len(&fields, 2)?;
            Ok(Rule::Domain {
                value: require_value(fields[1])?,
                target,
            })
        }
        "DOMAIN-SUFFIX" => {
            require_len(&fields, 2)?;
            Ok(Rule::DomainSuffix {
                value: require_value(fields[1])?,
                target,
            })
        }
        "DOMAIN-KEYWORD" => {
            require_len(&fields, 2)?;
            Ok(Rule::DomainKeyword {
                value: require_value(fields[1])?,
                target,
            })
        }
        "DOMAIN-WILDCARD" => {
            require_len(&fields, 2)?;
            let value = require_value(fields[1])?;
            Ok(Rule::DomainWildcard {
                matcher: WildcardMatcher::new(&value)?,
                value,
                target,
            })
        }
        "DOMAIN-REGEX" => {
            let (value, index) = join_domain_regex(&fields)?;
            if index != fields.len() {
                return Err(RuleParseError::Invalid(
                    "DOMAIN-REGEX condition expects a pattern".to_string(),
                ));
            }
            Rule::domain_regex(value, target)
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "IP-ASN" | "SRC-IP-ASN"
        | "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP" | "SRC-GEOIP" | "IN-TYPE" | "IN-USER"
        | "DSCP" | "SRC-MAC" | "MAC-ADDRESS" | "SRC-MAC-ADDRESS" | "MAC" => {
            parse_predicate(&kind, &fields, true)
        }

        "DST-PORT" => {
            require_len(&fields, 2)?;
            Ok(Rule::DstPort {
                value: IntRanges::ports(fields[1])?,
                target,
            })
        }
        "SRC-PORT" => {
            require_len(&fields, 2)?;
            Ok(Rule::SrcPort {
                value: IntRanges::ports(fields[1])?,
                target,
            })
        }
        "IN-PORT" => {
            require_len(&fields, 2)?;
            Ok(Rule::InPort {
                value: IntRanges::ports(fields[1])?,
                target,
            })
        }
        "IN-NAME" => {
            require_len(&fields, 2)?;
            Ok(Rule::InName {
                value: require_value(fields[1])?,
                target,
            })
        }
        "NETWORK" => {
            require_len(&fields, 2)?;
            let network = Network::parse(fields[1])
                .ok_or_else(|| RuleParseError::InvalidNetwork(fields[1].to_string()))?;
            Ok(Rule::Network {
                value: network,
                target,
            })
        }
        "GEOSITE" => {
            require_len(&fields, 2)?;
            Ok(Rule::GeoSite {
                code: require_value(fields[1])?.to_ascii_uppercase(),
                target,
            })
        }
        "PROCESS-NAME" => {
            require_len(&fields, 2)?;
            Ok(Rule::ProcessName {
                value: require_value(fields[1])?,
                target,
            })
        }
        "PROCESS-PATH" => {
            require_len(&fields, 2)?;
            Ok(Rule::ProcessPath {
                value: require_value(fields[1])?,
                target,
            })
        }
        "PROCESS-NAME-WILDCARD" => {
            require_len(&fields, 2)?;
            Rule::process_name_wildcard(require_value(fields[1])?, target)
        }
        "PROCESS-PATH-WILDCARD" => {
            require_len(&fields, 2)?;
            Rule::process_path_wildcard(require_value(fields[1])?, target)
        }
        "PROCESS-NAME-REGEX" => {
            require_len(&fields, 2)?;
            Rule::process_name_regex(require_value(fields[1])?, target)
        }
        "PROCESS-PATH-REGEX" => {
            require_len(&fields, 2)?;
            Rule::process_path_regex(require_value(fields[1])?, target)
        }
        "UID" => {
            require_len(&fields, 2)?;
            Ok(Rule::Uid {
                value: IntRanges::uids(fields[1])?,
                target,
            })
        }
        "MATCH" => Err(RuleParseError::Invalid(
            "MATCH is not allowed inside logical rules".to_string(),
        )),
        other => Err(RuleParseError::UnsupportedType(other.to_string())),
    }
}

fn parse_predicate(kind: &str, fields: &[&str], condition: bool) -> Result<Rule, RuleParseError> {
    let required = if condition { 2 } else { 3 };
    let options = fields.get(required..).ok_or_else(|| {
        RuleParseError::Invalid(format!("{kind} expects at least {required} fields"))
    })?;
    let value = fields[1];
    let target = if condition {
        String::new()
    } else {
        require_target(fields[2])?
    };
    let mut src = kind.starts_with("SRC-");
    let mut no_resolve = false;
    if !matches!(
        kind,
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "IP-ASN" | "GEOIP"
    ) {
        require_len(fields, required)?;
    }
    for option in options {
        if !src && option.eq_ignore_ascii_case("src") {
            src = true;
        } else if !no_resolve && option.eq_ignore_ascii_case("no-resolve") {
            no_resolve = true;
        } else {
            return Err(RuleParseError::Invalid(format!(
                "unexpected {kind} option: {option}"
            )));
        }
    }
    match kind {
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" => {
            let value = value
                .parse::<IpNet>()
                .map_err(|error| RuleParseError::InvalidCidr(format!("{value}: {error}")))?;
            Ok(if src {
                Rule::SrcIpCidr { value, target }
            } else {
                Rule::IpCidr {
                    value,
                    no_resolve,
                    target,
                }
            })
        }
        "IP-ASN" | "SRC-IP-ASN" => {
            let asn = value.parse::<u32>().map_err(|_| {
                RuleParseError::Invalid(format!("{kind} requires a numeric AS number"))
            })?;
            Ok(if src {
                Rule::SrcIpAsn { asn, target }
            } else {
                Rule::IpAsn {
                    asn,
                    no_resolve,
                    target,
                }
            })
        }
        "GEOIP" | "SRC-GEOIP" => {
            let code = require_value(value)?.to_ascii_uppercase();
            Ok(if src {
                Rule::SrcGeoIp { code, target }
            } else {
                Rule::GeoIp {
                    code,
                    no_resolve,
                    target,
                }
            })
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => Rule::ip_suffix(value, target, src, no_resolve),
        "IN-TYPE" => Rule::in_type(value, target),
        "IN-USER" => Rule::in_user(value, target),
        "DSCP" => Rule::dscp(value, target),
        "MAC" | "MAC-ADDRESS" | "SRC-MAC-ADDRESS" | "SRC-MAC" => Rule::src_mac(value, target),
        other => Err(RuleParseError::UnsupportedType(other.to_string())),
    }
}

fn split_fields(input: &str) -> Result<Vec<&str>, RuleParseError> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(RuleParseError::Invalid(
                        "unbalanced ')' in rule".to_string(),
                    ));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                fields.push(input[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(RuleParseError::Invalid(
            "unbalanced '(' in rule".to_string(),
        ));
    }
    fields.push(input[start..].trim());
    Ok(fields)
}

/// Rejoin `DOMAIN-REGEX` fragments whose comma `split_fields` kept separate
/// inside a regex repeat such as `{1,3}`.
///
/// Only the fragments directly before and after each comma are inspected, so
/// the pass is linear in the rule text. The caller checks that the remaining
/// fields match its form: one target at the top level, none in a logical
/// condition.
fn join_domain_regex(fields: &[&str]) -> Result<(String, usize), RuleParseError> {
    if fields.len() < 2 || fields[1].is_empty() {
        return Err(RuleParseError::Invalid(
            "DOMAIN-REGEX pattern is empty".to_string(),
        ));
    }

    let mut pattern = fields[1].to_string();
    let mut index = 2;
    while index < fields.len() && repeat_comma(fields[index - 1], fields[index]) {
        pattern.push(',');
        pattern.push_str(fields[index]);
        index += 1;
    }

    Ok((pattern, index))
}

/// True when a comma between two fragments sits inside a `{m,n}` repeat, such
/// as between `^a{1` and `3}$`. Invalid repeats still reach the regex compiler.
fn repeat_comma(left: &str, right: &str) -> bool {
    let Some(open) = left.rfind('{') else {
        return false;
    };
    let min = &left[open + 1..];
    if min.is_empty() || !min.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Some(close) = right.find('}') else {
        return false;
    };
    right[..close].bytes().all(|byte| byte.is_ascii_digit())
}

fn join_conditions(rules: &[Rule]) -> String {
    rules
        .iter()
        .map(condition_repr)
        .collect::<Vec<_>>()
        .join(",")
}

fn condition_repr(rule: &Rule) -> String {
    match rule {
        Rule::And { rules, .. } => format!("(AND,({}))", join_conditions(rules)),
        Rule::Or { rules, .. } => format!("(OR,({}))", join_conditions(rules)),
        Rule::Not { rules, .. } => format!("(NOT,({}))", join_conditions(rules)),
        Rule::Match { .. } => "(MATCH)".to_string(),
        other => format!("({},{})", other.kind(), other.payload()),
    }
}

#[derive(Debug, Clone, Default)]
pub struct Engine {
    rules: Vec<Rule>,
    needs_lazy_ip: bool,
}

fn rule_needs_lazy_ip(rule: &Rule) -> bool {
    match rule {
        Rule::IpCidr { no_resolve, .. }
        | Rule::IpSuffix { no_resolve, .. }
        | Rule::GeoIpSet { no_resolve, .. }
        | Rule::IpAsn { no_resolve, .. }
        | Rule::IpAsnSet { no_resolve, .. } => !*no_resolve,
        Rule::RuleSet {
            behavior: RuleSetBehavior::IpCidr,
            matcher: RuleSetMatcher::Ip(_),
            ..
        } => true,
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            rules.iter().any(rule_needs_lazy_ip)
        }
        _ => false,
    }
}

// Normalize once when compiling the rules, never on a connection lookup.
fn normalize_rule_domains(rules: &mut [Rule]) {
    for rule in rules {
        match rule {
            Rule::Domain { value, .. } | Rule::DomainSuffix { value, .. } if !value.is_ascii() => {
                *value = xudao_common::domain::normalize_labels(value);
            }
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                normalize_rule_domains(rules);
            }
            _ => {}
        }
    }
}

impl Engine {
    pub fn new(mut rules: Vec<Rule>) -> Self {
        normalize_rule_domains(&mut rules);
        let needs_lazy_ip = rules.iter().any(rule_needs_lazy_ip);
        Self {
            rules,
            needs_lazy_ip,
        }
    }

    /// True when the profile contains a plain destination IP-ASN predicate.
    /// Profiles without one keep the unchanged forwarding matcher.
    pub fn needs_lazy_ip(&self) -> bool {
        self.needs_lazy_ip
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn route(&self, flow: &Flow<'_>) -> Option<&str> {
        self.route_with_rule(flow).map(|(target, _)| target)
    }

    /// Return the target of the first matching rule together with the rule.
    pub fn route_with_rule(&self, flow: &Flow<'_>) -> Option<(&str, &Rule)> {
        self.route_with_rule_filtered(flow, |_| true).0
    }

    /// First matching rule whose target is accepted by `accept`.
    ///
    /// A matched target rejected by the predicate is skipped and evaluation
    /// continues in source order. The bool reports whether any matched target
    /// was skipped, so a caller can distinguish exhaustion with skips from a
    /// clean no-match. The default [`Self::route_with_rule`] accepts everything.
    pub fn route_with_rule_filtered(
        &self,
        flow: &Flow<'_>,
        mut accept: impl FnMut(&str) -> bool,
    ) -> (Option<(&str, &Rule)>, bool) {
        let mut skipped = false;
        for rule in &self.rules {
            if !rule.matches(flow) {
                continue;
            }
            if accept(rule.target()) {
                return (Some((rule.target(), rule)), skipped);
            }
            skipped = true;
        }
        (None, skipped)
    }

    /// Single ordered evaluator shared by strict-deferred and ordinary flows.
    ///
    /// A fresh effective flow is copied at the start of each pass. The memo is
    /// applied only when the first plain ASN predicate that requires it is
    /// actually reached, so earlier conditions and siblings never see it
    /// retroactively and process demand happens only at a reached predicate.
    pub fn route_ordered(&self, flow: &Flow<'_>, state: &OrderedMatch) -> RouteStep<'_> {
        self.route_ordered_filtered(flow, state, |_| true).0
    }

    /// Ordered evaluation that skips matched targets rejected by `accept`.
    ///
    /// Demand and short-circuit order are identical to [`Self::route_ordered`];
    /// the predicate is consulted only after a rule has actually matched. The
    /// bool reports whether any matched target was skipped during this pass.
    pub fn route_ordered_filtered(
        &self,
        flow: &Flow<'_>,
        state: &OrderedMatch,
        mut accept: impl FnMut(&str) -> bool,
    ) -> (RouteStep<'_>, bool) {
        let context = EvalContext {
            allow_ip: state.allow_ip,
            memo: state.memo,
            ip_failed: state.ip_failed,
            process_ready: state.process_ready,
        };
        let mut effective = *flow;
        let mut skipped = false;
        for (index, rule) in self.rules.iter().enumerate().skip(state.start) {
            match rule.eval(&mut effective, context) {
                Eval::Decided(true) => {
                    if accept(rule.target()) {
                        return (RouteStep::Matched(rule), skipped);
                    }
                    skipped = true;
                }
                Eval::Decided(false) | Eval::Unknown => {}
                Eval::NeedsIp(fail_closed) => {
                    return (RouteStep::NeedsIp { index, fail_closed }, skipped);
                }
                Eval::NeedsProcess => return (RouteStep::NeedsProcess { index }, skipped),
            }
        }
        (RouteStep::NoMatch, skipped)
    }

    /// First match, or the suffix to resume once the first evaluated process condition has data.
    pub fn match_until_process(
        &self,
        flow: &Flow<'_>,
    ) -> std::ops::ControlFlow<&[Rule], Option<&Rule>> {
        self.match_until_process_filtered(flow, |_| true).0
    }

    /// Like [`Self::match_until_process`], skipping matched targets rejected by
    /// `accept`. A process demand still stops before the predicate is consulted,
    /// preserving demand order; the bool reports skipped matches.
    pub fn match_until_process_filtered(
        &self,
        flow: &Flow<'_>,
        mut accept: impl FnMut(&str) -> bool,
    ) -> (std::ops::ControlFlow<&[Rule], Option<&Rule>>, bool) {
        let mut skipped = false;
        for (index, rule) in self.rules.iter().enumerate() {
            let mut requested = false;
            let matched = rule.matches_with_process(flow, &mut || requested = true);
            if requested {
                return (std::ops::ControlFlow::Break(&self.rules[index..]), skipped);
            }
            if matched {
                if accept(rule.target()) {
                    return (std::ops::ControlFlow::Continue(Some(rule)), skipped);
                }
                skipped = true;
            }
        }
        (std::ops::ControlFlow::Continue(None), skipped)
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Report the connection metadata consumed by the compiled rule set.
    ///
    /// Logical `AND`/`OR`/`NOT` rules are scanned recursively so `find-process`
    /// can skip netlink and `/proc` work when no rule can use the result.
    pub fn metadata_requirements(&self) -> MetadataRequirements {
        let mut requirements = MetadataRequirements::default();
        for rule in &self.rules {
            rule.collect_metadata_requirements(&mut requirements);
        }
        requirements
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuleParseError {
    #[error("empty rule")]
    Empty,
    #[error("unsupported rule type: {0}")]
    UnsupportedType(String),
    #[error("invalid rule: {0}")]
    Invalid(String),
    #[error("invalid destination port: {0}")]
    InvalidPort(String),
    #[error("invalid IP CIDR: {0}")]
    InvalidCidr(String),
    #[error("invalid network: {0}")]
    InvalidNetwork(String),
    #[error("invalid DOMAIN-REGEX: {0}")]
    InvalidRegex(String),
}

fn require_len(fields: &[&str], expected: usize) -> Result<(), RuleParseError> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(RuleParseError::Invalid(format!(
            "expected {expected} fields, found {}",
            fields.len()
        )))
    }
}

fn require_value(value: &str) -> Result<String, RuleParseError> {
    if value.is_empty() {
        Err(RuleParseError::Invalid("rule value is empty".to_string()))
    } else {
        Ok(value.to_string())
    }
}

fn require_target(value: &str) -> Result<String, RuleParseError> {
    if value.is_empty() {
        Err(RuleParseError::Invalid("rule target is empty".to_string()))
    } else {
        Ok(value.to_string())
    }
}

fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    let domain = domain.as_bytes();
    let suffix = suffix.as_bytes();

    if domain.len() == suffix.len() {
        return domain.eq_ignore_ascii_case(suffix);
    }

    if domain.len() > suffix.len() {
        let start = domain.len() - suffix.len();
        return domain[start - 1] == b'.' && domain[start..].eq_ignore_ascii_case(suffix);
    }

    false
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Reject malformed hostnames before provider matching.
///
/// Empty labels (`.example`, `a..example`, `example.`) must not match a `.`/
/// `+`/wildcard provider pattern. Ordinary exact, suffix, keyword, GeoSite and
/// regex matching keep their existing behavior.
fn valid_provider_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOSTNAME_BYTES
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
}

fn compare_ignore_ascii_case(left: &str, right: &str) -> Ordering {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let shared = left.len().min(right.len());
    for index in 0..shared {
        let ordering = left[index]
            .to_ascii_lowercase()
            .cmp(&right[index].to_ascii_lowercase());
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    left.len().cmp(&right.len())
}

fn sort_domain_values(values: &mut Vec<Box<str>>) {
    values.sort_unstable_by(|left, right| compare_ignore_ascii_case(left, right));
    values.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow<'a>(domain: Option<&'a str>, dst_ip: Option<IpAddr>, port: u16) -> Flow<'a> {
        Flow {
            ingress: Default::default(),
            domain,
            dst_ip,
            dst_port: port,
            src_ip: None,
            src_port: 0,
            inbound: None,
            inbound_port: 0,
            network: Network::Tcp,
            process_name: None,
            process_path: None,
            uid: None,
        }
    }

    #[test]
    fn suffix_matches_label_boundary() {
        assert!(domain_suffix_matches("www.example.com", "example.com"));
        assert!(domain_suffix_matches("EXAMPLE.COM", "example.com"));
        assert!(!domain_suffix_matches("notexample.com", "example.com"));
        assert!(!domain_suffix_matches("example.com.evil", "example.com"));
    }

    #[test]
    fn parses_and_routes_rules_in_order() {
        let rules = vec![
            Rule::parse_mihomo("DOMAIN-SUFFIX,example.com,proxy").expect("rule"),
            Rule::parse_mihomo("DST-PORT,443,secure").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(Some("www.example.com"), None, 80)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 443)),
            Some("secure")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 80)),
            Some("DIRECT")
        );
    }

    #[test]
    fn matches_ip_and_network() {
        let rules = vec![
            Rule::parse_mihomo("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").expect("rule"),
            Rule::parse_mihomo("NETWORK,udp,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(None, Some("10.1.2.3".parse().expect("ip")), 53)),
            Some("DIRECT")
        );
        assert_eq!(
            engine.route(&flow(None, Some("192.0.2.1".parse().expect("ip")), 53)),
            None
        );
    }

    #[test]
    fn parses_asn_rules_and_leaves_them_unresolved() {
        let asn = Rule::parse_mihomo("IP-ASN,15169,PROXY,no-resolve").expect("rule");
        assert_eq!(asn.kind(), "IPASN");
        assert_eq!(asn.payload(), "15169");
        assert!(asn.no_resolve());
        let src = Rule::parse_mihomo("SRC-IP-ASN,1221,PROXY").expect("rule");
        assert_eq!(src.kind(), "SrcIPASN");
        assert!(!src.no_resolve());
        assert!(Rule::parse_mihomo("IP-ASN,AS15169,PROXY").is_err());
        let engine = Engine::new(vec![asn]);
        assert_eq!(
            engine.route(&flow(None, Some("1.0.0.1".parse().expect("ip")), 443)),
            None
        );
    }

    fn asn_matcher(prefix: &str) -> Arc<IpMatcher> {
        let mut matcher = IpMatcher::new();
        matcher.push(prefix.parse().expect("prefix"));
        Arc::new(matcher)
    }

    fn asn_rule(target: &str, prefix: &str) -> Rule {
        Rule::IpAsnSet {
            asn: 15169,
            matcher: asn_matcher(prefix),
            no_resolve: false,
            target: target.into(),
        }
    }

    fn no_resolve_cidr(target: &str, prefix: &str) -> Rule {
        Rule::IpCidr {
            value: prefix.parse().expect("prefix"),
            target: target.into(),
            no_resolve: true,
        }
    }

    #[test]
    fn lazy_ip_demand_respects_order_and_short_circuits() {
        let absent = flow(None, None, 443);
        let fresh = OrderedMatch {
            allow_ip: true,
            ..OrderedMatch::default()
        };
        let memo_state = OrderedMatch {
            allow_ip: true,
            memo: Some("1.0.0.9".parse().expect("ip")),
            ..OrderedMatch::default()
        };

        // A negated no-resolve predicate short-circuits true before the ASN.
        let engine = Engine::new(vec![Rule::Or {
            rules: vec![
                Rule::Not {
                    rules: vec![no_resolve_cidr("", "1.0.0.9/32")],
                    target: String::new(),
                },
                asn_rule("PROXY", "1.0.0.9/32"),
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::Matched(_)
        ));

        // A missed no-resolve predicate in AND never resolves.
        let engine = Engine::new(vec![Rule::And {
            rules: vec![
                no_resolve_cidr("", "192.0.2.0/24"),
                asn_rule("PROXY", "1.0.0.9/32"),
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::NoMatch
        ));

        // In OR the ASN is reached and demands once; the memo then decides it.
        let engine = Engine::new(vec![Rule::Or {
            rules: vec![
                no_resolve_cidr("", "192.0.2.0/24"),
                asn_rule("PROXY", "1.0.0.9/32"),
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::NeedsIp { index: 0, .. }
        ));
        assert!(matches!(
            engine.route_ordered(&absent, &memo_state),
            RouteStep::Matched(_)
        ));

        // Siblings after the demanding ASN see the memo; earlier ones do not.
        let engine = Engine::new(vec![Rule::And {
            rules: vec![
                asn_rule("PROXY", "1.0.0.9/32"),
                Rule::IpCidr {
                    value: "1.0.0.9/32".parse().expect("prefix"),
                    target: String::new(),
                    no_resolve: false,
                },
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &memo_state),
            RouteStep::Matched(_)
        ));

        // Regression: an earlier no-resolve predicate matching the memo must
        // not become true after resuming the later ASN predicate.
        let engine = Engine::new(vec![Rule::Or {
            rules: vec![
                no_resolve_cidr("", "1.0.0.9/32"),
                asn_rule("PROXY", "192.0.2.0/24"),
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::NeedsIp { index: 0, .. }
        ));
        assert!(matches!(
            engine.route_ordered(&absent, &memo_state),
            RouteStep::NoMatch
        ));

        // NOT(earlier no-resolve hit) is decided before the memo is applied,
        // so an ASN hit that follows must still decide the AND.
        let engine = Engine::new(vec![Rule::And {
            rules: vec![
                Rule::Not {
                    rules: vec![no_resolve_cidr("", "1.0.0.9/32")],
                    target: String::new(),
                },
                asn_rule("PROXY", "1.0.0.9/32"),
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::NeedsIp { index: 0, .. }
        ));
        assert!(matches!(
            engine.route_ordered(&absent, &memo_state),
            RouteStep::Matched(_)
        ));
    }

    #[test]
    fn process_demand_happens_only_at_a_reached_predicate() {
        let absent = flow(None, None, 443);
        let fresh = OrderedMatch {
            allow_ip: true,
            ..OrderedMatch::default()
        };
        let reached = Engine::new(vec![Rule::And {
            rules: vec![
                Rule::Domain {
                    value: "a.test".into(),
                    target: String::new(),
                },
                Rule::ProcessName {
                    value: "app".into(),
                    target: String::new(),
                },
            ],
            target: "PROXY".into(),
        }]);
        let mut named = absent;
        named.domain = Some("a.test");
        assert!(matches!(
            reached.route_ordered(&named, &fresh),
            RouteStep::NeedsProcess { index: 0 }
        ));
        let mut other = absent;
        other.domain = Some("other.test");
        assert!(matches!(
            reached.route_ordered(&other, &fresh),
            RouteStep::NoMatch
        ));
        let ready = OrderedMatch {
            allow_ip: true,
            process_ready: true,
            ..OrderedMatch::default()
        };
        assert!(matches!(
            reached.route_ordered(&named, &ready),
            RouteStep::NoMatch
        ));
        // A satisfied OR branch must not request process metadata at all.
        let short = Engine::new(vec![Rule::Or {
            rules: vec![
                Rule::Domain {
                    value: "a.test".into(),
                    target: String::new(),
                },
                Rule::Uid {
                    value: IntRanges::uids("1000").expect("uids"),
                    target: String::new(),
                },
            ],
            target: "PROXY".into(),
        }]);
        assert!(matches!(
            short.route_ordered(&named, &fresh),
            RouteStep::Matched(_)
        ));
    }

    #[test]
    fn no_resolve_asn_never_demands_and_never_matches_not() {
        let engine = Engine::new(vec![Rule::Not {
            rules: vec![Rule::IpAsnSet {
                asn: 15169,
                matcher: asn_matcher("1.0.0.9/32"),
                no_resolve: true,
                target: String::new(),
            }],
            target: "PROXY".into(),
        }]);
        assert!(!engine.needs_lazy_ip());
        let absent = flow(None, None, 443);
        let fresh = OrderedMatch {
            allow_ip: true,
            ..OrderedMatch::default()
        };
        assert!(matches!(
            engine.route_ordered(&absent, &fresh),
            RouteStep::Matched(_)
        ));
    }

    #[test]
    fn rejects_unsupported_rule_types() {
        assert!(matches!(
            Rule::parse_mihomo("SCRIPT,foo,DIRECT"),
            Err(RuleParseError::UnsupportedType(_))
        ));
    }

    #[test]
    fn keyword_match_is_case_insensitive() {
        let rule = Rule::parse_mihomo("DOMAIN-KEYWORD,example,proxy").expect("rule");
        let engine = Engine::new(vec![rule]);
        assert_eq!(
            engine.route(&flow(Some("cdn.EXAMPLE.net"), None, 443)),
            Some("proxy")
        );
    }

    #[test]
    fn domain_wildcard_follows_upstream_star_and_question_semantics() {
        let rule = Rule::parse_mihomo("DOMAIN-WILDCARD,*.google.com,proxy").expect("rule");
        let engine = Engine::new(vec![rule]);
        for host in ["www.google.com", "a.b.google.com", ".google.com"] {
            assert_eq!(
                engine.route(&flow(Some(host), None, 443)),
                Some("proxy"),
                "{host}"
            );
        }
        for host in [
            "google.com",
            "notgoogle.com",
            "www.google.com.evil",
            "www.google.com.",
        ] {
            assert_eq!(engine.route(&flow(Some(host), None, 443)), None, "{host}");
        }

        let question = Rule::parse_mihomo("DOMAIN-WILDCARD,a?c.example,proxy").expect("rule");
        let engine = Engine::new(vec![question]);
        for host in ["abc.example", "a.c.example"] {
            assert_eq!(
                engine.route(&flow(Some(host), None, 443)),
                Some("proxy"),
                "{host}"
            );
        }
        for host in ["ac.example", "abbc.example", "ab.example"] {
            assert_eq!(engine.route(&flow(Some(host), None, 443)), None, "{host}");
        }

        let prefix = Rule::parse_mihomo("DOMAIN-WILDCARD,*google.com,proxy").expect("rule");
        let engine = Engine::new(vec![prefix]);
        assert_eq!(
            engine.route(&flow(Some("google.com"), None, 443)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("mail.google.com"), None, 443)),
            Some("proxy")
        );

        let any = Rule::parse_mihomo("DOMAIN-WILDCARD,*,proxy").expect("rule");
        let engine = Engine::new(vec![any]);
        assert_eq!(
            engine.route(&flow(Some("anything.test"), None, 443)),
            Some("proxy")
        );
    }

    #[test]
    fn domain_wildcard_is_case_insensitive_and_condition_scoped() {
        let rule = Rule::parse_mihomo("DOMAIN-WILDCARD,*.Mihomo.COM,proxy").expect("rule");
        let engine = Engine::new(vec![rule.clone()]);
        assert_eq!(
            engine.route(&flow(Some("WWW.mihomo.com"), None, 80)),
            Some("proxy")
        );

        let conditional =
            Rule::parse_mihomo("AND,((DOMAIN-WILDCARD,*.Example.COM),(DST-PORT,443)),secure")
                .expect("rule");
        let engine = Engine::new(vec![conditional]);
        assert_eq!(
            engine.route(&flow(Some("api.example.com"), None, 443)),
            Some("secure")
        );
        assert_eq!(engine.route(&flow(Some("api.example.com"), None, 80)), None);
        assert_eq!(engine.route(&flow(Some("api.other.com"), None, 443)), None);
        assert_eq!(rule.kind(), "DomainWildcard");
        assert_eq!(rule.payload(), "*.Mihomo.COM");
    }

    #[test]
    fn domain_wildcard_rejects_empty_and_oversized_patterns() {
        assert!(matches!(
            Rule::parse_mihomo("DOMAIN-WILDCARD,,proxy"),
            Err(RuleParseError::Invalid(_))
        ));
        let oversized = format!(
            "DOMAIN-WILDCARD,{},proxy",
            "a".repeat(MAX_DOMAIN_WILDCARD_BYTES + 1)
        );
        assert!(matches!(
            Rule::parse_mihomo(&oversized),
            Err(RuleParseError::Invalid(_))
        ));
        assert!(WildcardMatcher::new(&"a".repeat(MAX_DOMAIN_WILDCARD_BYTES)).is_ok());
    }

    #[test]
    fn domain_matcher_classical_wildcards_span_dots_and_are_bounded() {
        let mut matcher = DomainMatcher::new();
        for pattern in ["*.example.test", "time.*.test", "a?c.example"] {
            matcher
                .push_wildcard(WildcardMatcher::new(pattern).expect("wildcard"))
                .expect("bounded wildcard");
        }
        assert!(!matcher.is_empty());
        assert_eq!(matcher.len(), 3);
        assert!(matcher.matches("two.one.example.test"));
        assert!(matcher.matches("time.a.b.test"));
        assert!(matcher.matches("abc.example"));
        assert!(matcher.matches("a.c.example"));
        assert!(!matcher.matches("ac.example"));

        let mut any = DomainMatcher::new();
        any.push_wildcard(WildcardMatcher::new("*").expect("wildcard"))
            .expect("bounded wildcard");
        assert!(any.matches("test.invalid"));

        let mut bounded = DomainMatcher::new();
        for index in 0..MAX_DOMAIN_WILDCARDS {
            bounded
                .push_wildcard(WildcardMatcher::new(&format!("w{index}.test")).expect("wildcard"))
                .expect("within count");
        }
        assert_eq!(
            bounded.push_wildcard(WildcardMatcher::new("overflow.test").expect("wildcard"),),
            Err(DomainWildcardError::TooMany)
        );
    }

    #[test]
    fn compiled_domain_matcher_supports_exact_suffix_and_keyword() {
        let mut matcher = DomainMatcher::new();
        matcher.push_exact("Exact.Example");
        matcher.push_exact("exact.example");
        matcher.push_suffix("Suffix.Example");
        matcher.push_keyword("KeyWord");
        let matcher = matcher.build();

        assert_eq!(matcher.len(), 3);
        assert!(matcher.matches("exact.example"));
        assert!(matcher.matches("EXACT.EXAMPLE"));
        assert!(!matcher.matches("www.exact.example"));
        assert!(matcher.matches("suffix.example"));
        assert!(matcher.matches("www.SUFFIX.example"));
        assert!(!matcher.matches("notsuffix.example"));
        assert!(!matcher.matches("suffix.example.evil"));
        assert!(matcher.matches("cdn.keyword.net"));
        assert!(matcher.matches("CDN.KEYWORD.NET"));
        assert!(!matcher.matches("unrelated.test"));
    }

    #[test]
    fn provider_patterns_follow_mihomo_domain_set_semantics() {
        let mut matcher = DomainMatcher::new();
        for pattern in [
            "exact.example",
            ".dot.example",
            "+.plus.example",
            "*.star.example",
            "test.*.interior.example",
            "+.test.*.plus-interior.example",
            ".test.*.dot-interior.example",
            "*.*.multistar.example",
            "*",
        ] {
            matcher
                .push_provider_pattern(pattern)
                .expect("provider pattern");
        }
        let matcher = matcher.build();
        assert!(!matcher.is_empty());

        assert!(matcher.matches("exact.example"));
        assert!(!matcher.matches("www.exact.example"));

        assert!(matcher.matches("www.dot.example"));
        assert!(matcher.matches("a.b.dot.example"));
        assert!(!matcher.matches("dot.example"));
        assert!(!matcher.matches("notdot.example"));

        assert!(matcher.matches("plus.example"));
        assert!(matcher.matches("www.plus.example"));

        assert!(matcher.matches("www.star.example"));
        assert!(matcher.matches("WWW.STAR.EXAMPLE"));
        assert!(!matcher.matches("star.example"));
        assert!(!matcher.matches("a.b.star.example"));

        assert!(matcher.matches("test.www.interior.example"));
        assert!(matcher.matches("test.a.interior.example"));
        assert!(!matcher.matches("www.test.google.example"));

        assert!(matcher.matches("test.www.plus-interior.example"));
        assert!(matcher.matches("www.test.www.plus-interior.example"));

        assert!(!matcher.matches("test.www.dot-interior.example"));
        assert!(matcher.matches("www.test.www.dot-interior.example"));

        assert!(matcher.matches("a.b.multistar.example"));
        assert!(!matcher.matches("b.multistar.example"));
        assert!(!matcher.matches("a.b.c.multistar.example"));

        assert!(matcher.matches("localhost"));
        assert!(!matcher.matches("a.localhost"));
        assert!(!matcher.matches("example.com"));
    }

    #[test]
    fn provider_patterns_reject_ambiguous_or_invalid_forms() {
        let mut matcher = DomainMatcher::new();
        assert!(matches!(
            matcher.push_provider_pattern(""),
            Err(ProviderPatternError::Empty)
        ));
        assert!(matches!(
            matcher.push_provider_pattern("a..example"),
            Err(ProviderPatternError::EmptyLabel)
        ));
        assert!(matches!(
            matcher.push_provider_pattern("a.example."),
            Err(ProviderPatternError::EmptyLabel)
        ));
        assert!(matches!(
            matcher.push_provider_pattern("x*box.example"),
            Err(ProviderPatternError::UnsupportedWildcardPosition)
        ));
        assert!(matches!(
            matcher.push_provider_pattern("a/b.example"),
            Err(ProviderPatternError::InvalidCharacter)
        ));
        assert!(matches!(
            matcher.push_provider_pattern("*.*.*.*.*.*.*.*.*.example"),
            Err(ProviderPatternError::TooManyWildcards)
        ));
        let oversized = format!("{}.example", "a".repeat(MAX_HOSTNAME_BYTES));
        assert!(matches!(
            matcher.push_provider_pattern(&oversized),
            Err(ProviderPatternError::TooLong)
        ));
        let matcher = matcher.build();
        assert!(matcher.is_empty());
    }

    #[test]
    fn provider_trie_handles_many_distinct_siblings() {
        let mut matcher = DomainMatcher::new();
        for index in 0..100_000 {
            matcher
                .push_provider_pattern(&format!("*.name{index}.example"))
                .expect("provider pattern");
        }
        let matcher = matcher.build();
        assert!(matcher.matches("x.name0.example"));
        assert!(matcher.matches("x.name99999.example"));
        assert!(!matcher.matches("name99999.example"));
        assert!(!matcher.matches("x.name99999.example.extra"));
        assert!(!matcher.matches("x.name100000.example"));
    }

    #[test]
    fn literal_provider_patterns_do_not_grow_the_trie() {
        let mut matcher = DomainMatcher::new();
        for pattern in ["exact.example", "+.plus.example", ".dot.example"] {
            matcher
                .push_provider_pattern(pattern)
                .expect("provider pattern");
        }
        let matcher = matcher.build();
        assert!(matcher.provider_trie.nodes.is_empty());
        assert_eq!(matcher.provider_trie.patterns, 0);
        assert!(matcher.matches("exact.example"));
        assert!(matcher.matches("www.plus.example"));
        assert!(matcher.matches("www.dot.example"));
    }

    #[test]
    fn provider_patterns_reject_malformed_host_candidates() {
        let mut matcher = DomainMatcher::new();
        for pattern in [".example", "+.example", "*.example", "exact.example"] {
            matcher
                .push_provider_pattern(pattern)
                .expect("provider pattern");
        }
        let matcher = matcher.build();
        for host in [".example", "a..example", "example.", ".", "a.example.."] {
            assert!(!matcher.matches(host), "{host}");
        }
        assert!(matcher.matches("a.example"));
        assert!(matcher.matches("example"));
        assert!(matcher.matches("x.example"));
        assert!(matcher.matches("exact.example"));
    }

    #[test]
    fn duplicate_provider_patterns_count_once() {
        let mut matcher = DomainMatcher::new();
        for pattern in [
            "Exact.Example",
            "exact.example",
            ".dot.Example",
            ".DOT.example",
            "*.Wild.Example",
            "*.wild.example",
            "+.Plus.Example",
            "+.plus.example",
        ] {
            matcher
                .push_provider_pattern(pattern)
                .expect("provider pattern");
        }
        let matcher = matcher.build();
        assert_eq!(matcher.len(), 4);
        assert_eq!(matcher.provider_trie.patterns, 1);
        assert!(matcher.matches("exact.example"));
        assert!(matcher.matches("a.dot.example"));
        assert!(matcher.matches("x.wild.example"));
        assert!(matcher.matches("plus.example"));
    }

    #[test]
    fn provider_trie_regresses_overlap_witness() {
        let mut matcher = DomainMatcher::new();
        let host = format!("good.{}example", "a.".repeat(80));
        assert_eq!(host.len(), 172);

        let valid = format!("*.{}.example", "a.".repeat(79) + "a");
        matcher
            .push_provider_pattern(&valid)
            .expect("valid pattern");
        let prefix = "a.".repeat(72) + "a";
        for mask in 0..56u8 {
            let mut masked = String::new();
            for index in 74..=79usize {
                if mask & (1 << (79 - index)) != 0 {
                    masked.push('*');
                } else {
                    masked.push('a');
                }
                if index < 79 {
                    masked.push('.');
                }
            }
            let pattern = format!("z.{prefix}.{masked}.*.example");
            matcher
                .push_provider_pattern(&pattern)
                .expect("miss pattern");
        }

        assert_eq!(matcher.len(), 57);
        assert!(matcher.matches(&host));
    }

    #[test]
    fn duplicate_terminal_at_pattern_cap_is_accepted() {
        let mut matcher = DomainMatcher::new();
        for index in 0..MAX_PROVIDER_TRIE_PATTERNS {
            matcher
                .push_provider_pattern(&format!("p{index}.*.example"))
                .expect("provider pattern");
        }
        matcher
            .push_provider_pattern("P0.*.EXAMPLE")
            .expect("case-insensitive duplicate at the cap");
        assert!(matches!(
            matcher.push_provider_pattern("p131072.*.example"),
            Err(ProviderPatternError::CapacityExceeded)
        ));
        assert_eq!(matcher.len(), MAX_PROVIDER_TRIE_PATTERNS);
        let matcher = matcher.build();
        assert!(matcher.matches("p0.value.example"));
    }

    #[test]
    fn provider_trie_rejects_excessive_overlapping_work() {
        let mut matcher = DomainMatcher::new();
        let prefix = "a.".repeat(72) + "a";
        let mut rejected = false;
        for mask in 0..1024u16 {
            let mut masked = String::new();
            for bit in 0..10 {
                if mask & (1 << bit) != 0 {
                    masked.push('*');
                } else {
                    masked.push('a');
                }
                if bit < 9 {
                    masked.push('.');
                }
            }
            let pattern = format!("z.{prefix}.{masked}.*.example");
            match matcher.push_provider_pattern(&pattern) {
                Ok(()) => {}
                Err(ProviderPatternError::CapacityExceeded) => {
                    rejected = true;
                    break;
                }
                Err(error) => panic!("unexpected admission error: {error:?}"),
            }
        }
        assert!(rejected, "overlapping work should be rejected at load time");
    }

    #[test]
    fn compiled_ip_matcher_supports_ipv4_and_ipv6() {
        let mut matcher = IpMatcher::new();
        matcher.push("10.0.0.0/8".parse().expect("ipv4 cidr"));
        matcher.push("2001:db8::/32".parse().expect("ipv6 cidr"));

        assert!(matcher.contains("10.1.2.3".parse().expect("ip")));
        assert!(matcher.contains("2001:db8::1".parse().expect("ip")));
        assert!(!matcher.contains("192.0.2.1".parse().expect("ip")));
        assert!(!matcher.contains("2001:db9::1".parse().expect("ip")));
    }

    fn assert_matches_linear_oracle(networks: &[IpNet], probes: &[IpAddr]) {
        let mut matcher = IpMatcher::new();
        for &network in networks {
            matcher.push(network);
        }

        assert_eq!(matcher.networks.as_slice(), networks);
        for &probe in probes {
            assert_eq!(
                matcher.contains(probe),
                networks.iter().any(|network| network.contains(&probe)),
                "networks {networks:?}, probe {probe}"
            );
        }
    }

    #[test]
    fn ip_matcher_matches_linear_oracle() {
        let probes: Vec<IpAddr> = [
            "0.0.0.0",
            "0.0.0.7",
            "0.0.0.8",
            "10.0.0.1",
            "10.200.0.1",
            "10.255.255.255",
            "192.0.2.200",
            "198.51.100.1",
            "203.0.113.127",
            "203.0.113.200",
            "255.255.255.255",
            "::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8::1",
            "2001:db9::1",
            "2001:dba::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ]
        .into_iter()
        .map(|probe| probe.parse().expect("probe"))
        .collect();

        // Eight sorted /32s sit exactly on the linear-scan boundary.
        let base: Vec<IpNet> = (0..IP_LINEAR_SCAN_LIMIT)
            .map(|i| format!("0.0.0.{i}/32").parse().expect("base prefix"))
            .collect();

        assert_matches_linear_oracle(&[], &probes);
        assert_matches_linear_oracle(&base[..2], &probes);
        assert_matches_linear_oracle(&base, &probes);

        let cases: &[&[&str]] = &[
            &["10.0.0.0/8", "192.0.2.0/24", "203.0.113.128/25"],
            &["10.1.2.3/8", "203.0.113.77/24"],
            &["2001:db8::/48", "2001:db9::/32", "2001:dba::/32"],
            &["10.0.0.0/8", "2001:db8::/32"],
            &["203.0.113.0/24", "10.0.0.0/8"],
            &["10.0.0.0/8", "10.1.0.0/16"],
            &["198.51.100.0/24", "198.51.100.0/24"],
            &["2001:db9::/32", "2001:db8::/32"],
            &["0.0.0.0/0"],
        ];

        for tail in cases {
            let mut networks = base.clone();
            networks.extend(
                tail.iter()
                    .map(|prefix| prefix.parse::<IpNet>().expect("cidr")),
            );
            assert_matches_linear_oracle(&networks, &probes);
        }
    }

    #[test]
    fn filtered_rule_selection_skips_targets_in_source_order() {
        let engine = Engine::new(vec![
            Rule::DomainSuffix {
                value: "example".to_string(),
                target: "disabled".to_string(),
            },
            Rule::DomainSuffix {
                value: "example".to_string(),
                target: "allowed".to_string(),
            },
            Rule::Match {
                target: "fallback".to_string(),
            },
        ]);
        let probe = flow(Some("www.example"), None, 443);

        let (matched, skipped) =
            engine.route_with_rule_filtered(&probe, |target| target != "disabled");
        assert_eq!(matched.map(|(target, _)| target), Some("allowed"));
        assert!(skipped);

        let (matched, skipped) = engine.route_with_rule_filtered(&probe, |_| false);
        assert!(matched.is_none());
        assert!(skipped);

        assert_eq!(engine.route(&probe), Some("disabled"));
        let (plain, skipped) = engine.route_with_rule_filtered(&probe, |_| true);
        assert_eq!(plain.map(|(target, _)| target), engine.route(&probe));
        assert!(!skipped);
    }

    #[test]
    fn filtered_rule_selection_preserves_short_circuit_and_predicate_order() {
        let engine = Engine::new(vec![
            Rule::And {
                rules: vec![
                    Rule::IpCidr {
                        value: "192.0.2.0/24".parse().expect("cidr"),
                        target: String::new(),
                        no_resolve: true,
                    },
                    Rule::DomainSuffix {
                        value: "example".to_string(),
                        target: String::new(),
                    },
                ],
                target: "disabled".to_string(),
            },
            Rule::Match {
                target: "allowed".to_string(),
            },
        ]);
        let mut seen = Vec::new();
        let (matched, skipped) = engine.route_with_rule_filtered(
            &flow(
                Some("www.example"),
                Some("10.0.0.1".parse().expect("ip")),
                443,
            ),
            |target| {
                seen.push(target.to_string());
                target != "disabled"
            },
        );
        assert_eq!(seen, ["allowed"]);
        assert!(!skipped);
        assert_eq!(matched.map(|(target, _)| target), Some("allowed"));

        let mut seen = Vec::new();
        let (matched, skipped) = engine.route_with_rule_filtered(
            &flow(
                Some("www.example"),
                Some("192.0.2.1".parse().expect("ip")),
                443,
            ),
            |target| {
                seen.push(target.to_string());
                target != "disabled"
            },
        );
        assert_eq!(seen, ["disabled", "allowed"]);
        assert!(skipped);
        assert_eq!(matched.map(|(target, _)| target), Some("allowed"));
    }

    #[test]
    fn filtered_ordered_demand_keeps_skip_order() {
        let engine = Engine::new(vec![
            asn_rule("disabled", "203.0.113.0/24"),
            Rule::IpCidr {
                value: "203.0.113.9/32".parse().expect("cidr"),
                target: "allowed".to_string(),
                no_resolve: false,
            },
        ]);
        let absent = flow(None, None, 443);
        let fresh = OrderedMatch {
            allow_ip: true,
            ..OrderedMatch::default()
        };
        let (step, skipped) = engine.route_ordered_filtered(&absent, &fresh, |_| false);
        assert!(matches!(step, RouteStep::NeedsIp { index: 0, .. }));
        assert!(!skipped);

        let memo_state = OrderedMatch {
            allow_ip: true,
            memo: Some("203.0.113.9".parse().expect("ip")),
            ..OrderedMatch::default()
        };
        let (step, skipped) =
            engine.route_ordered_filtered(&absent, &memo_state, |target| target != "disabled");
        assert!(matches!(step, RouteStep::Matched(rule) if rule.target() == "allowed"));
        assert!(skipped);
    }

    #[test]
    fn filtered_process_demand_breaks_before_skip() {
        let engine = Engine::new(vec![
            Rule::ProcessName {
                value: "git".to_string(),
                target: "disabled".to_string(),
            },
            Rule::Match {
                target: "allowed".to_string(),
            },
        ]);
        let mut seen = Vec::new();
        let (first, skipped) = engine.match_until_process_filtered(&flow(None, None, 443), |_| {
            seen.push("called");
            false
        });
        assert!(matches!(first, std::ops::ControlFlow::Break(_)));
        assert!(!skipped);
        assert!(seen.is_empty());

        // The enriched retry uses the ordinary first-match path, which no
        // longer requests process metadata.
        let mut candidate = flow(None, None, 443);
        candidate.process_name = Some("git");
        let (second, skipped) =
            engine.route_with_rule_filtered(&candidate, |target| target != "disabled");
        assert_eq!(second.map(|(target, _)| target), Some("allowed"));
        assert!(skipped);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filtered_unknown_domain_consensus_skips_targets() {
        use crate::DomainDecision;

        let engine = Engine::new(vec![
            Rule::Match {
                target: "disabled".to_string(),
            },
            Rule::Match {
                target: "allowed".to_string(),
            },
        ]);
        let probe = flow(Some("unknown.test"), None, 443);
        let (decision, skipped) =
            engine.match_unknown_domain_filtered(&probe, false, |target| target != "disabled");
        assert!(matches!(
            decision,
            std::ops::ControlFlow::Continue(DomainDecision::Certain(rule))
                if rule.target() == "allowed"
        ));
        assert!(skipped);

        let (decision, skipped) = engine.match_unknown_domain_filtered(&probe, false, |_| false);
        assert!(matches!(
            decision,
            std::ops::ControlFlow::Continue(DomainDecision::NoMatch)
        ));
        assert!(skipped);

        let names = ["a.test".to_string(), "b.test".to_string()];
        let (decision, skipped) =
            engine.match_domain_candidates_filtered(&probe, &names, false, |target| {
                target != "disabled"
            });
        assert!(matches!(
            decision,
            std::ops::ControlFlow::Continue(DomainDecision::Certain(rule))
                if rule.target() == "allowed"
        ));
        assert!(skipped);
    }

    #[test]
    fn compiled_rule_sets_preserve_rule_order_and_targets() {
        let mut domains = DomainMatcher::new();
        domains.push_suffix("ads.example");
        let mut ips = IpMatcher::new();
        ips.push("203.0.113.0/24".parse().expect("cidr"));
        let rules = vec![
            Rule::RuleSet {
                name: "ads".to_string(),
                behavior: RuleSetBehavior::Domain,
                matcher: RuleSetMatcher::Domain(Arc::new(domains.build())),
                target: "REJECT".to_string(),
            },
            Rule::RuleSet {
                name: "reserved".to_string(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new(ips)),
                target: "DIRECT".to_string(),
            },
            Rule::Match {
                target: "proxy".to_string(),
            },
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(Some("cdn.ads.example"), None, 443)),
            Some("REJECT")
        );
        assert_eq!(
            engine.route(&flow(None, Some("203.0.113.9".parse().expect("ip")), 443)),
            Some("DIRECT")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 443)),
            Some("proxy")
        );
    }

    #[test]
    fn rule_provider_ip_sets_canonicalize_mapped_ipv4() {
        let mut ips = IpMatcher::new();
        ips.push("127.0.0.1/32".parse().expect("v4 cidr"));
        ips.push("2001:db8::/32".parse().expect("v6 cidr"));
        let rules = vec![
            Rule::RuleSet {
                name: "remote".to_string(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new(ips)),
                target: "REJECT".to_string(),
            },
            Rule::Match {
                target: "proxy".to_string(),
            },
        ];
        let engine = Engine::new(rules);

        let mapped: IpAddr = "::ffff:127.0.0.1".parse().expect("mapped ip");
        assert_eq!(engine.route(&flow(None, Some(mapped), 443)), Some("REJECT"));
        assert_eq!(
            engine.route(&flow(None, Some("2001:db8::1".parse().expect("ip")), 443)),
            Some("REJECT")
        );
        assert_eq!(
            engine.route(&flow(
                None,
                Some("::ffff:127.0.0.2".parse().expect("mapped ip")),
                443
            )),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(None, Some("2001:db9::1".parse().expect("ip")), 443)),
            Some("proxy")
        );

        let ordered = Engine::new(vec![Rule::RuleSet {
            name: "remote".to_string(),
            behavior: RuleSetBehavior::IpCidr,
            matcher: RuleSetMatcher::Ip(Arc::new({
                let mut ips = IpMatcher::new();
                ips.push("127.0.0.1/32".parse().expect("v4 cidr"));
                ips
            })),
            target: "REJECT".to_string(),
        }]);
        assert!(matches!(
            ordered.route_ordered(&flow(None, Some(mapped), 443), &OrderedMatch::default()),
            RouteStep::Matched(_)
        ));
        assert!(matches!(
            ordered.route_ordered(
                &flow(
                    None,
                    Some("::ffff:127.0.0.2".parse().expect("mapped ip")),
                    443
                ),
                &OrderedMatch::default()
            ),
            RouteStep::NoMatch
        ));

        let logical = Engine::new(vec![Rule::And {
            rules: vec![Rule::RuleSet {
                name: "remote".to_string(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new({
                    let mut ips = IpMatcher::new();
                    ips.push("127.0.0.1/32".parse().expect("v4 cidr"));
                    ips
                })),
                target: String::new(),
            }],
            target: "REJECT".to_string(),
        }]);
        assert_eq!(
            logical.route(&flow(None, Some(mapped), 443)),
            Some("REJECT")
        );

        // Native IP-CIDR keeps its intentional raw comparison.
        let native = Engine::new(vec![Rule::IpCidr {
            value: "127.0.0.1/32".parse().expect("v4 cidr"),
            target: "REJECT".to_string(),
            no_resolve: true,
        }]);
        assert_eq!(native.route(&flow(None, Some(mapped), 443)), None);

        // An explicitly mapped IPv6 provider entry still matches raw, and does
        // not widen plain IPv4 reaches.
        let explicit = Engine::new(vec![Rule::RuleSet {
            name: "explicit".to_string(),
            behavior: RuleSetBehavior::IpCidr,
            matcher: RuleSetMatcher::Ip(Arc::new({
                let mut ips = IpMatcher::new();
                ips.push("::ffff:127.0.0.1/128".parse().expect("mapped cidr"));
                ips
            })),
            target: "REJECT".to_string(),
        }]);
        assert_eq!(
            explicit.route(&flow(None, Some(mapped), 443)),
            Some("REJECT")
        );
        assert_eq!(
            explicit.route(&flow(None, Some("127.0.0.1".parse().expect("v4 ip")), 443)),
            None
        );
    }

    #[test]
    fn compiled_geo_rules_work_inside_logical_rules() {
        let mut domains = DomainMatcher::new();
        domains.push_suffix("example.com");
        let mut ips = IpMatcher::new();
        ips.push("10.0.0.0/8".parse().expect("cidr"));
        let rules = vec![
            Rule::And {
                rules: vec![
                    Rule::GeoSiteSet {
                        code: "TEST@CN".to_string(),
                        matcher: Arc::new(domains.build()),
                        target: String::new(),
                    },
                    Rule::Not {
                        rules: vec![Rule::GeoIpSet {
                            code: "PRIVATE".to_string(),
                            matcher: Arc::new(ips),
                            no_resolve: true,
                            target: String::new(),
                        }],
                        target: String::new(),
                    },
                ],
                target: "proxy".to_string(),
            },
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(
                Some("www.example.com"),
                Some("198.51.100.1".parse().expect("ip")),
                443
            )),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(
                Some("www.example.com"),
                Some("10.1.2.3".parse().expect("ip")),
                443
            )),
            Some("DIRECT")
        );
        assert_eq!(
            engine.route(&flow(
                Some("other.test"),
                Some("198.51.100.1".parse().expect("ip")),
                443
            )),
            Some("DIRECT")
        );
    }

    #[test]
    fn compiled_rules_report_api_shape_and_no_resolve() {
        let rules = [
            Rule::RuleSet {
                name: "ads".to_string(),
                behavior: RuleSetBehavior::Domain,
                matcher: RuleSetMatcher::Domain(Arc::new(DomainMatcher::new())),
                target: "REJECT".to_string(),
            },
            Rule::RuleSet {
                name: "reserved".to_string(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new(IpMatcher::new())),
                target: "DIRECT".to_string(),
            },
            Rule::GeoSiteSet {
                code: "STEAM@CN".to_string(),
                matcher: Arc::new(DomainMatcher::new()),
                target: "DIRECT".to_string(),
            },
            Rule::GeoIpSet {
                code: "CN".to_string(),
                matcher: Arc::new(IpMatcher::new()),
                no_resolve: true,
                target: "DIRECT".to_string(),
            },
        ];

        assert_eq!(rules[0].kind(), "RuleSet");
        assert_eq!(rules[0].payload(), "ads");
        assert!(!rules[0].no_resolve());
        assert!(!rules[1].no_resolve());
        assert_eq!(rules[1].payload(), "reserved");
        assert_eq!(rules[2].kind(), "GeoSite");
        assert_eq!(rules[2].payload(), "STEAM@CN");
        assert_eq!(rules[3].kind(), "GeoIP");
        assert_eq!(rules[3].payload(), "CN");
        assert!(rules[3].no_resolve());
    }

    #[test]
    fn matches_source_and_inbound_metadata() {
        let rules = vec![
            Rule::parse_mihomo("SRC-IP-CIDR,10.0.0.0/8,REJECT").expect("rule"),
            Rule::parse_mihomo("SRC-PORT,4000,REJECT").expect("rule"),
            Rule::parse_mihomo("IN-PORT,7890,REJECT").expect("rule"),
            Rule::parse_mihomo("IN-NAME,mixed,REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        let mut candidate = flow(None, None, 443);
        candidate.src_ip = Some("10.1.2.3".parse().expect("ip"));
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.src_port = 4000;
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.inbound_port = 7890;
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.inbound = Some("MIXED");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        assert_eq!(engine.route(&flow(None, None, 443)), Some("DIRECT"));
    }

    #[test]
    fn parses_and_matches_logical_rules() {
        let rule = Rule::parse_mihomo("AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),proxy")
            .expect("rule");
        let engine = Engine::new(vec![
            rule,
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ]);

        assert_eq!(
            engine.route(&flow(Some("www.example.com"), None, 443)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("www.example.com"), None, 80)),
            Some("DIRECT")
        );

        let rule =
            Rule::parse_mihomo("OR,((DOMAIN,example.com),(DST-PORT,53)),proxy").expect("rule");
        let engine = Engine::new(vec![
            rule,
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ]);
        assert_eq!(
            engine.route(&flow(Some("example.com"), None, 443)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 53)),
            Some("proxy")
        );

        let rule = Rule::parse_mihomo("NOT,((DOMAIN-SUFFIX,example.com)),proxy").expect("rule");
        let engine = Engine::new(vec![
            rule,
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ]);
        assert_eq!(
            engine.route(&flow(Some("www.example.com"), None, 443)),
            Some("DIRECT")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 443)),
            Some("proxy")
        );
    }

    #[test]
    fn parses_nested_logical_rules() {
        let rule =
            Rule::parse_mihomo("AND,((OR,((DOMAIN,a.test),(DOMAIN,b.test))),(NETWORK,tcp)),proxy")
                .expect("rule");
        let engine = Engine::new(vec![
            rule,
            Rule::Match {
                target: "DIRECT".to_string(),
            },
        ]);
        assert_eq!(
            engine.route(&flow(Some("a.test"), None, 443)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("b.test"), None, 443)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("c.test"), None, 443)),
            Some("DIRECT")
        );
    }

    #[test]
    fn rejects_malformed_logical_rules() {
        assert!(Rule::parse_mihomo("AND,((DOMAIN,a.test),proxy").is_err());
        assert!(Rule::parse_mihomo("AND,(),proxy").is_err());
        assert!(Rule::parse_mihomo("NOT,((DOMAIN,a.test),(DOMAIN,b.test)),proxy").is_err());
        assert!(Rule::parse_mihomo("AND,((MATCH)),proxy").is_err());
        assert!(Rule::parse_mihomo("DOMAIN-SUFFIX,example.com)").is_err());
    }

    #[test]
    fn flat_nested_logical_conditions_match_the_canonical_form() {
        let canonical = Rule::parse_mihomo(
            "AND,((OR,((DOMAIN,a.example),(DOMAIN,b.example))),(DST-PORT,443)),secure",
        )
        .expect("canonical rule");
        let flat = Rule::parse_mihomo(
            "AND,((OR,(DOMAIN,a.example),(DOMAIN,b.example)),(DST-PORT,443)),secure",
        )
        .expect("flat rule");
        for rule in [canonical, flat] {
            let engine = Engine::new(vec![rule]);
            assert_eq!(
                engine.route(&flow(Some("a.example"), None, 443)),
                Some("secure")
            );
            assert_eq!(
                engine.route(&flow(Some("b.example"), None, 443)),
                Some("secure")
            );
            assert_eq!(engine.route(&flow(Some("a.example"), None, 80)), None);
            assert_eq!(engine.route(&flow(Some("c.example"), None, 443)), None);
        }
    }

    #[test]
    fn flat_nested_logical_keeps_condition_order_and_negatives() {
        let rule = Rule::parse_mihomo(
            "OR,((AND,(DOMAIN,a.example),(DST-PORT,443)),(DOMAIN-SUFFIX,b.example)),secure",
        )
        .expect("flat rule");
        let engine = Engine::new(vec![rule]);
        assert_eq!(
            engine.route(&flow(Some("a.example"), None, 443)),
            Some("secure")
        );
        assert_eq!(engine.route(&flow(Some("a.example"), None, 80)), None);
        assert_eq!(
            engine.route(&flow(Some("x.b.example"), None, 80)),
            Some("secure")
        );
        assert_eq!(engine.route(&flow(Some("other.example"), None, 443)), None);
    }

    #[test]
    fn rejects_flat_single_logical_condition_and_excessive_nesting() {
        // Upstream parses this shape into a vacuous AND that matches every
        // flow; xudao rejects it instead of silently changing routing.
        assert!(matches!(
            Rule::parse_mihomo("AND,(DOMAIN,a.example),secure"),
            Err(RuleParseError::Invalid(_))
        ));

        let mut condition = String::from("DOMAIN,a.example");
        for _ in 0..=MAX_LOGICAL_DEPTH {
            condition = format!("AND,(({condition}))");
        }
        let config = format!("AND,(({condition})),secure");
        match Rule::parse_mihomo(&config) {
            Err(RuleParseError::Invalid(message)) => {
                assert!(message.contains("nesting exceeds"), "{message}");
            }
            other => panic!("expected bounded nesting error, got {other:?}"),
        }
    }

    #[test]
    fn matches_process_and_uid_metadata() {
        let rules = vec![
            Rule::parse_mihomo("PROCESS-NAME,git,REJECT").expect("rule"),
            Rule::parse_mihomo("PROCESS-PATH,/usr/bin/curl,REJECT").expect("rule"),
            Rule::parse_mihomo("UID,1000,REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        let mut candidate = flow(None, None, 443);
        candidate.process_name = Some("git");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.process_path = Some("/usr/bin/curl");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.uid = Some(1000);
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow(None, None, 443);
        candidate.process_name = Some("git");
        candidate.uid = Some(1001);
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        assert_eq!(engine.route(&flow(None, None, 443)), Some("DIRECT"));
    }

    #[test]
    fn parses_ipv6_cidr_and_geoip_no_resolve() {
        let rule = Rule::parse_mihomo("IP-CIDR6,2001:db8::/32,DIRECT,no-resolve").expect("rule");
        assert!(matches!(
            &rule,
            Rule::IpCidr { value: ipnet::IpNet::V6(_), no_resolve: true, target }
                if target == "DIRECT"
        ));

        let rule = Rule::parse_mihomo("GEOIP,CN,DIRECT,no-resolve").expect("rule");
        assert!(matches!(
            &rule,
            Rule::GeoIp { code, no_resolve: true, target }
                if code == "CN" && target == "DIRECT"
        ));
    }

    #[test]
    fn parses_process_and_geosite_logical_conditions() {
        let rule =
            Rule::parse_mihomo("AND,((PROCESS-NAME,git),(GEOSITE,github@cn)),Git").expect("rule");
        assert_eq!(rule.kind(), "And");
        assert_eq!(rule.target(), "Git");
    }

    #[test]
    fn reports_metadata_requirements_for_nested_rules() {
        let engine = Engine::new(vec![
            Rule::parse_mihomo("DOMAIN,example.com,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ]);
        assert!(engine.metadata_requirements().is_empty());

        let engine = Engine::new(vec![
            Rule::parse_mihomo("UID,1000,REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ]);
        assert_eq!(
            engine.metadata_requirements(),
            MetadataRequirements {
                uid: true,
                process: false,
            }
        );

        let engine = Engine::new(vec![
            Rule::parse_mihomo("AND,((UID,1000),(PROCESS-NAME,git)),REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ]);
        assert_eq!(
            engine.metadata_requirements(),
            MetadataRequirements {
                uid: true,
                process: true,
            }
        );

        let engine = Engine::new(vec![
            Rule::parse_mihomo(
                "OR,((NOT,((PROCESS-PATH,/usr/bin/curl))),(DOMAIN,example.com)),REJECT",
            )
            .expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ]);
        assert_eq!(
            engine.metadata_requirements(),
            MetadataRequirements {
                uid: false,
                process: true,
            }
        );
    }
}
