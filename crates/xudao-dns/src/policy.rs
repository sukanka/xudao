use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hickory_proto::rr::domain::Label;
use xudao_rules::DomainMatcher;

use crate::error::DnsError;
use crate::upstream::NameserverSet;

const MAX_HOSTNAME_BYTES: usize = 253;

fn normalize<'a>(domain: &'a str, buffer: &'a mut [u8; MAX_HOSTNAME_BYTES]) -> Cow<'a, str> {
    let domain = domain.trim().trim_end_matches('.');
    if !domain.is_ascii() {
        return Cow::Owned(normalize_labels(domain));
    }
    if !domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Cow::Borrowed(domain);
    }
    if let Some(buffer) = buffer.get_mut(..domain.len()) {
        buffer.copy_from_slice(domain.as_bytes());
        buffer.make_ascii_lowercase();
        if let Ok(normalized) = std::str::from_utf8(buffer) {
            return Cow::Borrowed(normalized);
        }
    }
    Cow::Owned(domain.to_ascii_lowercase())
}

fn normalize_pattern(domain: &str) -> String {
    normalize_labels(domain.trim().trim_matches('.'))
}

// Convert literal IDN labels without interpreting wildcard or suffix syntax.
pub(crate) fn normalize_labels(domain: &str) -> String {
    if domain.is_ascii() {
        return domain.to_ascii_lowercase();
    }
    let mut result = String::with_capacity(domain.len());
    for (index, label) in domain.split('.').enumerate() {
        if index != 0 {
            result.push('.');
        }
        if !label.is_ascii()
            && let Ok(encoded) = Label::from_utf8(label)
        {
            result.push_str(&encoded.to_ascii());
        } else {
            result.push_str(label);
        }
    }
    result.make_ascii_lowercase();
    result
}

fn label_count(domain: &str) -> usize {
    domain.split('.').count()
}

#[derive(Debug, Clone)]
struct LabelGlob {
    labels: Vec<Option<String>>,
}

impl LabelGlob {
    fn matches(&self, domain: &str) -> bool {
        if label_count(domain) != self.labels.len() {
            return false;
        }
        self.labels
            .iter()
            .zip(domain.split('.'))
            .all(|(pattern, label)| pattern.as_deref().is_none_or(|literal| literal == label))
    }
}

fn is_whole_label_wildcard(pattern: &str) -> bool {
    let mut wildcard = false;
    for label in pattern.split('.') {
        if label == "*" {
            wildcard = true;
        } else if label.is_empty() || label.contains('*') {
            return false;
        }
    }
    wildcard
}

// A leading dot requires at least one additional label. A leading `+.`
// includes the suffix itself. Each whole-label star consumes one label.
fn glob_matches(pattern: &str, domain: &str) -> bool {
    let (suffix, inclusive) = if let Some(suffix) = pattern.strip_prefix("+.") {
        (suffix, true)
    } else {
        (pattern.strip_prefix('.').unwrap_or(pattern), false)
    };
    let mut labels = domain.rsplit('.');
    for part in suffix.rsplit('.') {
        let Some(label) = labels.next() else {
            return false;
        };
        if label.is_empty() || (part != "*" && label != part) {
            return false;
        }
    }
    if inclusive {
        return true;
    }
    if pattern.starts_with('.') {
        labels.next().is_some()
    } else {
        labels.next().is_none()
    }
}

/// A set of domain patterns used for boolean matching (for example
/// `fake-ip-filter`). Ordinary patterns use label walks and hash lookups;
/// compiled geosite matchers use their own sorted indexes.
#[derive(Debug, Default, Clone)]
pub struct DomainSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    descendants: HashSet<String>,
    suffix_globs: Vec<String>,
    /// `*.suffix` patterns keyed by the suffix after the first label.
    wildcard: HashSet<String>,
    /// Whole-label wildcard patterns indexed by their total label count.
    label_globs: HashMap<usize, Vec<LabelGlob>>,
    globs: Vec<String>,
    geosites: Vec<Arc<DomainMatcher>>,
    rule_sets: Vec<Arc<DomainMatcher>>,
    /// A bare `*` matches exactly one label, as the reference does.
    single_label: bool,
    warnings: Vec<String>,
}

impl DomainSet {
    pub fn builder() -> DomainSetBuilder {
        DomainSetBuilder::default()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.descendants.is_empty()
            && self.suffix_globs.is_empty()
            && self.wildcard.is_empty()
            && self.label_globs.is_empty()
            && self.globs.is_empty()
            && self.geosites.is_empty()
            && self.rule_sets.is_empty()
            && !self.single_label
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn matches(&self, domain: &str) -> bool {
        let mut buffer = [0; MAX_HOSTNAME_BYTES];
        let domain = normalize(domain, &mut buffer);
        if domain.is_empty() || domain.split('.').any(str::is_empty) {
            return false;
        }
        if self.single_label && !domain.contains('.') {
            return true;
        }
        let domain_labels = label_count(&domain);
        if self.exact.contains(domain.as_ref()) {
            return true;
        }

        // `+.example.com` matches example.com and every subdomain.
        let mut suffix = domain.as_ref();
        loop {
            if self.suffix.contains(suffix)
                || (suffix.len() != domain.len() && self.descendants.contains(suffix))
            {
                return true;
            }
            match suffix.split_once('.') {
                Some((_, rest)) => suffix = rest,
                None => break,
            }
        }

        if let Some((_, rest)) = domain.split_once('.')
            && self.wildcard.contains(rest)
        {
            return true;
        }

        if self
            .label_globs
            .get(&domain_labels)
            .is_some_and(|globs| globs.iter().any(|glob| glob.matches(&domain)))
        {
            return true;
        }

        self.suffix_globs
            .iter()
            .any(|pattern| glob_matches(pattern, &domain))
            || self
                .globs
                .iter()
                .any(|pattern| wildcard_match(pattern.as_bytes(), domain.as_bytes()))
            || self
                .geosites
                .iter()
                .chain(&self.rule_sets)
                .any(|matcher| matcher.matches(&domain))
    }
}

#[derive(Debug, Default)]
pub struct DomainSetBuilder {
    patterns: Vec<String>,
    geosites: HashMap<String, Arc<DomainMatcher>>,
    rule_sets: HashMap<String, Arc<DomainMatcher>>,
}

impl DomainSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_pattern(&mut self, pattern: impl Into<String>) -> &mut Self {
        self.patterns.push(pattern.into());
        self
    }

    /// Supply the compiled matcher for a `geosite:CODE` pattern. The caller
    /// compiles the geosite database once before constructing the resolver.
    pub fn define_geosite(
        &mut self,
        code: impl Into<String>,
        matcher: Arc<DomainMatcher>,
    ) -> &mut Self {
        self.geosites
            .insert(code.into().trim().to_ascii_lowercase(), matcher);
        self
    }

    /// Supply an immutable provider matcher for `rule-set:NAME`. Names are
    /// case-sensitive and never share the geosite namespace.
    pub fn define_rule_set(
        &mut self,
        name: impl Into<String>,
        matcher: Arc<DomainMatcher>,
    ) -> &mut Self {
        self.rule_sets.insert(name.into(), matcher);
        self
    }

    pub fn build(self) -> Result<DomainSet, DnsError> {
        let mut set = DomainSet::default();
        for raw in self.patterns {
            let pattern = raw.trim();
            if pattern.is_empty() {
                set.warnings
                    .push("empty DNS domain pattern was skipped".to_string());
                continue;
            }
            let classified = pattern.trim_end_matches('.');
            if classified.is_empty() {
                set.warnings
                    .push("empty DNS domain pattern was skipped".to_string());
                continue;
            }
            if let Some(name) = strip_rule_set_prefix(pattern) {
                set.rule_sets.push(rule_set_matcher(
                    &self.rule_sets,
                    name,
                    "dns.fake-ip-filter",
                )?);
            } else if let Some(code) = pattern.strip_prefix("geosite:") {
                let code = code.trim().to_ascii_lowercase();
                match self.geosites.get(&code) {
                    Some(matcher) if !matcher.is_empty() => {
                        set.geosites.push(Arc::clone(matcher));
                    }
                    Some(_) => set.warnings.push(format!(
                        "geosite code `{code}` has an empty expansion and was skipped"
                    )),
                    None => set.warnings.push(format!(
                        "geosite code `{code}` was not supplied and its pattern was skipped"
                    )),
                }
            } else if let Some(suffix) = pattern
                .strip_prefix("+.")
                .or_else(|| pattern.strip_prefix('.'))
            {
                let suffix = normalize_pattern(suffix);
                if suffix.is_empty() {
                    set.warnings
                        .push(format!("invalid suffix pattern `{pattern}` was skipped"));
                } else if is_whole_label_wildcard(&suffix) {
                    set.suffix_globs.push(normalize_labels(classified));
                } else if pattern.starts_with('.') {
                    set.descendants.insert(suffix);
                } else {
                    set.suffix.insert(suffix);
                }
            } else if classified == "*" {
                set.single_label = true;
            } else if is_whole_label_wildcard(classified) {
                if let Some(suffix) = classified.strip_prefix("*.")
                    && !suffix.contains('*')
                {
                    let suffix = normalize_pattern(suffix);
                    if suffix.is_empty() {
                        set.warnings
                            .push(format!("invalid wildcard pattern `{pattern}` was skipped"));
                    } else {
                        set.wildcard.insert(suffix);
                    }
                } else {
                    let normalized = normalize_pattern(pattern);
                    let labels = normalized
                        .split('.')
                        .map(|label| (label != "*").then(|| label.to_string()))
                        .collect::<Vec<_>>();
                    set.label_globs
                        .entry(labels.len())
                        .or_default()
                        .push(LabelGlob { labels });
                }
            } else if classified.starts_with("*.") {
                // Partial-label wildcards are not whole-label patterns and keep
                // their previous non-matching behavior.
            } else if pattern.contains('*') {
                let glob = normalize_pattern(pattern);
                if glob.is_empty() {
                    set.warnings
                        .push(format!("invalid glob pattern `{pattern}` was skipped"));
                } else {
                    set.globs.push(glob);
                }
            } else {
                let exact = normalize_pattern(pattern);
                if exact.is_empty() {
                    set.warnings
                        .push(format!("invalid exact pattern `{pattern}` was skipped"));
                } else {
                    set.exact.insert(exact);
                }
            }
        }
        Ok(set)
    }
}

type MatchedServers = (usize, Arc<NameserverSet>);

/// Ordered `nameserver-policy` rules. The first rule whose pattern matches
/// wins, so matching collects the smallest rule index from the exact, suffix,
/// wildcard, glob, and compiled geosite candidates.
#[derive(Debug, Default)]
pub struct PolicySet {
    exact: HashMap<String, MatchedServers>,
    suffix: HashMap<String, MatchedServers>,
    descendants: HashMap<String, MatchedServers>,
    wildcard: HashMap<String, MatchedServers>,
    label_globs: Vec<(usize, String, Arc<NameserverSet>)>,
    globs: Vec<(usize, String, Arc<NameserverSet>)>,
    matchers: Vec<(usize, Arc<DomainMatcher>, Arc<NameserverSet>)>,
    warnings: Vec<String>,
}

impl PolicySet {
    pub fn builder() -> PolicySetBuilder {
        PolicySetBuilder::default()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.descendants.is_empty()
            && self.label_globs.is_empty()
            && self.wildcard.is_empty()
            && self.globs.is_empty()
            && self.matchers.is_empty()
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn match_domain(&self, domain: &str) -> Option<Arc<NameserverSet>> {
        let mut buffer = [0; MAX_HOSTNAME_BYTES];
        let domain = normalize(domain, &mut buffer);
        if domain.is_empty() || domain.split('.').any(str::is_empty) {
            return None;
        }
        let mut best: Option<MatchedServers> = None;

        if let Some((index, servers)) = self.exact.get(domain.as_ref()) {
            update_best(&mut best, *index, servers);
        }

        let mut suffix = domain.as_ref();
        loop {
            if let Some((index, servers)) = self.suffix.get(suffix) {
                update_best(&mut best, *index, servers);
            }
            if suffix.len() != domain.len()
                && let Some((index, servers)) = self.descendants.get(suffix)
            {
                update_best(&mut best, *index, servers);
            }
            match suffix.split_once('.') {
                Some((_, rest)) => suffix = rest,
                None => break,
            }
        }

        if let Some((_, rest)) = domain.split_once('.')
            && let Some((index, servers)) = self.wildcard.get(rest)
        {
            update_best(&mut best, *index, servers);
        }
        for (index, pattern, servers) in &self.label_globs {
            if glob_matches(pattern, &domain) {
                update_best(&mut best, *index, servers);
            }
        }

        for (index, pattern, servers) in &self.globs {
            if wildcard_match(pattern.as_bytes(), domain.as_bytes()) {
                update_best(&mut best, *index, servers);
            }
        }

        // These candidates are stored in configured order.
        for (index, matcher, servers) in &self.matchers {
            if best
                .as_ref()
                .is_some_and(|(best_index, _)| best_index <= index)
            {
                break;
            }
            if matcher.matches(&domain) {
                return Some(Arc::clone(servers));
            }
        }

        best.map(|(_, servers)| servers)
    }
}

fn update_best(best: &mut Option<MatchedServers>, index: usize, servers: &Arc<NameserverSet>) {
    if best
        .as_ref()
        .is_none_or(|(best_index, _)| index < *best_index)
    {
        *best = Some((index, Arc::clone(servers)));
    }
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pattern_index, mut text_index) = (0usize, 0usize);
    let mut star = None;
    let mut star_text = 0usize;

    while text_index < text.len() {
        if pattern_index < pattern.len() && pattern[pattern_index] == text[text_index] {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star = Some(pattern_index);
            pattern_index += 1;
            star_text = text_index;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn strip_rule_set_prefix(pattern: &str) -> Option<&str> {
    pattern
        .get(..9)
        .filter(|prefix| prefix.eq_ignore_ascii_case("rule-set:"))
        .map(|_| &pattern[9..])
}

fn rule_set_matcher(
    matchers: &HashMap<String, Arc<DomainMatcher>>,
    name: &str,
    context: &str,
) -> Result<Arc<DomainMatcher>, DnsError> {
    if name.is_empty() {
        return Err(DnsError::Config(format!(
            "{context}: rule-set name is empty"
        )));
    }
    let matcher = matchers.get(name).ok_or_else(|| {
        DnsError::Config(format!("{context}: rule-set `{name}` is not available"))
    })?;
    if matcher.is_empty() {
        return Err(DnsError::Config(format!(
            "{context}: rule-set `{name}` is empty"
        )));
    }
    Ok(Arc::clone(matcher))
}

#[derive(Debug, Default)]
pub struct PolicySetBuilder {
    rules: Vec<(String, Arc<NameserverSet>)>,
    geosites: HashMap<String, Arc<DomainMatcher>>,
    rule_sets: HashMap<String, Arc<DomainMatcher>>,
}

impl PolicySetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(
        &mut self,
        pattern: impl Into<String>,
        servers: Arc<NameserverSet>,
    ) -> &mut Self {
        self.rules.push((pattern.into(), servers));
        self
    }

    pub fn define_geosite(
        &mut self,
        code: impl Into<String>,
        matcher: Arc<DomainMatcher>,
    ) -> &mut Self {
        self.geosites
            .insert(code.into().trim().to_ascii_lowercase(), matcher);
        self
    }

    /// Supply an immutable provider matcher for `rule-set:NAME`. Names are
    /// case-sensitive and never share the geosite namespace.
    pub fn define_rule_set(
        &mut self,
        name: impl Into<String>,
        matcher: Arc<DomainMatcher>,
    ) -> &mut Self {
        self.rule_sets.insert(name.into(), matcher);
        self
    }

    pub fn build(self) -> Result<PolicySet, DnsError> {
        let mut set = PolicySet::default();
        for (index, (raw, servers)) in self.rules.into_iter().enumerate() {
            let pattern = raw.trim();
            if pattern.is_empty() {
                set.warnings
                    .push("empty nameserver-policy pattern was skipped".to_string());
                continue;
            }
            if let Some(name) = strip_rule_set_prefix(pattern) {
                set.matchers.push((
                    index,
                    rule_set_matcher(&self.rule_sets, name, "dns.nameserver-policy")?,
                    Arc::clone(&servers),
                ));
            } else if let Some(code) = pattern.strip_prefix("geosite:") {
                let code = code.trim().to_ascii_lowercase();
                match self.geosites.get(&code) {
                    Some(matcher) if !matcher.is_empty() => {
                        set.matchers
                            .push((index, Arc::clone(matcher), Arc::clone(&servers)))
                    }
                    Some(_) => set.warnings.push(format!(
                        "nameserver-policy geosite `{code}` has an empty expansion and was skipped"
                    )),
                    None => set.warnings.push(format!(
                        "nameserver-policy geosite `{code}` was not supplied and was skipped"
                    )),
                }
            } else if let Some(suffix) = pattern
                .strip_prefix("+.")
                .or_else(|| pattern.strip_prefix('.'))
            {
                let suffix = normalize_pattern(suffix);
                if suffix.is_empty() {
                    set.warnings.push(format!(
                        "invalid nameserver-policy suffix `{pattern}` was skipped"
                    ));
                } else if is_whole_label_wildcard(&suffix) {
                    set.label_globs.push((
                        index,
                        normalize_labels(pattern.trim_end_matches('.')),
                        servers,
                    ));
                } else if pattern.starts_with('.') {
                    set.descendants.entry(suffix).or_insert((index, servers));
                } else {
                    set.suffix
                        .entry(suffix)
                        .or_insert_with(|| (index, Arc::clone(&servers)));
                }
            } else if let Some(suffix) = pattern.strip_prefix("*.")
                && !suffix.contains('*')
            {
                let suffix = normalize_pattern(suffix);
                if suffix.is_empty() {
                    set.warnings.push(format!(
                        "invalid nameserver-policy wildcard `{pattern}` was skipped"
                    ));
                } else {
                    set.wildcard
                        .entry(suffix)
                        .or_insert_with(|| (index, Arc::clone(&servers)));
                }
            } else if pattern.contains('*') {
                let glob = normalize_pattern(pattern);
                if glob.is_empty() {
                    set.warnings.push(format!(
                        "invalid nameserver-policy glob `{pattern}` was skipped"
                    ));
                } else if is_whole_label_wildcard(&glob) {
                    set.label_globs.push((index, glob, servers));
                } else {
                    set.globs.push((index, glob, Arc::clone(&servers)));
                }
            } else {
                let exact = normalize_pattern(pattern);
                if exact.is_empty() {
                    set.warnings.push(format!(
                        "invalid nameserver-policy pattern `{pattern}` was skipped"
                    ));
                } else {
                    set.exact
                        .entry(exact)
                        .or_insert_with(|| (index, Arc::clone(&servers)));
                }
            }
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use crate::upstream::{Nameserver, NameserverKind};

    use super::*;

    fn servers(ip: [u8; 4]) -> Arc<NameserverSet> {
        NameserverSet::new(vec![Nameserver {
            kind: NameserverKind::Udp(SocketAddr::from((ip, 53))),
            proxy: None,
            rules: false,
        }])
    }

    fn suffix_matcher(suffixes: &[&str]) -> Arc<DomainMatcher> {
        let mut matcher = DomainMatcher::new();
        for suffix in suffixes {
            matcher.push_suffix(*suffix);
        }
        Arc::new(matcher.build())
    }

    #[test]
    fn domain_set_matches_all_pattern_kinds() {
        let mut builder = DomainSet::builder();
        builder.add_pattern("exact.example");
        builder.add_pattern("+.suffix.example");
        builder.add_pattern("*.wild.example");
        builder.add_pattern("time.*.com");
        builder.define_geosite("cn", suffix_matcher(&["cn", "qq.com"]));
        builder.add_pattern("geosite:cn");
        let set = builder.build().expect("domain set");
        assert!(set.warnings().is_empty());

        assert!(set.matches("exact.example"));
        assert!(set.matches("EXACT.EXAMPLE."));
        assert!(!set.matches("sub.exact.example"));

        assert!(set.matches("suffix.example"));
        assert!(set.matches("a.b.suffix.example"));
        assert!(!set.matches("notsuffix.example"));

        assert!(!set.matches("wild.example"));
        assert!(set.matches("a.wild.example"));
        assert!(!set.matches("a.b.wild.example"));

        assert!(set.matches("time.windows.com"));
        assert!(set.matches("time.apple.com"));
        assert!(!set.matches("time.a.windows.com"));
        assert!(!set.matches("time.com"));
        assert!(!set.matches("ntp.windows.com"));

        assert!(set.matches("cn"));
        assert!(set.matches("www.qq.com"));
        assert!(!set.matches("notcn"));
    }

    #[test]
    fn bare_star_matches_only_single_label_names() {
        let mut builder = DomainSet::builder();
        builder.add_pattern("*");
        builder.add_pattern("+.lan");
        let set = builder.build().expect("domain set");
        assert!(set.warnings().is_empty());
        assert!(!set.is_empty());
        assert!(set.matches("printer"));
        assert!(set.matches("PRINTER."));
        assert!(!set.matches("example.com"));
        assert!(!set.matches("www.example.com"));
        assert!(set.matches("printer.lan"));
        assert!(set.matches("a.printer.lan"));
        assert!(!set.matches(""));

        let mut only_star = DomainSet::builder();
        only_star.add_pattern("*");
        assert!(!only_star.build().expect("domain set").is_empty());
    }

    #[test]
    fn whole_label_wildcards_match_exactly_one_label() {
        let mut builder = DomainSet::builder();
        builder.add_pattern("*.example");
        builder.add_pattern("*.example.");
        builder.add_pattern("time.*.com");
        builder.add_pattern("time.*.com.");
        builder.add_pattern("foo.*.bar.*.com");
        builder.add_pattern("*.lan");
        let set = builder.build().expect("domain set");

        assert!(set.matches("one.example"));
        assert!(set.matches("ONE.EXAMPLE."));
        assert!(!set.matches("example"));
        assert!(!set.matches("a.b.example"));
        assert!(!set.matches(".example"));

        assert!(set.matches("time.now.com"));
        assert!(!set.matches("time.a.now.com"));
        assert!(!set.matches("time.com"));
        assert!(!set.matches("time..com"));

        assert!(set.matches("foo.one.bar.two.com"));
        assert!(!set.matches("foo.one.two.bar.three.com"));

        assert!(set.matches("printer.lan"));
        assert!(!set.matches("a.b.lan"));
        assert!(!set.matches("lan"));
        assert!(!set.matches("other.test"));

        let mut invalid = DomainSet::builder();
        invalid.add_pattern("*..example");
        invalid.add_pattern("time..*.com");
        let invalid = invalid.build().expect("domain set");
        assert!(!invalid.matches("a.example"));
        assert!(!invalid.matches("time.a.com"));
        assert!(!invalid.matches(".example"));
        assert!(!invalid.matches("time..com"));
    }

    #[test]
    fn missing_geosite_is_skipped_with_a_warning() {
        let mut builder = DomainSet::builder();
        builder.add_pattern("geosite:missing");
        let set = builder.build().expect("domain set");
        assert!(set.is_empty());
        assert_eq!(set.warnings().len(), 1);
        assert!(!set.matches("example.com"));
    }

    #[test]
    fn policy_first_match_wins_across_pattern_kinds() {
        let suffix = servers([192, 0, 2, 1]);
        let exact = servers([192, 0, 2, 2]);
        let wildcard = servers([192, 0, 2, 3]);

        let mut builder = PolicySet::builder();
        builder.add_rule("+.example.com", Arc::clone(&suffix));
        builder.add_rule("www.example.com", Arc::clone(&exact));
        builder.add_rule("*.user.example.com", Arc::clone(&wildcard));
        let policy = builder.build().expect("policy");

        let matched = policy
            .match_domain("www.example.com")
            .expect("suffix rule matches first");
        assert_eq!(matched.id(), suffix.id());
        assert_eq!(
            policy
                .match_domain("a.user.example.com")
                .expect("suffix still first")
                .id(),
            suffix.id()
        );
        assert_eq!(
            policy
                .match_domain("example.com")
                .expect("suffix matches apex")
                .id(),
            suffix.id()
        );
        assert!(policy.match_domain("other.test").is_none());
    }

    #[test]
    fn policy_wildcard_does_not_match_the_apex() {
        let wildcard = servers([192, 0, 2, 3]);
        let mut builder = PolicySet::builder();
        builder.add_rule("*.example.com", wildcard);
        let policy = builder.build().expect("policy");
        assert!(policy.match_domain("a.example.com").is_some());
        assert!(policy.match_domain("example.com").is_none());
    }

    #[test]
    fn policy_geosite_expands_as_a_suffix() {
        let cn = servers([192, 0, 2, 4]);
        let mut builder = PolicySet::builder();
        builder.define_geosite("cn", suffix_matcher(&["cn", "qq.com"]));
        builder.add_rule("geosite:cn", Arc::clone(&cn));
        let policy = builder.build().expect("policy");
        assert!(policy.warnings().is_empty());
        assert_eq!(
            policy.match_domain("www.qq.com").expect("match").id(),
            cn.id()
        );
        assert_eq!(policy.match_domain("a.cn").expect("match").id(), cn.id());
        assert!(policy.match_domain("com").is_none());
    }

    #[test]
    fn policy_geosite_preserves_exact_and_keyword_entries() {
        let mut matcher = DomainMatcher::new();
        matcher.push_exact("full.example");
        matcher.push_keyword("keyword");
        let cn = servers([192, 0, 2, 4]);
        let mut builder = PolicySet::builder();
        builder.define_geosite("cn", Arc::new(matcher.build()));
        builder.add_rule("geosite:cn", Arc::clone(&cn));
        let policy = builder.build().expect("policy");

        assert_eq!(
            policy.match_domain("full.example").expect("exact").id(),
            cn.id()
        );
        assert!(policy.match_domain("sub.full.example").is_none());
        assert_eq!(
            policy
                .match_domain("cdn.keyword.example")
                .expect("keyword")
                .id(),
            cn.id()
        );
    }

    #[test]
    fn policy_geosite_stays_one_compact_rule() {
        let mut matcher = DomainMatcher::new();
        for index in 0..10_000 {
            matcher.push_suffix(format!("d{index}.example"));
        }
        let cn = servers([192, 0, 2, 4]);
        let mut builder = PolicySet::builder();
        builder.define_geosite("cn", Arc::new(matcher.build()));
        builder.add_rule("geosite:cn", Arc::clone(&cn));
        let policy = builder.build().expect("policy");

        assert_eq!(policy.matchers.len(), 1);
        assert!(policy.suffix.is_empty());
        assert_eq!(
            policy
                .match_domain("www.d9999.example")
                .expect("compiled geosite match")
                .id(),
            cn.id()
        );
    }

    #[test]
    fn policy_geosite_ordering_uses_rule_index() {
        let geosite = servers([192, 0, 2, 4]);
        let exact = servers([192, 0, 2, 2]);

        let matcher = DomainMatcher::new()
            .build_with_regexes([r"^www\.example\.com$"])
            .expect("compile regex-only geosite");
        let matcher = Arc::new(matcher);
        let mut builder = PolicySet::builder();
        builder.define_geosite("cn", Arc::clone(&matcher));
        builder.add_rule("geosite:cn", Arc::clone(&geosite));
        builder.add_rule("www.example.com", Arc::clone(&exact));
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy
                .match_domain("www.example.com")
                .expect("geosite first")
                .id(),
            geosite.id()
        );

        let mut builder = PolicySet::builder();
        builder.define_geosite("cn", Arc::clone(&matcher));
        builder.add_rule("www.example.com", Arc::clone(&exact));
        builder.add_rule("geosite:cn", geosite);
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy
                .match_domain("www.example.com")
                .expect("exact first")
                .id(),
            exact.id()
        );
    }

    #[test]
    fn policy_matches_middle_glob_patterns() {
        let time = servers([192, 0, 2, 6]);
        let mut builder = PolicySet::builder();
        builder.add_rule("time.*.com", Arc::clone(&time));
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy
                .match_domain("time.windows.com")
                .expect("glob match")
                .id(),
            time.id()
        );
        assert!(policy.match_domain("ntp.windows.com").is_none());
    }

    #[test]
    fn policy_missing_geosite_is_skipped() {
        let fallback = servers([192, 0, 2, 5]);
        let mut builder = PolicySet::builder();
        builder.add_rule("geosite:missing", fallback);
        let policy = builder.build().expect("policy");
        assert!(policy.is_empty());
        assert_eq!(policy.warnings().len(), 1);
    }

    #[test]
    fn policy_rule_set_is_case_sensitive_and_fails_closed() {
        let blocked = servers([192, 0, 2, 7]);
        let mut builder = PolicySet::builder();
        builder.define_rule_set("Names", suffix_matcher(&["blocked.test"]));
        builder.add_rule("Rule-Set:Names", Arc::clone(&blocked));
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy.match_domain("www.blocked.test").expect("match").id(),
            blocked.id()
        );

        let mut missing = PolicySet::builder();
        missing.add_rule("rule-set:names", Arc::clone(&blocked));
        assert!(missing.build().is_err());

        let mut empty_name = PolicySet::builder();
        empty_name.add_rule("rule-set:", Arc::clone(&blocked));
        assert!(empty_name.build().is_err());

        let mut empty_matcher = PolicySet::builder();
        empty_matcher.define_rule_set("names", Arc::new(DomainMatcher::new().build()));
        empty_matcher.add_rule("rule-set:names", blocked);
        assert!(empty_matcher.build().is_err());
    }

    #[test]
    fn policy_rule_set_preserves_order_with_geosite_and_patterns() {
        let exact = servers([192, 0, 2, 1]);
        let rule_set = servers([192, 0, 2, 2]);
        let geosite = servers([192, 0, 2, 3]);
        let matcher = suffix_matcher(&["www.example.com"]);

        let mut builder = PolicySet::builder();
        builder.define_rule_set("providers", Arc::clone(&matcher));
        builder.define_geosite("cn", Arc::clone(&matcher));
        builder.add_rule("www.example.com", Arc::clone(&exact));
        builder.add_rule("rule-set:providers", Arc::clone(&rule_set));
        builder.add_rule("geosite:cn", Arc::clone(&geosite));
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy.match_domain("www.example.com").expect("exact").id(),
            exact.id()
        );

        let mut builder = PolicySet::builder();
        builder.define_rule_set("providers", matcher);
        builder.define_geosite("cn", suffix_matcher(&["www.example.com"]));
        builder.add_rule("rule-set:providers", Arc::clone(&rule_set));
        builder.add_rule("www.example.com", exact);
        builder.add_rule("geosite:cn", geosite);
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy
                .match_domain("www.example.com")
                .expect("rule-set first")
                .id(),
            rule_set.id()
        );

        let provider = servers([192, 0, 2, 4]);
        let mut builder = PolicySet::builder();
        builder.define_rule_set("cn", suffix_matcher(&["provider.test"]));
        builder.define_geosite("cn", suffix_matcher(&["geosite.test"]));
        builder.add_rule("rule-set:cn", Arc::clone(&provider));
        let policy = builder.build().expect("policy");
        assert_eq!(
            policy
                .match_domain("provider.test")
                .expect("provider matcher")
                .id(),
            provider.id()
        );
        assert!(policy.match_domain("geosite.test").is_none());
    }

    #[test]
    fn fake_filter_rule_set_matches_and_replaces() {
        let mut builder = DomainSet::builder();
        builder.define_rule_set("names", suffix_matcher(&["blocked.test"]));
        builder.add_pattern("rule-set:names");
        let filter = builder.build().expect("filter");
        assert!(filter.matches("blocked.test"));
        assert!(!filter.matches("allowed.test"));

        let mut builder = DomainSet::builder();
        builder.define_rule_set("names", suffix_matcher(&["allowed.test"]));
        builder.add_pattern("rule-set:Names");
        assert!(builder.build().is_err());

        let mut builder = DomainSet::builder();
        builder.define_rule_set("names", suffix_matcher(&["allowed.test"]));
        builder.add_pattern("rule-set:names");
        let filter = builder.build().expect("filter");
        assert!(filter.matches("allowed.test"));
        assert!(!filter.matches("blocked.test"));
    }
}
