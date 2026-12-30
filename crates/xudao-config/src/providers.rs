use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::{DomainMatcher, IpMatcher, Rule, RuleSetBehavior, RuleSetMatcher};

use crate::error::ConfigError;
use crate::fetch::{HttpCacheKind, http_provider_cache_path, resolve_path};
use crate::model::{DnsConfig, ProxyProviderKind, RuleProvider, RuleProviderCache};
use crate::provider_files::ProviderFiles;
use crate::refresh::MIN_PROVIDER_REFRESH_INTERVAL_SECS;
use crate::stream_transport::StringOrList;

mod mrs;

const MAX_PROVIDER_ENTRIES: usize = 500_000;
const MAX_ENTRY_BYTES: usize = 4096;
const MAX_DNS_RULE_SETS: usize = 256;
const MAX_DNS_RULE_SET_REFERENCES: usize = 4096;
const MAX_DNS_RULE_SET_REFERENCE_BYTES: usize = 256 * 1024;
const MAX_DNS_CLASSICAL_KEYWORDS: usize = 256;
const MAX_DNS_CLASSICAL_KEYWORD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderBehavior {
    Domain,
    IpCidr,
    Classical,
}

impl ProviderBehavior {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("domain") {
            Some(Self::Domain)
        } else if value.eq_ignore_ascii_case("ipcidr") || value.eq_ignore_ascii_case("ip-cidr") {
            Some(Self::IpCidr)
        } else if value.eq_ignore_ascii_case("classical") {
            Some(Self::Classical)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderFormat {
    Yaml,
    Text,
    Mrs,
}

impl ProviderFormat {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("yaml") {
            Some(Self::Yaml)
        } else if value.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else if value.eq_ignore_ascii_case("mrs") {
            Some(Self::Mrs)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
            Self::Mrs => "mrs",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RuleProviderInput {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) behavior: String,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) url: Option<String>,
    #[serde(default)]
    pub(crate) interval: Option<u64>,
    #[serde(default)]
    pub(crate) format: Option<String>,
    #[serde(default)]
    pub(crate) header: BTreeMap<String, StringOrList>,
    #[serde(default)]
    pub(crate) proxy: Option<String>,
    #[serde(default)]
    pub(crate) payload: Option<Vec<serde_yaml_ng::Value>>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, serde::de::IgnoredAny>,
}

pub(crate) fn normalize_headers(
    headers: BTreeMap<String, StringOrList>,
) -> BTreeMap<String, Vec<String>> {
    headers
        .into_iter()
        .map(|(name, values)| (name, values.into_vec()))
        .collect()
}

fn yaml_value_kind(value: &serde_yaml_ng::Value) -> &'static str {
    match value {
        serde_yaml_ng::Value::Null => "null",
        serde_yaml_ng::Value::Bool(_) => "boolean",
        serde_yaml_ng::Value::Number(_) => "number",
        serde_yaml_ng::Value::String(_) => "string",
        serde_yaml_ng::Value::Sequence(_) => "sequence",
        serde_yaml_ng::Value::Mapping(_) => "mapping",
        serde_yaml_ng::Value::Tagged(_) => "tagged value",
    }
}

pub(crate) fn warn_provider_interval(
    kind: &str,
    name: &str,
    interval: Option<u64>,
    warnings: &mut Vec<String>,
) {
    match interval {
        Some(0) => warnings.push(format!(
            "{kind} `{name}` interval is zero; automatic refresh is disabled"
        )),
        Some(interval) if interval < MIN_PROVIDER_REFRESH_INTERVAL_SECS => warnings.push(format!(
            "{kind} `{name}` interval {interval}s is below the minimum of \
             {MIN_PROVIDER_REFRESH_INTERVAL_SECS}s; automatic refresh uses \
             {MIN_PROVIDER_REFRESH_INTERVAL_SECS}s"
        )),
        _ => {}
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProviderSpec {
    pub kind: ProxyProviderKind,
    pub behavior: ProviderBehavior,
    pub format: ProviderFormat,
    pub url: Option<String>,
    pub interval_secs: Option<u64>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub proxy: Option<String>,
    /// Resolved local file or HTTP cache path.
    pub path: PathBuf,
    /// Declared entries for an inline provider.
    pub payload: Option<Arc<[String]>>,
}

#[derive(Debug)]
pub(crate) enum ProviderRules {
    Empty,
    Domain {
        matcher: Arc<DomainMatcher>,
        count: usize,
    },
    IpCidr {
        matcher: Arc<IpMatcher>,
        count: usize,
    },
    Classical(Vec<String>),
}

impl ProviderRules {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Domain { count, .. } | Self::IpCidr { count, .. } => *count,
            Self::Classical(values) => values.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RuleSetOptions {
    pub src: bool,
    pub no_resolve: bool,
}

#[derive(Default)]
pub(crate) struct ProviderSet {
    specs: BTreeMap<String, ProviderSpec>,
    loaded: BTreeMap<String, ProviderRules>,
    domain_matchers: BTreeMap<String, Arc<DomainMatcher>>,
}

impl ProviderSet {
    pub(crate) fn load(
        entries: BTreeMap<String, RuleProviderInput>,
        base: Option<&Path>,
        files: &mut ProviderFiles<'_>,
        warnings: &mut Vec<String>,
    ) -> Result<Self, ConfigError> {
        let mut providers = ProviderSet::default();
        for (name, provider) in entries {
            crate::warn_extra(
                warnings,
                &format!("rule provider `{name}`"),
                &provider.extra,
            );
            let inline = provider.kind.eq_ignore_ascii_case("inline");
            let behavior = ProviderBehavior::parse(&provider.behavior).ok_or_else(|| {
                ConfigError::Unsupported(format!(
                    "rule provider `{name}` uses unsupported behavior `{}`",
                    provider.behavior
                ))
            })?;
            let format = match provider.format.as_deref() {
                None => ProviderFormat::Yaml,
                Some(value) => ProviderFormat::parse(value).ok_or_else(|| {
                    ConfigError::Unsupported(format!(
                        "rule provider `{name}` uses unsupported format `{value}`"
                    ))
                })?,
            };
            if !inline && format == ProviderFormat::Mrs && behavior == ProviderBehavior::Classical {
                return Err(ConfigError::Unsupported(format!(
                    "rule provider `{name}` uses mrs with classical behavior; \
                     mrs supports domain or ipcidr [rule-provider-format]"
                )));
            }
            let headers = normalize_headers(provider.header);
            let (kind, resolved) = if provider.kind.eq_ignore_ascii_case("http") {
                let url = provider.url.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!("rule provider `{name}` is missing url"))
                })?;
                let resolved = http_provider_cache_path(
                    base,
                    HttpCacheKind::Rule,
                    provider.path.as_deref(),
                    provider.url.as_deref(),
                    &name,
                )?;
                files.open_http(
                    "rule provider",
                    &name,
                    provider.proxy.as_deref(),
                    url,
                    &resolved,
                    &headers,
                )?;
                (ProxyProviderKind::Http, resolved)
            } else if provider.kind.eq_ignore_ascii_case("file") {
                let path = provider.path.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!("rule provider `{name}` is missing path"))
                })?;
                if path.trim().is_empty() {
                    return Err(ConfigError::Invalid(format!(
                        "rule provider `{name}` path must not be empty"
                    )));
                }
                crate::provider_routes::validate_selector(
                    "rule provider",
                    &name,
                    ProxyProviderKind::File,
                    provider.proxy.as_deref(),
                )?;
                if provider.url.is_some() {
                    warnings.push(format!(
                        "rule provider `{name}` sets url on a file provider; url is ignored"
                    ));
                }
                (ProxyProviderKind::File, resolve_path(base, Path::new(path)))
            } else if inline {
                if provider.path.is_some() || provider.url.is_some() {
                    warnings.push(format!(
                        "rule provider `{name}` is inline; path and url are ignored"
                    ));
                }
                if provider.proxy.is_some() || provider.interval.is_some() {
                    warnings.push(format!(
                        "rule provider `{name}` is inline; refresh and download settings are ignored"
                    ));
                }
                // Inline payloads are typed entries, so format is ignored here
                // and never selects a decoder or a filesystem read.
                (ProxyProviderKind::Inline, PathBuf::new())
            } else {
                return Err(ConfigError::Unsupported(format!(
                    "rule provider `{name}` uses unsupported type `{}`; expected http, file or inline",
                    provider.kind
                )));
            };

            let payload = if kind == ProxyProviderKind::Inline {
                let entries = provider.payload.ok_or_else(|| {
                    ConfigError::Invalid(format!("rule provider `{name}` is missing payload"))
                })?;
                let mut entries_text = Vec::with_capacity(entries.len());
                for (index, entry) in entries.into_iter().enumerate() {
                    let text = match entry {
                        serde_yaml_ng::Value::String(value) => value,
                        // The reference accepts numeric scalars and rejects
                        // booleans, null and structured values.
                        serde_yaml_ng::Value::Number(value) => value.to_string(),
                        other => {
                            return Err(ConfigError::Invalid(format!(
                                "rule provider `{name}` payload entry {} must be a string \
                                 or number, found {}",
                                index + 1,
                                yaml_value_kind(&other)
                            )));
                        }
                    };
                    entries_text.push(text);
                }
                Some(Arc::from(entries_text))
            } else {
                if provider.payload.is_some() {
                    return Err(ConfigError::Invalid(format!(
                        "rule provider `{name}` sets payload without inline type"
                    )));
                }
                None
            };
            if kind != ProxyProviderKind::Inline {
                warn_provider_interval("rule provider", &name, provider.interval, warnings);
            }
            let (url, interval_secs, headers) = match kind {
                ProxyProviderKind::Http => (provider.url, provider.interval, headers),
                ProxyProviderKind::File => (None, provider.interval, BTreeMap::new()),
                ProxyProviderKind::Inline => (None, None, BTreeMap::new()),
            };
            let proxy = match kind {
                ProxyProviderKind::Inline => None,
                _ => provider.proxy,
            };

            providers.insert(
                name,
                ProviderSpec {
                    kind,
                    behavior,
                    format,
                    url,
                    interval_secs,
                    headers,
                    proxy,
                    path: resolved,
                    payload,
                },
            )?;
        }

        Ok(providers)
    }

    pub fn insert(&mut self, name: String, spec: ProviderSpec) -> Result<(), ConfigError> {
        if name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "rule provider name must not be empty".to_string(),
            ));
        }
        self.specs.insert(name, spec);
        Ok(())
    }

    /// Metadata for the control API, including the loaded rule count.
    pub fn metadata(&self) -> BTreeMap<String, RuleProvider> {
        self.specs
            .iter()
            .map(|(name, spec)| {
                let rule_count = self.loaded.get(name).map(ProviderRules::len).unwrap_or(0);
                (
                    name.clone(),
                    RuleProvider {
                        kind: spec.kind,
                        behavior: spec.behavior.as_str().to_string(),
                        format: spec.format.as_str().to_string(),
                        rule_count,
                    },
                )
            })
            .collect()
    }

    /// Refresh specs for scheduled provider updates.
    ///
    /// HTTP providers retain the URL and headers; file providers retain the
    /// resolved local path. Unlike [`Self::metadata`], these are not exposed
    /// through the control API.
    pub fn refresh_specs(&self) -> BTreeMap<String, RuleProviderCache> {
        self.specs
            .iter()
            // Inline payloads have no origin to watch or download.
            .filter(|(_, spec)| spec.kind != ProxyProviderKind::Inline)
            .map(|(name, spec)| {
                (
                    name.clone(),
                    RuleProviderCache {
                        kind: spec.kind,
                        url: spec.url.clone(),
                        path: spec.path.clone(),
                        interval_secs: spec.interval_secs,
                        headers: spec.headers.clone(),
                        proxy: spec.proxy.clone(),
                    },
                )
            })
            .collect()
    }

    #[cfg(test)]
    fn expand(&mut self, name: &str, target: &str) -> Result<Vec<Rule>, ConfigError> {
        self.expand_with_files(&ProviderFiles::load(None), name, target)
    }

    pub(crate) fn validate_unused(&self, files: &ProviderFiles<'_>) -> Result<(), ConfigError> {
        for (name, spec) in &self.specs {
            if (matches!(
                spec.kind,
                ProxyProviderKind::Http | ProxyProviderKind::Inline
            ) || files.embedded())
                && !self.loaded.contains_key(name)
            {
                load_provider(files, name, spec)?.validate_unused(name)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn expand_with_files(
        &mut self,
        files: &ProviderFiles<'_>,
        name: &str,
        target: &str,
    ) -> Result<Vec<Rule>, ConfigError> {
        self.expand_with_options(files, name, target, RuleSetOptions::default())
    }

    pub(crate) fn expand_with_options(
        &mut self,
        files: &ProviderFiles<'_>,
        name: &str,
        target: &str,
        options: RuleSetOptions,
    ) -> Result<Vec<Rule>, ConfigError> {
        if target.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "rule-set target must not be empty".to_string(),
            ));
        }
        if !self.loaded.contains_key(name) {
            let spec = self.specs.get(name).cloned().ok_or_else(|| {
                ConfigError::Invalid(format!("rule provider `{name}` is not defined"))
            })?;
            let rules = load_provider(files, name, &spec)?;
            self.loaded.insert(name.to_string(), rules);
        }
        let rules = self.loaded.get(name).ok_or_else(|| {
            ConfigError::Invalid(format!("rule provider `{name}` is not defined"))
        })?;

        rules.expand_with(name, target, options)
    }

    pub(crate) fn emitted_len(
        &mut self,
        files: &ProviderFiles<'_>,
        name: &str,
    ) -> Result<usize, ConfigError> {
        if !self.loaded.contains_key(name) {
            let spec = self.specs.get(name).cloned().ok_or_else(|| {
                ConfigError::Invalid(format!("rule provider `{name}` is not defined"))
            })?;
            let rules = load_provider(files, name, &spec)?;
            self.loaded.insert(name.to_string(), rules);
        }
        Ok(self.loaded.get(name).map_or(0, ProviderRules::emitted_len))
    }

    pub(crate) fn domain_matcher(
        &mut self,
        files: &ProviderFiles<'_>,
        name: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<DomainMatcher>, ConfigError> {
        if let Some(matcher) = self.domain_matchers.get(name) {
            return Ok(Arc::clone(matcher));
        }
        if !self.loaded.contains_key(name) {
            let spec = self.specs.get(name).cloned().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "rule provider `{name}` is not defined [dns-rule-set-missing]"
                ))
            })?;
            let rules = load_provider(files, name, &spec)?;
            self.loaded.insert(name.to_string(), rules);
        }
        let rules = self.loaded.get(name).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "rule provider `{name}` is not defined [dns-rule-set-missing]"
            ))
        })?;
        let matcher = rules.domain_matcher(name, warnings)?;
        self.domain_matchers
            .insert(name.to_string(), Arc::clone(&matcher));
        Ok(matcher)
    }
}

/// Bind every `rule-set:` reference in nameserver-policy and fake-ip-filter to
/// a compiled provider matcher and record DNS-only use for refresh scheduling.
pub(crate) fn resolve_dns_rule_sets(
    dns: &mut DnsConfig,
    providers: &mut ProviderSet,
    files: &ProviderFiles<'_>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, Arc<DomainMatcher>>, ConfigError> {
    let mut names = BTreeSet::new();
    let mut references = 0usize;
    let mut reference_bytes = 0usize;
    for pattern in dns.nameserver_policy.keys() {
        if let Some(name) = dns_rule_set_name(pattern) {
            charge_dns_reference(&mut references, &mut reference_bytes, name)?;
            names.insert(name.to_string());
        }
    }
    let filter = std::mem::take(&mut dns.fake_ip_filter);
    let mut expanded = Vec::with_capacity(filter.len());
    let mut emitted_refs = BTreeSet::new();
    for pattern in filter {
        if let Some(rest) = dns_rule_set_name(&pattern) {
            for token in rest.split(',') {
                let name = token.trim();
                if name.is_empty() {
                    return Err(ConfigError::Invalid(
                        "dns.fake-ip-filter contains an empty rule-set name \
                         [dns-rule-set-name]"
                            .into(),
                    ));
                }
                charge_dns_reference(&mut references, &mut reference_bytes, name)?;
                names.insert(name.to_string());
                let pattern = format!("rule-set:{name}");
                if emitted_refs.insert(pattern.clone()) {
                    expanded.push(pattern);
                }
            }
        } else {
            expanded.push(pattern);
        }
    }
    dns.fake_ip_filter = expanded;
    if names.len() > MAX_DNS_RULE_SETS {
        return Err(ConfigError::Invalid(format!(
            "DNS rule-set references exceed the {MAX_DNS_RULE_SETS}-provider limit \
             [dns-rule-set-limit]"
        )));
    }

    let mut matchers = BTreeMap::new();
    for name in names {
        let matcher = providers.domain_matcher(files, &name, warnings)?;
        files.inputs.borrow_mut().record_dns_use(&name);
        matchers.insert(name, matcher);
    }
    Ok(matchers)
}

fn charge_dns_reference(
    references: &mut usize,
    bytes: &mut usize,
    name: &str,
) -> Result<(), ConfigError> {
    *references = references.checked_add(1).ok_or_else(dns_reference_limit)?;
    *bytes = bytes
        .checked_add(name.len())
        .ok_or_else(dns_reference_limit)?;
    if *references > MAX_DNS_RULE_SET_REFERENCES || *bytes > MAX_DNS_RULE_SET_REFERENCE_BYTES {
        return Err(dns_reference_limit());
    }
    Ok(())
}

fn dns_reference_limit() -> ConfigError {
    ConfigError::Invalid(format!(
        "DNS rule-set references exceed the {MAX_DNS_RULE_SET_REFERENCES}-entry or \
         {MAX_DNS_RULE_SET_REFERENCE_BYTES}-byte limit [dns-rule-set-limit]"
    ))
}

fn dns_rule_set_name(pattern: &str) -> Option<&str> {
    let pattern = pattern.trim();
    pattern
        .get(..9)
        .filter(|prefix| prefix.eq_ignore_ascii_case("rule-set:"))
        .map(|_| &pattern[9..])
}

impl ProviderRules {
    pub(crate) fn emitted_len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Domain { .. } | Self::IpCidr { .. } => 1,
            Self::Classical(entries) => entries.len(),
        }
    }

    /// Build the immutable domain matcher used by DNS `rule-set:` patterns.
    /// Domain providers (including MRS and inline) reuse their compiled
    /// matcher; classical providers contribute only supported domain rules.
    pub(crate) fn domain_matcher(
        &self,
        name: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<DomainMatcher>, ConfigError> {
        match self {
            Self::Domain { matcher, .. } => {
                if matcher.is_empty() {
                    return Err(empty_dns_rule_set(name));
                }
                Ok(Arc::clone(matcher))
            }
            Self::IpCidr { .. } => Err(ConfigError::Unsupported(format!(
                "rule provider `{name}` has ipcidr behavior and cannot back a DNS rule-set \
                 [dns-rule-set-behavior]"
            ))),
            Self::Empty => Err(ConfigError::Invalid(format!(
                "rule provider `{name}` is unavailable for a DNS rule-set \
                 [dns-rule-set-unavailable]"
            ))),
            Self::Classical(entries) => {
                let mut matcher = DomainMatcher::new();
                let mut supported = 0usize;
                let mut ignored = 0usize;
                let mut keywords = 0usize;
                let mut keyword_bytes = 0usize;
                for (index, entry) in entries.iter().enumerate() {
                    let rule = parse_classical_entry(name, index, entry, crate::DIRECT)?;
                    match rule {
                        Rule::Domain { value, .. } => {
                            matcher.push_exact(value.to_ascii_lowercase());
                            supported += 1;
                        }
                        Rule::DomainSuffix { value, .. } => {
                            matcher.push_suffix(value.to_ascii_lowercase());
                            supported += 1;
                        }
                        Rule::DomainKeyword { value, .. } => {
                            let value = value.to_ascii_lowercase();
                            keywords += 1;
                            keyword_bytes =
                                keyword_bytes.checked_add(value.len()).ok_or_else(|| {
                                    unsupported_dns_rule(
                                        name,
                                        index,
                                        "a DOMAIN-KEYWORD beyond its bounded scan capacity",
                                    )
                                })?;
                            if keywords > MAX_DNS_CLASSICAL_KEYWORDS
                                || keyword_bytes > MAX_DNS_CLASSICAL_KEYWORD_BYTES
                            {
                                return Err(unsupported_dns_rule(
                                    name,
                                    index,
                                    "a DOMAIN-KEYWORD beyond its bounded scan capacity",
                                ));
                            }
                            matcher.push_keyword(value);
                            supported += 1;
                        }
                        Rule::DomainWildcard {
                            matcher: wildcard, ..
                        } => {
                            matcher.push_wildcard(wildcard).map_err(|_| {
                                unsupported_dns_rule(
                                    name,
                                    index,
                                    "a DOMAIN-WILDCARD beyond its bounded capacity",
                                )
                            })?;
                            supported += 1;
                        }
                        Rule::DomainRegex { .. } => {
                            return Err(unsupported_dns_rule(name, index, "DOMAIN-REGEX"));
                        }
                        Rule::RuleSet { .. } => {
                            return Err(unsupported_dns_rule(name, index, "a nested RULE-SET"));
                        }
                        Rule::GeoSite { .. } | Rule::GeoSiteSet { .. } => {
                            return Err(unsupported_dns_rule(name, index, "GEOSITE"));
                        }
                        Rule::And { .. } | Rule::Or { .. } | Rule::Not { .. } => {
                            return Err(unsupported_dns_rule(name, index, "logical rules"));
                        }
                        _ => ignored += 1,
                    }
                }
                if ignored > 0 {
                    warnings.push(format!(
                        "rule provider `{name}`: {ignored} non-domain entries ignored for DNS \
                         rule-set use"
                    ));
                }
                if supported == 0 {
                    return Err(empty_dns_rule_set(name));
                }
                Ok(Arc::new(matcher.build()))
            }
        }
    }

    pub(crate) fn validate_unused(&self, name: &str) -> Result<(), ConfigError> {
        if let Self::Classical(entries) = self {
            for (index, entry) in entries.iter().enumerate() {
                parse_classical_entry(name, index, entry, crate::DIRECT)?;
            }
        }
        Ok(())
    }

    pub(crate) fn expand_with(
        &self,
        name: &str,
        target: &str,
        options: RuleSetOptions,
    ) -> Result<Vec<Rule>, ConfigError> {
        match self {
            ProviderRules::Empty => Ok(Vec::new()),
            ProviderRules::Domain { matcher, .. } => Ok(vec![Rule::RuleSet {
                name: name.to_string(),
                behavior: RuleSetBehavior::Domain,
                matcher: RuleSetMatcher::Domain(Arc::clone(matcher)),
                target: target.to_string(),
            }]),
            ProviderRules::IpCidr { matcher, .. } => Ok(vec![Rule::RuleSet {
                name: name.to_string(),
                behavior: if options.src || options.no_resolve {
                    RuleSetBehavior::IpCidrNoResolve
                } else {
                    RuleSetBehavior::IpCidr
                },
                matcher: if options.src {
                    RuleSetMatcher::SrcIp(Arc::clone(matcher))
                } else {
                    RuleSetMatcher::Ip(Arc::clone(matcher))
                },
                target: target.to_string(),
            }]),
            ProviderRules::Classical(entries) => {
                let mut rules = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
                    let rule = parse_classical_entry(name, index, entry, target)?;
                    rules.push(if options.src || options.no_resolve {
                        options.apply(rule)
                    } else {
                        rule
                    });
                }
                Ok(rules)
            }
        }
    }
}

impl RuleSetOptions {
    // Classical rules are parsed before geo expansion. A source reference swaps
    // the tuple for the provider only and disables new destination lookups.
    fn apply(self, rule: Rule) -> Rule {
        let children =
            |rules: Vec<Rule>| rules.into_iter().map(|child| self.apply(child)).collect();
        match rule {
            Rule::And { rules, target } => Rule::And {
                rules: children(rules),
                target,
            },
            Rule::Or { rules, target } => Rule::Or {
                rules: children(rules),
                target,
            },
            Rule::Not { rules, target } => Rule::Not {
                rules: children(rules),
                target,
            },
            Rule::DstPort { value, target } if self.src => Rule::SrcPort { value, target },
            Rule::SrcPort { value, target } if self.src => Rule::DstPort { value, target },
            Rule::IpCidr { value, target, .. } if self.src => Rule::SrcIpCidr { value, target },
            Rule::SrcIpCidr { value, target } if self.src => Rule::IpCidr {
                value,
                target,
                no_resolve: true,
            },
            Rule::IpSuffix {
                address,
                bits,
                value,
                target,
                ..
            } if self.src => Rule::SrcIpSuffix {
                address,
                bits,
                value,
                target,
            },
            Rule::SrcIpSuffix {
                address,
                bits,
                value,
                target,
            } if self.src => Rule::IpSuffix {
                address,
                bits,
                value,
                target,
                no_resolve: true,
            },
            Rule::IpAsn { asn, target, .. } if self.src => Rule::SrcIpAsn { asn, target },
            Rule::SrcIpAsn { asn, target } if self.src => Rule::IpAsn {
                asn,
                target,
                no_resolve: true,
            },
            Rule::GeoIp { code, target, .. } if self.src => Rule::SrcGeoIp { code, target },
            Rule::SrcGeoIp { code, target } if self.src => Rule::GeoIp {
                code,
                target,
                no_resolve: true,
            },
            mut other => {
                match &mut other {
                    Rule::IpCidr { no_resolve, .. }
                    | Rule::IpSuffix { no_resolve, .. }
                    | Rule::IpAsn { no_resolve, .. }
                    | Rule::GeoIp { no_resolve, .. } => *no_resolve = true,
                    _ => {}
                }
                other
            }
        }
    }
}

fn parse_classical_entry(
    name: &str,
    index: usize,
    entry: &str,
    target: &str,
) -> Result<Rule, ConfigError> {
    // Only IP predicates take trailing options. Leave commas inside logical
    // expressions and regex quantifiers untouched.
    let input = match entry.split_once(',') {
        Some((kind, rest))
            if matches!(
                kind.trim().to_ascii_uppercase().as_str(),
                "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "IP-ASN" | "GEOIP"
            ) =>
        {
            let (value, options) = rest.split_at(rest.find(',').unwrap_or(rest.len()));
            format!("{kind},{value},{target}{options}")
        }
        _ => format!("{entry},{target}"),
    };
    let rule = Rule::parse_mihomo(&input).map_err(|_| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` entry {} is not a valid classical rule",
            index + 1
        ))
    })?;
    if matches!(rule, Rule::Match { .. }) {
        return Err(ConfigError::Unsupported(format!(
            "rule provider `{name}` must not contain MATCH"
        )));
    }
    Ok(rule)
}

fn empty_dns_rule_set(name: &str) -> ConfigError {
    ConfigError::Invalid(format!(
        "rule provider `{name}` has no usable domain entries for a DNS rule-set \
         [dns-rule-set-empty]"
    ))
}

fn unsupported_dns_rule(name: &str, index: usize, kind: &str) -> ConfigError {
    ConfigError::Unsupported(format!(
        "rule provider `{name}` entry {} uses {kind}, which cannot be represented safely in a \
         DNS rule-set [dns-rule-set-unsupported]",
        index + 1
    ))
}

fn load_provider(
    files: &ProviderFiles<'_>,
    name: &str,
    spec: &ProviderSpec,
) -> Result<ProviderRules, ConfigError> {
    if spec.kind == ProxyProviderKind::Inline {
        let entries = spec.payload.as_deref().unwrap_or_default();
        let count = validate_entries(name, entries.iter().map(String::as_str))?;
        return compile_entries(
            name,
            spec.behavior,
            count,
            entries.iter().map(String::as_str),
        );
    }
    if spec.kind == ProxyProviderKind::Http
        && files.is_deferred(crate::ProviderSource::Rule, name, &spec.path)
    {
        return Ok(ProviderRules::Empty);
    }
    let bytes = files.read_bytes("rule provider", name, &spec.path)?;
    parse_provider(name, &spec.path, spec.format, spec.behavior, &bytes)
}

fn validate_entries<'a>(
    name: &str,
    entries: impl Iterator<Item = &'a str>,
) -> Result<usize, ConfigError> {
    // Count and check entry sizes in one pass, but report the count limit
    // first to preserve the existing error priority.
    let mut count = 0usize;
    let mut oversized = false;
    for entry in entries {
        count += 1;
        if entry.len() > MAX_ENTRY_BYTES {
            oversized = true;
        }
    }
    if count > MAX_PROVIDER_ENTRIES {
        return Err(ConfigError::Invalid(format!(
            "rule provider `{name}` has {count} entries, limit is {MAX_PROVIDER_ENTRIES}"
        )));
    }
    if oversized {
        return Err(ConfigError::Invalid(format!(
            "rule provider `{name}` has an entry longer than {MAX_ENTRY_BYTES} bytes"
        )));
    }
    Ok(count)
}

fn compile_entries<'a>(
    name: &str,
    behavior: ProviderBehavior,
    count: usize,
    entries: impl Iterator<Item = &'a str>,
) -> Result<ProviderRules, ConfigError> {
    match behavior {
        ProviderBehavior::Domain => {
            let mut matcher = DomainMatcher::new();
            for (index, entry) in entries.enumerate() {
                matcher.push_provider_pattern(entry).map_err(|error| {
                    ConfigError::Invalid(format!(
                        "rule provider `{name}` entry {} is not a supported domain \
                         pattern ({}) [rule-provider-pattern]",
                        index + 1,
                        provider_pattern_category(&error)
                    ))
                })?;
            }
            Ok(ProviderRules::Domain {
                matcher: Arc::new(matcher.build()),
                count,
            })
        }
        ProviderBehavior::IpCidr => {
            let mut matcher = IpMatcher::new();
            for (index, entry) in entries.enumerate() {
                let network = entry.parse::<IpNet>().map_err(|_| {
                    ConfigError::Invalid(format!(
                        "rule provider `{name}` entry {} is not a CIDR",
                        index + 1
                    ))
                })?;
                matcher.push(network);
            }
            Ok(ProviderRules::IpCidr {
                matcher: Arc::new(matcher),
                count,
            })
        }
        ProviderBehavior::Classical => Ok(ProviderRules::Classical(
            entries.map(str::to_owned).collect(),
        )),
    }
}

pub(crate) fn parse_provider(
    name: &str,
    path: &Path,
    format: ProviderFormat,
    behavior: ProviderBehavior,
    data: &[u8],
) -> Result<ProviderRules, ConfigError> {
    match format {
        ProviderFormat::Yaml => {
            let text = provider_text(name, path, data)?;
            let entries = parse_yaml(name, path, text)?;
            let count = validate_entries(name, entries.iter().map(String::as_str))?;
            match behavior {
                // Move the owned payload instead of re-collecting it.
                ProviderBehavior::Classical => Ok(ProviderRules::Classical(entries)),
                _ => compile_entries(name, behavior, count, entries.iter().map(String::as_str)),
            }
        }
        ProviderFormat::Text => {
            let text = provider_text(name, path, data)?;
            let entries = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'));
            let count = validate_entries(name, entries.clone())?;
            compile_entries(name, behavior, count, entries)
        }
        ProviderFormat::Mrs => parse_mrs(name, path, behavior, data),
    }
}

fn provider_text<'a>(name: &str, path: &Path, data: &'a [u8]) -> Result<&'a str, ConfigError> {
    std::str::from_utf8(data).map_err(|_| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` file {} is not valid UTF-8",
            path.display()
        ))
    })
}

fn parse_mrs(
    name: &str,
    path: &Path,
    behavior: ProviderBehavior,
    data: &[u8],
) -> Result<ProviderRules, ConfigError> {
    let decoded = mrs::decode(data).map_err(|error| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` file {} is not a valid MRS rule set \
             ({error}) [rule-provider-mrs]",
            path.display()
        ))
    })?;
    match (decoded, behavior) {
        (mrs::MrsData::Domain { declared, patterns }, ProviderBehavior::Domain) => {
            validate_entries(name, patterns.iter().map(String::as_str))?;
            let mut matcher = DomainMatcher::new();
            for (index, pattern) in patterns.iter().enumerate() {
                matcher.push_provider_pattern(pattern).map_err(|error| {
                    ConfigError::Invalid(format!(
                        "rule provider `{name}` entry {} is not a supported domain \
                         pattern ({}) [rule-provider-pattern]",
                        index + 1,
                        provider_pattern_category(&error)
                    ))
                })?;
            }
            Ok(ProviderRules::Domain {
                matcher: Arc::new(matcher.build()),
                count: declared,
            })
        }
        (mrs::MrsData::IpCidr { declared, prefixes }, ProviderBehavior::IpCidr) => {
            let mut matcher = IpMatcher::new();
            for prefix in &prefixes {
                matcher.push(*prefix);
            }
            Ok(ProviderRules::IpCidr {
                matcher: Arc::new(matcher),
                count: declared,
            })
        }
        (_, _) => Err(ConfigError::Invalid(format!(
            "rule provider `{name}` file {} MRS behavior does not match the \
             configured behavior [rule-provider-mrs]",
            path.display()
        ))),
    }
}

// The reviewed matcher base grows new error variants; keep a stable category
// for variants this tree does not name yet. The allow is only needed on bases
// where every current variant is already covered.
#[allow(unreachable_patterns)]
fn provider_pattern_category(error: &xudao_rules::ProviderPatternError) -> &'static str {
    use xudao_rules::ProviderPatternError;
    match error {
        ProviderPatternError::Empty => "empty",
        ProviderPatternError::TooLong => "too-long",
        ProviderPatternError::EmptyLabel => "empty-label",
        ProviderPatternError::InvalidCharacter => "invalid-character",
        ProviderPatternError::TooManyWildcards => "too-many-wildcards",
        ProviderPatternError::UnsupportedWildcardPosition => "unsupported-wildcard-position",
        // Forward-compatible category for newer matcher releases; the exact
        // variant is intentionally not named so this tree builds on both the
        // reviewed rules base and its follow-ups.
        _ => "unsupported",
    }
}

fn parse_yaml(name: &str, path: &Path, text: &str) -> Result<Vec<String>, ConfigError> {
    #[derive(Deserialize)]
    struct ProviderDocument {
        payload: Vec<String>,
    }

    let document: ProviderDocument = crate::yaml::load(text).map_err(|error| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` failed to parse {}: {error}",
            path.display()
        ))
    })?;
    Ok(document.payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(behavior: ProviderBehavior, format: ProviderFormat, path: PathBuf) -> ProviderSpec {
        ProviderSpec {
            kind: ProxyProviderKind::File,
            behavior,
            format,
            url: None,
            interval_secs: None,
            headers: BTreeMap::new(),
            proxy: None,
            path,
            payload: None,
        }
    }

    #[test]
    fn insert_preserves_already_resolved_paths() {
        let path = PathBuf::from("/var/lib/xudao/rules.yaml");
        let mut providers = ProviderSet::default();
        providers
            .insert(
                "ads".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, path.clone()),
            )
            .expect("insert");
        assert_eq!(providers.refresh_specs()["ads"].path, path);
    }

    #[test]
    fn expands_domain_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("domain.yaml");
        std::fs::write(&path, "payload:\n  - '+.example.com'\n  - example.org\n")
            .expect("write provider");

        let mut providers = ProviderSet::default();
        providers
            .insert(
                "ads".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, path),
            )
            .expect("insert");
        let rules = providers.expand("ads", "REJECT").expect("expand");
        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::RuleSet {
                name,
                behavior: RuleSetBehavior::Domain,
                matcher: RuleSetMatcher::Domain(matcher),
                target,
            } => {
                assert_eq!(name, "ads");
                assert_eq!(target, "REJECT");
                assert!(matcher.matches("www.example.com"));
                assert!(matcher.matches("EXAMPLE.ORG"));
                assert!(!matcher.matches("sub.example.org"));
                assert!(!matcher.matches("notexample.com"));
            }
            other => panic!("expected compiled domain rule set, got {other:?}"),
        }
    }

    #[test]
    fn text_entries_skip_comments_and_blank_lines_without_dropping_duplicates() {
        let rules = parse_provider(
            "text",
            Path::new("domains.txt"),
            ProviderFormat::Text,
            ProviderBehavior::Domain,
            b"# comment\r\n\r\n  +.example.com  \r\nEXAMPLE.com\r\n+.example.org\r\nbare.example\r\n",
        )
        .expect("parse provider");
        match rules {
            ProviderRules::Domain { matcher, count } => {
                assert_eq!(count, 4);
                assert!(matcher.matches("www.example.com"));
                assert!(matcher.matches("example.com"));
                assert!(matcher.matches("sub.example.org"));
                assert!(matcher.matches("bare.example"));
                assert!(!matcher.matches("sub.bare.example"));
                assert!(!matcher.matches("other.invalid"));
            }
            other => panic!("expected compiled domain rules, got {other:?}"),
        }
    }

    #[test]
    fn text_entries_report_filtered_indexes() {
        let error = parse_provider(
            "cidrs",
            Path::new("cidrs.txt"),
            ProviderFormat::Text,
            ProviderBehavior::IpCidr,
            b"# comment\n\nnot-a-cidr\n",
        )
        .expect_err("invalid CIDR");
        assert!(
            error.to_string().contains("entry 1 is not a CIDR"),
            "{error}"
        );
    }

    #[test]
    fn expands_ipcidr_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("cidr.txt");
        std::fs::write(&path, "10.0.0.0/8\n# comment\n192.0.2.0/24\n").expect("write provider");

        let mut providers = ProviderSet::default();
        providers
            .insert(
                "cidrs".to_string(),
                spec(ProviderBehavior::IpCidr, ProviderFormat::Text, path),
            )
            .expect("insert");
        let rules = providers.expand("cidrs", "DIRECT").expect("expand");
        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::RuleSet {
                name,
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(matcher),
                target,
            } => {
                assert_eq!(name, "cidrs");
                assert_eq!(target, "DIRECT");
                assert!(matcher.contains("10.1.2.3".parse().expect("ip")));
                assert!(matcher.contains("192.0.2.1".parse().expect("ip")));
                assert!(!matcher.contains("198.51.100.1".parse().expect("ip")));
                assert!(!rules[0].no_resolve());
            }
            other => panic!("expected compiled IP rule set, got {other:?}"),
        }
    }

    #[test]
    fn expands_classical_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("classical.yaml");
        std::fs::write(
            &path,
            "payload:\n  - DOMAIN-SUFFIX,example.com\n  - DST-PORT,8443\n  - IP-CIDR,10.0.0.0/8,no-resolve\n",
        )
        .expect("write provider");

        let mut providers = ProviderSet::default();
        providers
            .insert(
                "classic".to_string(),
                spec(ProviderBehavior::Classical, ProviderFormat::Yaml, path),
            )
            .expect("insert");
        let rules = providers.expand("classic", "proxy").expect("expand");
        assert_eq!(rules.len(), 3);
        assert!(matches!(
            &rules[0],
            Rule::DomainSuffix { target, .. } if target == "proxy"
        ));
        assert!(matches!(
            &rules[1],
            Rule::DstPort { target, .. } if target == "proxy"
        ));
        assert!(matches!(
            &rules[2],
            Rule::IpCidr {
                target,
                no_resolve: true,
                ..
            } if target == "proxy"
        ));
    }

    #[test]
    fn refresh_specs_retain_http_metadata() {
        let mut providers = ProviderSet::default();
        let mut headers = BTreeMap::new();
        headers.insert("User-Agent".to_string(), vec!["xudao".to_string()]);
        providers
            .insert(
                "remote".to_string(),
                ProviderSpec {
                    kind: ProxyProviderKind::Http,
                    behavior: ProviderBehavior::Domain,
                    format: ProviderFormat::Text,
                    url: Some("https://example.invalid/rules.txt".to_string()),
                    interval_secs: Some(300),
                    headers,
                    proxy: Some("DIRECT".to_string()),
                    path: PathBuf::from("rules.txt"),
                    payload: None,
                },
            )
            .expect("insert");

        let specs = providers.refresh_specs();
        let spec = &specs["remote"];
        assert_eq!(spec.kind, ProxyProviderKind::Http);
        assert_eq!(
            spec.url.as_deref(),
            Some("https://example.invalid/rules.txt")
        );
        assert_eq!(spec.interval_secs, Some(300));
        assert_eq!(spec.headers["User-Agent"], ["xudao"]);
        assert_eq!(spec.path, PathBuf::from("rules.txt"));
        assert_eq!(providers.metadata()["remote"].format, "text");
        assert_eq!(providers.metadata()["remote"].rule_count, 0);
    }

    #[test]
    fn whole_label_wildcards_are_accepted_and_partial_ones_rejected() {
        let mut providers = ProviderSet::default();
        assert!(providers.expand("missing", "DIRECT").is_err());

        let directory = tempfile::tempdir().expect("temp dir");
        let wildcard = directory.path().join("wild.yaml");
        std::fs::write(&wildcard, "payload:\n  - '*.example.com'\n").expect("write provider");
        providers
            .insert(
                "wild".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, wildcard),
            )
            .expect("insert");
        let rules = providers
            .expand("wild", "DIRECT")
            .expect("whole-label wildcard");
        let matcher = match &rules[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => matcher,
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        assert!(matcher.matches("a.example.com"));
        assert!(!matcher.matches("example.com"));
        assert!(!matcher.matches("b.a.example.com"));

        let path = directory.path().join("bad.yaml");
        std::fs::write(&path, "payload:\n  - 'a*b.example.com'\n").expect("write provider");
        providers
            .insert(
                "bad".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, path),
            )
            .expect("insert");
        let error = providers
            .expand("bad", "DIRECT")
            .expect_err("partial wildcard");
        assert!(
            error.to_string().contains("[rule-provider-pattern]"),
            "{error}"
        );

        let unsupported = directory.path().join("unsupported.yaml");
        std::fs::write(&unsupported, "payload:\n  - 'bad/domain.example'\n")
            .expect("write provider");
        providers
            .insert(
                "unsupported".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, unsupported),
            )
            .expect("insert");
        let error = providers
            .expand("unsupported", "DIRECT")
            .expect_err("unsupported character");
        assert!(error.to_string().contains("invalid-character"), "{error}");
    }

    #[test]
    fn reuses_one_compiled_matcher_across_rule_set_targets() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("domain.yaml");
        std::fs::write(&path, "payload:\n  - example.com\n").expect("write provider");

        let mut providers = ProviderSet::default();
        providers
            .insert(
                "shared".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, path),
            )
            .expect("insert");
        let first = providers.expand("shared", "REJECT").expect("first expand");
        let second = providers.expand("shared", "DIRECT").expect("second expand");

        let first = match &first[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => Arc::clone(matcher),
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        let second = match &second[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => Arc::clone(matcher),
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(providers.metadata()["shared"].rule_count, 1);
    }

    const MRS_DOMAIN_FORMS: &str = "28b52ffd04009d020014044d525301000701000000420cd0000255c556aaaaaaa8aa1aad00266d6f632e6465786c6c69697066776d662e61752a7873652e2e2b2b61622e2e70616565642e2a06002b03cf1c4827b19a0458c825735ad8466107";
    const MRS_DOMAIN_EXACT: &str = "28b52ffd0400ed0100b4024d5253010002016000010001ad555555555418676d726f6f632e2e65656c6c70706d6d6161787865652e2b06003333d249b872a326011672c99c164ebc7719";
    // Generated locally with `mihomo convert-ruleset domain text` over four
    // synthetic entries: three `+.` suffixes and one exact name.
    const MRS_CONVERTED_SUBSET: &str = "28b52ffd040025020024034d5253010004e5a000017ad555555544aaaa1f656c706d6178652e6174686d7463706d65616c61627861672e652e2e2b2b2b06003333d249b872a326011672c99c1605d12db5";
    const MRS_IP: &str = "28b52ffd040055010064014d52530101000200000000ffffc63364ffcb007100ff0700a023c06f2609431186e64415cc181c1c9551d31d";

    fn write_mrs(directory: &Path, name: &str, hex: &str) -> PathBuf {
        let path = directory.join(name);
        std::fs::write(&path, hex::decode(hex).expect("fixture hex")).expect("write MRS");
        path
    }

    #[test]
    fn mrs_domain_provider_matches_exact_suffix_and_wildcard() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = write_mrs(directory.path(), "forms.mrs", MRS_DOMAIN_FORMS);
        let mut providers = ProviderSet::default();
        providers
            .insert(
                "mrs".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Mrs, path),
            )
            .expect("insert");
        assert_eq!(providers.metadata()["mrs"].format, "mrs");
        let rules = providers.expand("mrs", "REJECT").expect("expand");
        let matcher = match &rules[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => matcher,
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        // A bare entry is exact-only (checked on a suffix-free fixture below).
        // `+.` covers the apex and descendants.
        assert!(matcher.matches("example.com"));
        assert!(matcher.matches("sub.example.com"));
        assert!(matcher.matches("suffix.com"));
        assert!(matcher.matches("x.suffix.com"));
        // A `*.` wildcard covers exactly one label.
        assert!(matcher.matches("a.wild.com"));
        assert!(!matcher.matches("wild.com"));
        assert!(!matcher.matches("b.a.wild.com"));
        assert!(matcher.matches("x.deep.a.example.com"));
        assert_eq!(providers.metadata()["mrs"].rule_count, 7);
    }

    #[test]
    fn mrs_bare_domain_stays_exact_only() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = write_mrs(directory.path(), "exact.mrs", MRS_DOMAIN_EXACT);
        let mut providers = ProviderSet::default();
        providers
            .insert(
                "exact".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Mrs, path),
            )
            .expect("insert");
        let rules = providers.expand("exact", "REJECT").expect("expand");
        let matcher = match &rules[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => matcher,
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        assert!(matcher.matches("example.org"));
        assert!(!matcher.matches("sub.example.org"));
        assert!(matcher.matches("example.com"));
        assert!(matcher.matches("sub.example.com"));
    }

    #[test]
    fn mrs_matches_a_converter_subset_fixture() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = write_mrs(directory.path(), "converted.mrs", MRS_CONVERTED_SUBSET);
        let mut providers = ProviderSet::default();
        providers
            .insert(
                "converted".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Mrs, path),
            )
            .expect("insert");
        let rules = providers.expand("converted", "REJECT").expect("expand");
        let matcher = match &rules[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => matcher,
            other => panic!("expected compiled domain rule set, got {other:?}"),
        };
        assert!(matcher.matches("alpha.example"));
        assert!(matcher.matches("a.alpha.example"));
        assert!(matcher.matches("beta.example"));
        assert!(matcher.matches("exact.example"));
        assert!(!matcher.matches("x.exact.example"));
        assert!(!matcher.matches("other.invalid"));
        assert_eq!(providers.metadata()["converted"].rule_count, 4);
    }

    #[test]
    fn mrs_ipcidr_provider_matches_literal_ranges() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = write_mrs(directory.path(), "ip.mrs", MRS_IP);
        let mut providers = ProviderSet::default();
        providers
            .insert(
                "mrs".to_string(),
                spec(ProviderBehavior::IpCidr, ProviderFormat::Mrs, path),
            )
            .expect("insert");
        let rules = providers.expand("mrs", "DIRECT").expect("expand");
        let matcher = match &rules[0] {
            Rule::RuleSet {
                matcher: RuleSetMatcher::Ip(matcher),
                ..
            } => matcher,
            other => panic!("expected compiled IP rule set, got {other:?}"),
        };
        let inside: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
        let outside: std::net::IpAddr = "198.51.101.7".parse().expect("ip");
        assert!(matcher.contains(inside));
        assert!(matcher.contains("203.0.113.9".parse().expect("ip")));
        assert!(!matcher.contains(outside));
        assert_eq!(providers.metadata()["mrs"].rule_count, 2);
    }

    #[test]
    fn mrs_rejects_invalid_data_and_behavior_mismatch() {
        let error = parse_provider(
            "bad",
            Path::new("bad.mrs"),
            ProviderFormat::Mrs,
            ProviderBehavior::Domain,
            b"not an MRS file",
        )
        .expect_err("invalid MRS");
        assert!(error.to_string().contains("[rule-provider-mrs]"), "{error}");

        let error = parse_provider(
            "mismatch",
            Path::new("forms.mrs"),
            ProviderFormat::Mrs,
            ProviderBehavior::IpCidr,
            &hex::decode(MRS_DOMAIN_FORMS).expect("fixture"),
        )
        .expect_err("behavior mismatch");
        assert!(
            error.to_string().contains("MRS behavior does not match"),
            "{error}"
        );
    }

    #[test]
    fn mrs_rejects_classical_behavior_at_load() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = write_mrs(directory.path(), "forms.mrs", MRS_DOMAIN_FORMS);
        let mut entries = BTreeMap::new();
        entries.insert(
            "bad".to_string(),
            RuleProviderInput {
                kind: "file".to_string(),
                behavior: "classical".to_string(),
                path: Some(path.display().to_string()),
                url: None,
                interval: None,
                format: Some("mrs".to_string()),
                header: BTreeMap::new(),
                proxy: None,
                payload: None,
                extra: BTreeMap::new(),
            },
        );
        let mut files = ProviderFiles::load(None);
        let mut warnings = Vec::new();
        let error = match ProviderSet::load(entries, None, &mut files, &mut warnings) {
            Ok(_) => panic!("classical mrs must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("[rule-provider-format]"),
            "{error}"
        );
    }

    #[test]
    fn inline_payload_accepts_only_strings_and_numbers() {
        fn inline(payload: &str) -> RuleProviderInput {
            RuleProviderInput {
                kind: "inline".to_string(),
                behavior: "domain".to_string(),
                path: None,
                url: None,
                interval: None,
                format: None,
                header: BTreeMap::new(),
                proxy: None,
                payload: Some(serde_yaml_ng::from_str(payload).expect("yaml payload")),
                extra: BTreeMap::new(),
            }
        }

        let mut files = ProviderFiles::load(None);
        let mut providers = ProviderSet::load(
            BTreeMap::from([("set".to_string(), inline("['example.com', 123, !!int 42]"))]),
            None,
            &mut files,
            &mut Vec::new(),
        )
        .expect("string and numeric payload");
        assert_eq!(
            providers
                .expand_with_files(&files, "set", "DIRECT")
                .expect("expand")
                .len(),
            1
        );

        for (payload, kind) in [
            ("[true]", "boolean"),
            ("[null]", "null"),
            ("[{a: b}]", "mapping"),
        ] {
            let mut files = ProviderFiles::load(None);
            let error = match ProviderSet::load(
                BTreeMap::from([("set".to_string(), inline(payload))]),
                None,
                &mut files,
                &mut Vec::new(),
            ) {
                Ok(_) => panic!("invalid scalar was accepted"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("must be a string or number"),
                "{error}"
            );
            assert!(error.to_string().contains(kind), "{error}");
        }
    }

    #[test]
    fn bounds_fake_filter_rule_set_expansion_before_pushing() {
        let mut dns = DnsConfig {
            fake_ip_filter: vec![format!(
                "rule-set:{}",
                vec!["same"; MAX_DNS_RULE_SET_REFERENCES + 1].join(",")
            )],
            ..DnsConfig::default()
        };
        let mut providers = ProviderSet::default();
        let files = ProviderFiles::load(None);
        let error = resolve_dns_rule_sets(&mut dns, &mut providers, &files, &mut Vec::new())
            .expect_err("reference expansion limit");
        assert!(
            error.to_string().contains("[dns-rule-set-limit]"),
            "{error}"
        );
    }
}
