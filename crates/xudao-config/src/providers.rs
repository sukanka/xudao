use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::{DomainMatcher, IpMatcher, Rule, RuleSetBehavior, RuleSetMatcher};

use crate::error::ConfigError;
use crate::fetch::{resolve_http_cache_path, resolve_path};
use crate::model::{ProxyProviderKind, RuleProvider, RuleProviderCache};
use crate::provider_files::ProviderFiles;
use crate::refresh::MIN_PROVIDER_REFRESH_INTERVAL_SECS;
use crate::stream_transport::StringOrList;

const MAX_PROVIDER_ENTRIES: usize = 500_000;
const MAX_ENTRY_BYTES: usize = 4096;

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
}

impl ProviderFormat {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("yaml") {
            Some(Self::Yaml)
        } else if value.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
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

#[derive(Default)]
pub(crate) struct ProviderSet {
    specs: BTreeMap<String, ProviderSpec>,
    loaded: BTreeMap<String, ProviderRules>,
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
            let path = provider.path.as_deref().ok_or_else(|| {
                ConfigError::Invalid(format!("rule provider `{name}` is missing path"))
            })?;
            if path.trim().is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "rule provider `{name}` path must not be empty"
                )));
            }
            let path = Path::new(path);
            let headers = normalize_headers(provider.header);
            let (kind, resolved) = if provider.kind.eq_ignore_ascii_case("http") {
                let resolved = resolve_http_cache_path(base, path)?;
                let url = provider.url.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!("rule provider `{name}` is missing url"))
                })?;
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
                (ProxyProviderKind::File, resolve_path(base, path))
            } else {
                return Err(ConfigError::Unsupported(format!(
                    "rule provider `{name}` uses unsupported type `{}`; expected http or file",
                    provider.kind
                )));
            };

            warn_provider_interval("rule provider", &name, provider.interval, warnings);
            let (url, interval_secs, headers) = match kind {
                ProxyProviderKind::Http => (provider.url, provider.interval, headers),
                ProxyProviderKind::File => (None, provider.interval, BTreeMap::new()),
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
                    proxy: provider.proxy,
                    path: resolved,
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
            if (spec.kind == ProxyProviderKind::Http || files.embedded())
                && !self.loaded.contains_key(name)
            {
                load_provider(files, name, spec)?.validate_unused(name)?;
            }
        }
        Ok(())
    }

    pub fn expand_with_files(
        &mut self,
        files: &ProviderFiles<'_>,
        name: &str,
        target: &str,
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

        rules.expand(name, target)
    }
}

impl ProviderRules {
    pub(crate) fn validate_unused(&self, name: &str) -> Result<(), ConfigError> {
        if let Self::Classical(entries) = self {
            for (index, entry) in entries.iter().enumerate() {
                parse_classical_entry(name, index, entry, crate::DIRECT)?;
            }
        }
        Ok(())
    }

    pub(crate) fn expand(&self, name: &str, target: &str) -> Result<Vec<Rule>, ConfigError> {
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
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::clone(matcher)),
                target: target.to_string(),
            }]),
            ProviderRules::Classical(entries) => {
                let mut rules = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
                    rules.push(parse_classical_entry(name, index, entry, target)?);
                }
                Ok(rules)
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
    let input = if let Some(prefix) = entry.strip_suffix(",no-resolve") {
        format!("{prefix},{target},no-resolve")
    } else {
        format!("{entry},{target}")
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

fn load_provider(
    files: &ProviderFiles<'_>,
    name: &str,
    spec: &ProviderSpec,
) -> Result<ProviderRules, ConfigError> {
    if spec.kind == ProxyProviderKind::Http
        && files.is_deferred(crate::ProviderSource::Rule, name, &spec.path)
    {
        return Ok(ProviderRules::Empty);
    }
    let text = files.read_text("rule provider", name, &spec.path)?;
    parse_provider(name, &spec.path, spec.format, spec.behavior, &text)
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
                matcher.push_suffix(normalize_domain(name, index, entry)?);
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
    text: &str,
) -> Result<ProviderRules, ConfigError> {
    match format {
        ProviderFormat::Yaml => {
            let entries = parse_yaml(name, path, text)?;
            let count = validate_entries(name, entries.iter().map(String::as_str))?;
            match behavior {
                // Move the owned payload instead of re-collecting it.
                ProviderBehavior::Classical => Ok(ProviderRules::Classical(entries)),
                _ => compile_entries(name, behavior, count, entries.iter().map(String::as_str)),
            }
        }
        ProviderFormat::Text => {
            let entries = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'));
            let count = validate_entries(name, entries.clone())?;
            compile_entries(name, behavior, count, entries)
        }
    }
}

fn parse_yaml(name: &str, path: &Path, text: &str) -> Result<Vec<String>, ConfigError> {
    #[derive(Deserialize)]
    struct ProviderDocument {
        payload: Vec<String>,
    }

    let document: ProviderDocument = serde_yaml_ng::from_str(text).map_err(|error| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` failed to parse {}{}",
            path.display(),
            crate::error::yaml_location(&error)
        ))
    })?;
    Ok(document.payload)
}

fn normalize_domain<'a>(name: &str, index: usize, entry: &'a str) -> Result<&'a str, ConfigError> {
    let entry = entry.trim();
    let entry = entry
        .strip_prefix("+.")
        .or_else(|| entry.strip_prefix('.'))
        .unwrap_or(entry);
    let entry = entry.trim_end_matches('.');
    if entry.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "rule provider `{name}` entry {} is an empty domain",
            index + 1
        )));
    }
    if entry.chars().any(|ch| {
        ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '*' | '?' | '/' | '<' | '>' | '&' | '=' | '\'' | '"')
    }) {
        return Err(ConfigError::Unsupported(format!(
            "rule provider `{name}` entry {} uses an unsupported domain form",
            index + 1
        )));
    }
    Ok(entry)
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
            "# comment\r\n\r\n  example.com  \r\nEXAMPLE.com\r\n+.example.org\r\n",
        )
        .expect("parse provider");
        match rules {
            ProviderRules::Domain { matcher, count } => {
                assert_eq!(count, 3);
                assert!(matcher.matches("www.example.com"));
                assert!(matcher.matches("sub.example.org"));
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
            "# comment\n\nnot-a-cidr\n",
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
                assert!(rules[0].no_resolve());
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
    fn rejects_unknown_and_wildcard_entries() {
        let mut providers = ProviderSet::default();
        assert!(providers.expand("missing", "DIRECT").is_err());

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("bad.yaml");
        std::fs::write(&path, "payload:\n  - '*.example.com'\n").expect("write provider");
        providers
            .insert(
                "bad".to_string(),
                spec(ProviderBehavior::Domain, ProviderFormat::Yaml, path),
            )
            .expect("insert");
        assert!(providers.expand("bad", "DIRECT").is_err());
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
}
