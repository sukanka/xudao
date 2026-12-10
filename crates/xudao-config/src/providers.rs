use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::{DomainMatcher, IpMatcher, Rule, RuleSetBehavior, RuleSetMatcher};

use crate::error::ConfigError;
use crate::fetch::resolve_path;
use crate::model::{ProxyProviderKind, RuleProvider, RuleProviderCache};
use crate::provider_files::ProviderFiles;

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

#[derive(Debug, Clone)]
pub(crate) struct ProviderSpec {
    pub kind: ProxyProviderKind,
    pub behavior: ProviderBehavior,
    pub format: ProviderFormat,
    pub url: Option<String>,
    pub interval_secs: Option<u64>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub proxy: Option<String>,
    /// Local file path, or the cache path for HTTP providers. `ProviderSet::insert`
    /// resolves relative paths against the configuration base directory.
    pub path: PathBuf,
}

#[derive(Debug)]
pub(crate) enum ProviderRules {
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
            Self::Domain { count, .. } | Self::IpCidr { count, .. } => *count,
            Self::Classical(values) => values.len(),
        }
    }
}

pub(crate) struct ProviderSet {
    base: Option<PathBuf>,
    specs: BTreeMap<String, ProviderSpec>,
    loaded: BTreeMap<String, ProviderRules>,
}

impl ProviderSet {
    pub fn new(base: Option<&Path>) -> Self {
        Self {
            base: base.map(Path::to_path_buf),
            specs: BTreeMap::new(),
            loaded: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, name: String, mut spec: ProviderSpec) -> Result<(), ConfigError> {
        if name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "rule provider name must not be empty".to_string(),
            ));
        }
        spec.path = resolve_path(self.base.as_deref(), &spec.path);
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
    /// through the control API. Paths are resolved against the configuration
    /// base directory.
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
    let rule = Rule::parse_mihomo(&input).map_err(|error| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` entry {} (`{entry}`): {error}",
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
    let text = files.read_text("rule provider", name, &spec.path)?;
    parse_provider(name, &spec.path, spec.format, spec.behavior, &text)
}

pub(crate) fn parse_provider(
    name: &str,
    path: &Path,
    format: ProviderFormat,
    behavior: ProviderBehavior,
    text: &str,
) -> Result<ProviderRules, ConfigError> {
    let entries = match format {
        ProviderFormat::Yaml => parse_yaml(name, path, text)?,
        ProviderFormat::Text => text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect(),
    };
    if entries.len() > MAX_PROVIDER_ENTRIES {
        return Err(ConfigError::Invalid(format!(
            "rule provider `{name}` has {} entries, limit is {MAX_PROVIDER_ENTRIES}",
            entries.len()
        )));
    }
    for entry in &entries {
        if entry.len() > MAX_ENTRY_BYTES {
            return Err(ConfigError::Invalid(format!(
                "rule provider `{name}` has an entry longer than {MAX_ENTRY_BYTES} bytes"
            )));
        }
    }

    match behavior {
        ProviderBehavior::Domain => {
            let mut matcher = DomainMatcher::new();
            for (index, entry) in entries.iter().enumerate() {
                matcher.push_suffix(normalize_domain(name, index, entry)?);
            }
            Ok(ProviderRules::Domain {
                matcher: Arc::new(matcher.build()),
                count: entries.len(),
            })
        }
        ProviderBehavior::IpCidr => {
            let mut matcher = IpMatcher::new();
            for (index, entry) in entries.iter().enumerate() {
                let network = entry.parse::<IpNet>().map_err(|error| {
                    ConfigError::Invalid(format!(
                        "rule provider `{name}` entry {} (`{entry}`) is not a CIDR: {error}",
                        index + 1
                    ))
                })?;
                matcher.push(network);
            }
            Ok(ProviderRules::IpCidr {
                matcher: Arc::new(matcher),
                count: entries.len(),
            })
        }
        ProviderBehavior::Classical => Ok(ProviderRules::Classical(entries)),
    }
}

fn parse_yaml(name: &str, path: &Path, text: &str) -> Result<Vec<String>, ConfigError> {
    #[derive(Deserialize)]
    struct ProviderDocument {
        payload: Vec<String>,
    }

    let document: ProviderDocument = serde_yaml_ng::from_str(text).map_err(|error| {
        ConfigError::Invalid(format!(
            "rule provider `{name}` failed to parse {}: {error}",
            path.display()
        ))
    })?;
    Ok(document.payload)
}

fn normalize_domain(name: &str, index: usize, entry: &str) -> Result<String, ConfigError> {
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
            "rule provider `{name}` entry {} (`{entry}`) uses an unsupported domain form",
            index + 1
        )));
    }
    Ok(entry.to_string())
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
    fn expands_domain_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("domain.yaml");
        std::fs::write(&path, "payload:\n  - '+.example.com'\n  - example.org\n")
            .expect("write provider");

        let mut providers = ProviderSet::new(None);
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
    fn expands_ipcidr_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("cidr.txt");
        std::fs::write(&path, "10.0.0.0/8\n# comment\n192.0.2.0/24\n").expect("write provider");

        let mut providers = ProviderSet::new(None);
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

        let mut providers = ProviderSet::new(None);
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
    fn resolves_relative_provider_paths() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("rules.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write provider");

        let mut providers = ProviderSet::new(Some(directory.path()));
        providers
            .insert(
                "relative".to_string(),
                spec(
                    ProviderBehavior::Domain,
                    ProviderFormat::Yaml,
                    PathBuf::from("rules.yaml"),
                ),
            )
            .expect("insert");
        let rules = providers.expand("relative", "DIRECT").expect("expand");
        assert_eq!(rules.len(), 1);
        assert!(matches!(&rules[0], Rule::RuleSet { .. }));
        assert_eq!(
            providers.refresh_specs()["relative"].path,
            directory.path().join("rules.yaml")
        );
    }

    #[test]
    fn refresh_specs_retain_http_metadata() {
        let mut providers = ProviderSet::new(None);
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
    fn resolves_relative_paths_exactly_once() {
        let mut providers = ProviderSet::new(Some(Path::new("data")));
        providers
            .insert(
                "relative".to_string(),
                spec(
                    ProviderBehavior::Domain,
                    ProviderFormat::Yaml,
                    PathBuf::from("rules.yaml"),
                ),
            )
            .expect("insert");

        assert_eq!(
            providers.refresh_specs()["relative"].path,
            PathBuf::from("data/rules.yaml")
        );
    }

    #[test]
    fn rejects_unknown_and_wildcard_entries() {
        let mut providers = ProviderSet::new(None);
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

        let mut providers = ProviderSet::new(None);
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
