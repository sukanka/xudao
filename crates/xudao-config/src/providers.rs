use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::Rule;

use crate::error::ConfigError;
use crate::fetch::{read_text, resolve_path};
use crate::model::{ProxyProviderKind, RuleProvider};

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
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
enum ProviderRules {
    Domain(Vec<String>),
    IpCidr(Vec<IpNet>),
    Classical(Vec<String>),
}

impl ProviderRules {
    fn len(&self) -> usize {
        match self {
            Self::Domain(values) => values.len(),
            Self::IpCidr(values) => values.len(),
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

    pub fn expand(&mut self, name: &str, target: &str) -> Result<Vec<Rule>, ConfigError> {
        if target.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "rule-set target must not be empty".to_string(),
            ));
        }
        let rules = if let Some(rules) = self.loaded.get(name) {
            rules.clone()
        } else {
            let spec = self.specs.get(name).ok_or_else(|| {
                ConfigError::Invalid(format!("rule provider `{name}` is not defined"))
            })?;
            let rules = load_provider(name, spec, self.base.as_deref())?;
            self.loaded.insert(name.to_string(), rules.clone());
            rules
        };

        match rules {
            ProviderRules::Domain(values) => Ok(values
                .into_iter()
                .map(|value| Rule::DomainSuffix {
                    value,
                    target: target.to_string(),
                })
                .collect()),
            ProviderRules::IpCidr(values) => Ok(values
                .into_iter()
                .map(|value| Rule::IpCidr {
                    value,
                    target: target.to_string(),
                    no_resolve: true,
                })
                .collect()),
            ProviderRules::Classical(entries) => {
                let mut rules = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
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
                    rules.push(rule);
                }
                Ok(rules)
            }
        }
    }
}

fn load_provider(
    name: &str,
    spec: &ProviderSpec,
    base: Option<&Path>,
) -> Result<ProviderRules, ConfigError> {
    let path = resolve_path(base, &spec.path);
    let text = read_text("rule provider", name, &path)?;

    let entries = match spec.format {
        ProviderFormat::Yaml => parse_yaml(name, &path, &text)?,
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

    match spec.behavior {
        ProviderBehavior::Domain => {
            let mut values = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                values.push(normalize_domain(name, index, entry)?);
            }
            Ok(ProviderRules::Domain(values))
        }
        ProviderBehavior::IpCidr => {
            let mut values = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                let network = entry.parse::<IpNet>().map_err(|error| {
                    ConfigError::Invalid(format!(
                        "rule provider `{name}` entry {} (`{entry}`) is not a CIDR: {error}",
                        index + 1
                    ))
                })?;
                values.push(network);
            }
            Ok(ProviderRules::IpCidr(values))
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
    if entry
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '*' | '?' | '/'))
    {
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
        assert_eq!(rules.len(), 2);
        assert!(matches!(
            &rules[0],
            Rule::DomainSuffix { value, target } if value == "example.com" && target == "REJECT"
        ));
        assert!(matches!(
            &rules[1],
            Rule::DomainSuffix { value, .. } if value == "example.org"
        ));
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
        assert_eq!(rules.len(), 2);
        assert!(matches!(
            &rules[0],
            Rule::IpCidr { target, no_resolve: true, .. } if target == "DIRECT"
        ));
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
}
