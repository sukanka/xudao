//! Bounded local MMDB-backed expansion of `IP-ASN` and `SRC-IP-ASN` rules.
//!
//! The database is opened only when an ASN rule is present. Prefixes for the
//! referenced ASNs are materialized once at load time into sorted matchers, so
//! routing never reads a file or scans the database on the hot path.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use maxminddb::{Reader, WithinOptions, WithinStep};
use serde::Deserialize;
use xudao_rules::{IpMatcher, Rule};

use crate::error::ConfigError;

const MAX_ASN_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// The public GeoLite2-ASN database is far below these bounds; hostile files
/// must fail instead of consuming unbounded time or memory at load time.
const MAX_ASN_NODES: u32 = 8_000_000;
const MAX_ASN_WORK: u64 = 64_000_000;
const MAX_ASN_WORK_STEP: u64 = 1;
const MAX_ASN_DECODED: usize = 2_000_000;
const MAX_ASN_PREFIXES: usize = 4_000_000;
const ASN_FILE_NAMES: [&str; 2] = ["ASN.mmdb", "asn.mmdb"];

#[derive(Deserialize)]
struct AsnRecord {
    autonomous_system_number: Option<u32>,
}

struct AsnData {
    reader: Reader<Vec<u8>>,
}

/// Expand raw `IP-ASN`/`SRC-IP-ASN` rules into compiled prefix matchers.
///
/// Returns the rules unchanged and performs no file access when no ASN rule is
/// referenced. A referenced rule requires a bounded, validated local database.
pub(crate) fn expand_asn_rules(
    rules: Vec<Rule>,
    base: Option<&Path>,
    private: bool,
    _warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    let mut asns = BTreeSet::new();
    let mut referenced = 0usize;
    collect_asns(&rules, &mut asns, &mut referenced);
    if referenced == 0 {
        return Ok(rules);
    }
    if private {
        return Err(ConfigError::Unsupported(
            "IP-ASN rules require a trusted local ASN database and are not available to private loads"
                .to_string(),
        ));
    }
    let path = discover_asn_path(base).ok_or_else(|| {
        ConfigError::Invalid(
            "IP-ASN rules require a local ASN.mmdb or asn.mmdb next to the configuration"
                .to_string(),
        )
    })?;
    let matchers = AsnData::load(&path)?.compile(&asns)?;
    let mut expanded = Vec::with_capacity(rules.len());
    for rule in rules {
        expanded.push(replace_asn(rule, &matchers));
    }
    Ok(expanded)
}

fn normalize_network(ip: std::net::IpAddr, prefix: u8) -> Option<IpNet> {
    match ip {
        std::net::IpAddr::V4(address) => IpNet::new(address.into(), prefix).ok(),
        std::net::IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) if prefix >= 96 => IpNet::new(mapped.into(), prefix - 96).ok(),
            Some(_) => None,
            None => IpNet::new(address.into(), prefix).ok(),
        },
    }
}

fn discover_asn_path(base: Option<&Path>) -> Option<PathBuf> {
    let base = base?;
    ASN_FILE_NAMES
        .iter()
        .map(|name| base.join(name))
        .find(|path| path.is_file())
}

fn collect_asns(rules: &[Rule], asns: &mut BTreeSet<u32>, referenced: &mut usize) {
    for rule in rules {
        match rule {
            Rule::IpAsn { asn, .. } | Rule::SrcIpAsn { asn, .. } => {
                asns.insert(*asn);
                *referenced += 1;
            }
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                collect_asns(rules, asns, referenced)
            }
            _ => {}
        }
    }
}

/// True when raw ASN rules survived expansion, which would silently never match.
pub(crate) fn has_unexpanded_asn(rules: &[Rule]) -> bool {
    rules.iter().any(|rule| match rule {
        Rule::IpAsn { .. } | Rule::SrcIpAsn { .. } => true,
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            has_unexpanded_asn(rules)
        }
        _ => false,
    })
}

fn replace_asn(rule: Rule, matchers: &BTreeMap<u32, Arc<IpMatcher>>) -> Rule {
    let matcher = |asn: u32| {
        matchers
            .get(&asn)
            .cloned()
            .unwrap_or_else(|| Arc::new(IpMatcher::new()))
    };
    match rule {
        Rule::IpAsn {
            asn,
            no_resolve,
            target,
        } => Rule::IpAsnSet {
            asn,
            matcher: matcher(asn),
            no_resolve,
            target,
        },
        Rule::SrcIpAsn { asn, target } => Rule::SrcIpAsnSet {
            asn,
            matcher: matcher(asn),
            target,
        },
        Rule::And { rules, target } => Rule::And {
            rules: rules
                .into_iter()
                .map(|rule| replace_asn(rule, matchers))
                .collect(),
            target,
        },
        Rule::Or { rules, target } => Rule::Or {
            rules: rules
                .into_iter()
                .map(|rule| replace_asn(rule, matchers))
                .collect(),
            target,
        },
        Rule::Not { rules, target } => Rule::Not {
            rules: rules
                .into_iter()
                .map(|rule| replace_asn(rule, matchers))
                .collect(),
            target,
        },
        other => other,
    }
}

impl AsnData {
    fn load(path: &Path) -> Result<Self, ConfigError> {
        let metadata = std::fs::metadata(path).map_err(|error| {
            ConfigError::Invalid(format!("failed to read ASN database: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(ConfigError::Invalid(
                "ASN database is not a regular file".to_string(),
            ));
        }
        if metadata.len() > MAX_ASN_FILE_BYTES {
            return Err(ConfigError::Invalid(format!(
                "ASN database is too large ({} bytes)",
                metadata.len()
            )));
        }
        let file = std::fs::File::open(path).map_err(|error| {
            ConfigError::Invalid(format!("failed to read ASN database: {error}"))
        })?;
        let mut bytes = Vec::with_capacity(metadata.len().min(MAX_ASN_FILE_BYTES) as usize);
        let mut limited = file.take(MAX_ASN_FILE_BYTES + 1);
        limited.read_to_end(&mut bytes).map_err(|error| {
            ConfigError::Invalid(format!("failed to read ASN database: {error}"))
        })?;
        if bytes.len() as u64 > MAX_ASN_FILE_BYTES {
            return Err(ConfigError::Invalid(
                "ASN database exceeds the size limit".to_string(),
            ));
        }
        let reader = Reader::from_source(bytes)
            .map_err(|error| ConfigError::Invalid(format!("invalid ASN database: {error}")))?;
        let database = reader.metadata();
        if database.binary_format_major_version != 2 {
            return Err(ConfigError::Invalid(
                "unsupported ASN database format version".to_string(),
            ));
        }
        let kind = database.database_type.to_ascii_lowercase();
        if ![
            "geolite2-asn",
            // DB-IP Lite databases are record-compatible with GeoLite2-ASN.
            "dbip-asn-lite",
            "dbip-asn",
            "ipinfo_asn",
            "ipinfo-asn",
        ]
        .contains(&kind.as_str())
        {
            return Err(ConfigError::Invalid(format!(
                "unsupported ASN database type `{}`",
                database.database_type
            )));
        }
        if !matches!(database.ip_version, 4 | 6) {
            return Err(ConfigError::Invalid(
                "unsupported ASN database address family".to_string(),
            ));
        }
        if !matches!(database.record_size, 24 | 28 | 32) || database.node_count > MAX_ASN_NODES {
            return Err(ConfigError::Invalid(
                "unsupported ASN database shape".to_string(),
            ));
        }
        Ok(Self { reader })
    }

    fn compile(&self, used: &BTreeSet<u32>) -> Result<BTreeMap<u32, Arc<IpMatcher>>, ConfigError> {
        let mut networks: BTreeMap<u32, Vec<IpNet>> =
            used.iter().map(|asn| (*asn, Vec::new())).collect();
        let mut cache: BTreeMap<usize, Option<u32>> = BTreeMap::new();
        let mut records = 0usize;
        let mut asn_records = 0usize;
        let mut retained = 0usize;
        let mut work = 0u64;
        let mut networks_iter = self
            .reader
            .networks(WithinOptions::default())
            .map_err(|error| ConfigError::Invalid(format!("invalid ASN database: {error}")))?;
        loop {
            let result = match networks_iter
                .next_with_budget(MAX_ASN_WORK_STEP)
                .map_err(|error| ConfigError::Invalid(format!("invalid ASN database: {error}")))?
            {
                WithinStep::Item(result) => result,
                WithinStep::Paused => {
                    work = work.saturating_add(MAX_ASN_WORK_STEP);
                    if work > MAX_ASN_WORK {
                        return Err(ConfigError::Invalid(
                            "ASN database exceeds the work limit".to_string(),
                        ));
                    }
                    continue;
                }
                WithinStep::Done => break,
            };
            work = work.saturating_add(1);
            if work > MAX_ASN_WORK {
                return Err(ConfigError::Invalid(
                    "ASN database exceeds the work limit".to_string(),
                ));
            }
            let Some(offset) = result.offset() else {
                continue;
            };
            let asn = match cache.get(&offset) {
                Some(asn) => *asn,
                None => {
                    records += 1;
                    let asn = result
                        .decode::<AsnRecord>()
                        .map_err(|error| {
                            ConfigError::Invalid(format!("invalid ASN database: {error}"))
                        })?
                        .and_then(|record| record.autonomous_system_number);
                    asn_records += usize::from(asn.is_some());
                    if cache.len() >= MAX_ASN_DECODED {
                        return Err(ConfigError::Invalid(
                            "ASN database has too many records".to_string(),
                        ));
                    }
                    cache.insert(offset, asn);
                    asn
                }
            };
            let Some(asn) = asn else {
                continue;
            };
            let Some(networks) = networks.get_mut(&asn) else {
                continue;
            };
            let network = result
                .network()
                .map_err(|error| ConfigError::Invalid(format!("invalid ASN database: {error}")))?;
            let Some(network) = normalize_network(network.ip(), network.prefix()) else {
                continue;
            };
            retained += 1;
            if retained > MAX_ASN_PREFIXES {
                return Err(ConfigError::Invalid(
                    "ASN database has too many retained networks".to_string(),
                ));
            }
            networks.push(network);
        }
        if records == 0 {
            return Err(ConfigError::Invalid(
                "ASN database contains no decoded records".to_string(),
            ));
        }
        if asn_records == 0 {
            return Err(ConfigError::Invalid(
                "ASN database contains no autonomous system records".to_string(),
            ));
        }
        let mut compiled = BTreeMap::new();
        for (asn, mut networks) in networks {
            networks.sort_unstable_by_key(|network| (network.network(), network.prefix_len()));
            networks.dedup();
            let mut matcher = IpMatcher::new();
            for network in networks {
                matcher.push(network);
            }
            compiled.insert(asn, Arc::new(matcher));
        }
        Ok(compiled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asn_rule(asn: u32) -> Rule {
        Rule::IpAsn {
            asn,
            no_resolve: false,
            target: "PROXY".into(),
        }
    }

    #[test]
    fn unreferenced_rules_do_not_touch_the_database() {
        let rules = vec![Rule::Match {
            target: "DIRECT".into(),
        }];
        let expanded = expand_asn_rules(rules.clone(), None, false, &mut Vec::new()).unwrap();
        assert_eq!(expanded, rules);
        assert!(expand_asn_rules(rules, None, true, &mut Vec::new()).is_ok());
    }

    #[test]
    fn referenced_rules_require_a_trusted_local_database() {
        let rules = vec![asn_rule(15169)];
        assert!(expand_asn_rules(rules.clone(), None, false, &mut Vec::new()).is_err());
        assert!(expand_asn_rules(rules, None, true, &mut Vec::new()).is_err());
    }

    #[test]
    fn invalid_or_unrecognized_databases_fail_closed() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("ASN.mmdb");
        std::fs::write(&path, b"not a database").expect("write");
        let rules = vec![asn_rule(15169)];
        assert!(
            expand_asn_rules(
                rules.clone(),
                Some(directory.path()),
                false,
                &mut Vec::new()
            )
            .is_err()
        );
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("directory");
        assert!(expand_asn_rules(rules, Some(directory.path()), false, &mut Vec::new()).is_err());
    }

    #[test]
    fn public_fixture_materializes_only_referenced_asns() {
        let Ok(path) = std::env::var("XUDAO_ASN_TEST_DB") else {
            return;
        };
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::copy(path, directory.path().join("ASN.mmdb")).expect("copy fixture");
        let rules = vec![
            asn_rule(15169),
            Rule::SrcIpAsn {
                asn: 1221,
                target: "PROXY".into(),
            },
        ];
        let expanded =
            expand_asn_rules(rules, Some(directory.path()), false, &mut Vec::new()).unwrap();
        let Rule::IpAsnSet { matcher, .. } = &expanded[0] else {
            panic!("expanded v4 rule");
        };
        assert!(matcher.contains("1.0.0.1".parse().unwrap()));
        assert!(!matcher.contains("1.128.0.1".parse().unwrap()));
        let Rule::SrcIpAsnSet { matcher, .. } = &expanded[1] else {
            panic!("expanded source rule");
        };
        assert!(matcher.contains("1.128.0.1".parse().unwrap()));
        assert!(matcher.contains("2001:8000::1".parse().unwrap()));
    }

    #[test]
    fn logical_conditions_are_expanded_in_place() {
        let mut matcher = IpMatcher::new();
        matcher.push("1.0.0.0/24".parse().unwrap());
        let compiled = BTreeMap::from([(15169u32, Arc::new(matcher))]);
        let rule = Rule::And {
            rules: vec![asn_rule(15169)],
            target: "PROXY".into(),
        };
        let Rule::And { rules, .. } = replace_asn(rule, &compiled) else {
            panic!("logical rule");
        };
        let Rule::IpAsnSet { matcher, .. } = &rules[0] else {
            panic!("expanded condition");
        };
        assert!(matcher.contains("1.0.0.1".parse().unwrap()));
    }

    #[test]
    fn config_load_expands_referenced_asn_rules() {
        let Ok(source) = std::env::var("XUDAO_ASN_TEST_DB") else {
            return;
        };
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::copy(source, directory.path().join("ASN.mmdb")).expect("copy fixture");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            "mixed-port: 7890\nrules: ['IP-ASN,15169,DIRECT', 'SRC-IP-ASN,1221,DIRECT', 'MATCH,DIRECT']\n",
        )
        .expect("write config");
        let loaded = crate::load_from_path(&path).expect("load");
        assert!(matches!(
            &loaded.config.rules[0],
            Rule::IpAsnSet { asn: 15169, .. }
        ));
        assert!(matches!(
            &loaded.config.rules[1],
            Rule::SrcIpAsnSet { asn: 1221, .. }
        ));
    }

    #[test]
    fn validation_rejects_asn_rules_that_never_expanded() {
        let config = crate::Config {
            rules: vec![Rule::IpAsn {
                asn: 15169,
                no_resolve: false,
                target: "DIRECT".into(),
            }],
            ..crate::Config::default()
        };
        assert!(
            crate::load::validate(
                &config,
                &mut Vec::new(),
                crate::ConfigFormat::MihomoYaml,
                true,
            )
            .is_err()
        );
    }
}
