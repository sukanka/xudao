use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use geosite_rs::{GeoIpList, GeoSiteList, decode_geoip, decode_geosite};
use ipnet::IpNet;
use xudao_rules::Rule;

use crate::error::ConfigError;

const MAX_GEO_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_GEOSITE_DOMAINS: usize = 200_000;

pub(crate) fn expand_geo_rules(
    rules: Vec<Rule>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    base: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    let needs_geoip = rules.iter().any(rule_needs_geoip);
    let needs_geosite = rules.iter().any(rule_needs_geosite);

    let geoip = if needs_geoip {
        match resolve_geo_path(
            geoip_path,
            "XUDAO_GEOIP_PATH",
            base,
            &["GeoIP.dat", "geoip.dat"],
        ) {
            Some(path) => Some(decode_geoip(&read_file(&path)?).map_err(|error| {
                ConfigError::Invalid(format!(
                    "failed to parse geoip data {}: {error}",
                    path.display()
                ))
            })?),
            None => {
                let count = count_geoip(&rules);
                warnings.push(format!(
                    "geoip.dat was not found; {count} GEOIP rule(s) are kept unexpanded and will not match until geo data is available"
                ));
                None
            }
        }
    } else {
        None
    };
    let geosite = if needs_geosite {
        match resolve_geo_path(
            geosite_path,
            "XUDAO_GEOSITE_PATH",
            base,
            &["GeoSite.dat", "geosite.dat"],
        ) {
            Some(path) => Some(decode_geosite(&read_file(&path)?).map_err(|error| {
                ConfigError::Invalid(format!(
                    "failed to parse geosite data {}: {error}",
                    path.display()
                ))
            })?),
            None => {
                let count = count_geosite(&rules);
                warnings.push(format!(
                    "geosite.dat was not found; {count} GEOSITE rule(s) are kept unexpanded and will not match until geo data is available"
                ));
                None
            }
        }
    } else {
        None
    };

    let mut expanded = Vec::with_capacity(rules.len());
    for rule in rules {
        expand_top_level(
            rule,
            geoip.as_ref(),
            geosite.as_ref(),
            &mut expanded,
            warnings,
        )?;
    }
    Ok(expanded)
}

/// A decoded `GeoSite.dat`, reusable for DNS-side domain expansion.
///
/// Loading is bounded by [`MAX_GEO_FILE_BYTES`] and shared across all codes so
/// expanding several `nameserver-policy` or `fake-ip-filter` entries decodes
/// the database only once.
pub struct GeoSiteData {
    list: GeoSiteList,
}

impl GeoSiteData {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let data = read_file(path)?;
        let list = decode_geosite(&data).map_err(|error| {
            ConfigError::Invalid(format!(
                "failed to parse geosite data {}: {error}",
                path.display()
            ))
        })?;
        Ok(Self { list })
    }

    /// Return DNS match patterns for `code`.
    ///
    /// `code` may carry an `@attribute` suffix, which filters entries exactly
    /// like `GEOSITE` rule expansion. Keyword entries become `*value*` globs,
    /// suffix entries become `+.value`, exact entries stay literal, and regex
    /// entries are skipped because the DNS matcher has no regex support.
    pub fn domains(&self, code: &str) -> Result<Vec<String>, ConfigError> {
        let (base_code, attribute) = split_attribute(code);
        let base_code = base_code.trim();
        if base_code.is_empty() {
            return Err(ConfigError::Invalid(
                "geosite code must not be empty".to_string(),
            ));
        }
        let entry = self
            .list
            .entry
            .iter()
            .find(|entry| entry.country_code.eq_ignore_ascii_case(base_code))
            .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOSITE code `{base_code}`")))?;

        let mut patterns = Vec::new();
        for domain in &entry.domain {
            if let Some(attribute) = attribute {
                if !domain
                    .attribute
                    .iter()
                    .any(|candidate| candidate.key.eq_ignore_ascii_case(attribute))
                {
                    continue;
                }
            }
            let value = domain.value.trim();
            if value.is_empty() {
                continue;
            }
            if patterns.len() >= MAX_GEOSITE_DOMAINS {
                return Err(ConfigError::Invalid(format!(
                    "GEOSITE code `{base_code}` expands to more than {MAX_GEOSITE_DOMAINS} domains"
                )));
            }
            match domain.r#type {
                0 => patterns.push(format!("*{value}*")),
                1 => {}
                2 => patterns.push(format!("+.{value}")),
                3 => patterns.push(value.to_string()),
                _ => {}
            }
        }
        Ok(patterns)
    }
}

/// Decode a `GeoSite.dat` and return the DNS match patterns for `code`.
///
/// Prefer [`GeoSiteData`] when expanding more than one code.
pub fn geosite_domains(path: &Path, code: &str) -> Result<Vec<String>, ConfigError> {
    GeoSiteData::load(path)?.domains(code)
}

fn rule_needs_geoip(rule: &Rule) -> bool {
    match rule {
        Rule::GeoIp { code, .. } => !is_private_code(code),
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            rules.iter().any(rule_needs_geoip)
        }
        _ => false,
    }
}

fn rule_needs_geosite(rule: &Rule) -> bool {
    match rule {
        Rule::GeoSite { .. } => true,
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            rules.iter().any(rule_needs_geosite)
        }
        _ => false,
    }
}

fn count_geoip(rules: &[Rule]) -> usize {
    rules
        .iter()
        .map(|rule| match rule {
            Rule::GeoIp { code, .. } if !is_private_code(code) => 1,
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                count_geoip(rules)
            }
            _ => 0,
        })
        .sum()
}

fn count_geosite(rules: &[Rule]) -> usize {
    rules
        .iter()
        .map(|rule| match rule {
            Rule::GeoSite { .. } => 1,
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                count_geosite(rules)
            }
            _ => 0,
        })
        .sum()
}

fn expand_top_level(
    rule: Rule,
    geoip: Option<&GeoIpList>,
    geosite: Option<&GeoSiteList>,
    expanded: &mut Vec<Rule>,
    warnings: &mut Vec<String>,
) -> Result<(), ConfigError> {
    match rule {
        Rule::GeoIp {
            code,
            target,
            no_resolve,
        } if is_private_code(&code) => {
            let _ = no_resolve;
            expand_private(&target, expanded);
            Ok(())
        }
        Rule::GeoIp {
            code,
            target,
            no_resolve,
        } => {
            let Some(list) = geoip else {
                expanded.push(Rule::GeoIp {
                    code,
                    target,
                    no_resolve,
                });
                return Ok(());
            };
            expand_geoip(list, &code, &target, expanded)
        }
        Rule::GeoSite { code, target } => {
            let Some(list) = geosite else {
                expanded.push(Rule::GeoSite { code, target });
                return Ok(());
            };
            expand_geosite(list, &code, &target, expanded, warnings)
        }
        Rule::And { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite, warnings)?;
            expanded.push(Rule::And { rules, target });
            Ok(())
        }
        Rule::Or { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite, warnings)?;
            expanded.push(Rule::Or { rules, target });
            Ok(())
        }
        Rule::Not { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite, warnings)?;
            expanded.push(Rule::Not { rules, target });
            Ok(())
        }
        other => {
            expanded.push(other);
            Ok(())
        }
    }
}

fn expand_conditions(
    rules: Vec<Rule>,
    geoip: Option<&GeoIpList>,
    geosite: Option<&GeoSiteList>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    rules
        .into_iter()
        .map(|rule| expand_condition(rule, geoip, geosite, warnings))
        .collect()
}

fn expand_condition(
    rule: Rule,
    geoip: Option<&GeoIpList>,
    geosite: Option<&GeoSiteList>,
    warnings: &mut Vec<String>,
) -> Result<Rule, ConfigError> {
    match rule {
        Rule::GeoIp {
            code, no_resolve, ..
        } => {
            let target = String::new();
            if is_private_code(&code) {
                let mut children = Vec::new();
                expand_private(&target, &mut children);
                return Ok(Rule::Or {
                    rules: children,
                    target,
                });
            }
            let Some(list) = geoip else {
                return Ok(Rule::GeoIp {
                    code,
                    no_resolve,
                    target,
                });
            };
            let mut children = Vec::new();
            expand_geoip(list, &code, &target, &mut children)?;
            Ok(Rule::Or {
                rules: children,
                target,
            })
        }
        Rule::GeoSite { code, .. } => {
            let target = String::new();
            let Some(list) = geosite else {
                return Ok(Rule::GeoSite { code, target });
            };
            let mut children = Vec::new();
            expand_geosite(list, &code, &target, &mut children, warnings)?;
            Ok(Rule::Or {
                rules: children,
                target,
            })
        }
        Rule::And { rules, target } => Ok(Rule::And {
            rules: expand_conditions(rules, geoip, geosite, warnings)?,
            target,
        }),
        Rule::Or { rules, target } => Ok(Rule::Or {
            rules: expand_conditions(rules, geoip, geosite, warnings)?,
            target,
        }),
        Rule::Not { rules, target } => Ok(Rule::Not {
            rules: expand_conditions(rules, geoip, geosite, warnings)?,
            target,
        }),
        other => Ok(other),
    }
}

fn is_private_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("LAN") || code.eq_ignore_ascii_case("PRIVATE")
}

fn expand_private(target: &str, expanded: &mut Vec<Rule>) {
    const PRIVATE: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    for value in PRIVATE {
        let Ok(value) = value.parse::<IpNet>() else {
            continue;
        };
        expanded.push(Rule::IpCidr {
            value,
            target: target.to_string(),
            no_resolve: true,
        });
    }
}

fn expand_geoip(
    list: &GeoIpList,
    code: &str,
    target: &str,
    expanded: &mut Vec<Rule>,
) -> Result<(), ConfigError> {
    let entry = list
        .entry
        .iter()
        .find(|entry| entry.country_code.eq_ignore_ascii_case(code))
        .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOIP code `{code}`")))?;
    if entry.reverse_match {
        return Err(ConfigError::Unsupported(format!(
            "GEOIP `{code}` uses reverse_match, which is not supported"
        )));
    }

    for cidr in &entry.cidr {
        let address = match cidr.ip.len() {
            4 => IpAddr::V4(Ipv4Addr::new(
                cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3],
            )),
            16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&cidr.ip);
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
            _ => continue,
        };
        let prefix = u8::try_from(cidr.prefix).map_err(|_| {
            ConfigError::Invalid(format!("GEOIP `{code}` has an invalid prefix length"))
        })?;
        let network = IpNet::new(address, prefix).map_err(|error| {
            ConfigError::Invalid(format!("GEOIP `{code}` contains an invalid CIDR: {error}"))
        })?;
        expanded.push(Rule::IpCidr {
            value: network,
            target: target.to_string(),
            no_resolve: true,
        });
    }
    Ok(())
}

fn expand_geosite(
    list: &GeoSiteList,
    code: &str,
    target: &str,
    expanded: &mut Vec<Rule>,
    warnings: &mut Vec<String>,
) -> Result<(), ConfigError> {
    let (base_code, attribute) = split_attribute(code);
    let entry = list
        .entry
        .iter()
        .find(|entry| entry.country_code.eq_ignore_ascii_case(base_code))
        .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOSITE code `{base_code}`")))?;

    let mut skipped_regex = 0;
    let mut matched = 0;
    for domain in &entry.domain {
        if let Some(attribute) = attribute {
            if !domain
                .attribute
                .iter()
                .any(|candidate| candidate.key.eq_ignore_ascii_case(attribute))
            {
                continue;
            }
        }
        if domain.value.trim().is_empty() {
            continue;
        }
        matched += 1;
        let target = target.to_string();
        match domain.r#type {
            0 => expanded.push(Rule::DomainKeyword {
                value: domain.value.clone(),
                target,
            }),
            1 => skipped_regex += 1,
            2 => expanded.push(Rule::DomainSuffix {
                value: domain.value.clone(),
                target,
            }),
            3 => expanded.push(Rule::Domain {
                value: domain.value.clone(),
                target,
            }),
            _ => {}
        }
    }
    if skipped_regex > 0 {
        warnings.push(format!(
            "GEOSITE `{base_code}` skipped {skipped_regex} regex entries"
        ));
    }
    if attribute.is_some() && matched == 0 {
        warnings.push(format!(
            "GEOSITE code `{code}` matches no domains; the rule will not match"
        ));
    }
    Ok(())
}

fn split_attribute(code: &str) -> (&str, Option<&str>) {
    match code.split_once('@') {
        Some((base, attribute)) if !attribute.is_empty() => (base, Some(attribute)),
        _ => (code, None),
    }
}

pub(crate) fn discover_geosite_path(base: Option<&Path>) -> Option<PathBuf> {
    resolve_geo_path(
        None,
        "XUDAO_GEOSITE_PATH",
        base,
        &["GeoSite.dat", "geosite.dat"],
    )
}

fn resolve_geo_path(
    explicit: Option<&Path>,
    env: &str,
    base: Option<&Path>,
    names: &[&str],
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Some(path) = std::env::var_os(env) {
        return Some(PathBuf::from(path));
    }
    if let Some(base) = base {
        for name in names {
            let candidate = base.join(name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    for name in names {
        let candidate = PathBuf::from(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn read_file(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        ConfigError::Invalid(format!(
            "failed to read geo data {}: {error}",
            path.display()
        ))
    })?;
    if metadata.len() > MAX_GEO_FILE_BYTES {
        return Err(ConfigError::Invalid(format!(
            "geo data {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        )));
    }
    std::fs::read(path).map_err(|error| {
        ConfigError::Invalid(format!(
            "failed to read geo data {}: {error}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use geosite_rs::domain::Attribute;
    use geosite_rs::{Cidr, Domain, GeoIp, GeoSite};

    fn write_geo_files(directory: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        let geoip_path = directory.path().join("geoip.dat");
        let geosite_path = directory.path().join("geosite.dat");
        let geoip = GeoIpList {
            entry: vec![GeoIp {
                country_code: "TEST".to_string(),
                cidr: vec![Cidr {
                    ip: vec![192, 0, 2, 0],
                    prefix: 24,
                }],
                reverse_match: false,
            }],
        };
        let geosite = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "TEST".to_string(),
                domain: vec![
                    Domain {
                        r#type: 0,
                        value: "keyword".to_string(),
                        attribute: Vec::new(),
                    },
                    Domain {
                        r#type: 2,
                        value: "example.com".to_string(),
                        attribute: vec![Attribute {
                            key: "cn".to_string(),
                            typed_value: None,
                        }],
                    },
                    Domain {
                        r#type: 2,
                        value: "global.example".to_string(),
                        attribute: Vec::new(),
                    },
                    Domain {
                        r#type: 3,
                        value: "full.example.com".to_string(),
                        attribute: Vec::new(),
                    },
                ],
            }],
        };
        std::fs::write(&geoip_path, geosite_rs::encode_geoip(geoip)).expect("write geoip");
        std::fs::write(&geosite_path, geosite_rs::encode_geosite(geosite)).expect("write geosite");
        (geoip_path, geosite_path)
    }

    #[test]
    fn expands_geoip_and_geosite_rules() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (geoip_path, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![
                Rule::GeoIp {
                    code: "TEST".to_string(),
                    no_resolve: false,
                    target: "DIRECT".to_string(),
                },
                Rule::GeoSite {
                    code: "TEST".to_string(),
                    target: "REJECT".to_string(),
                },
            ],
            Some(&geoip_path),
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 5);
        assert!(matches!(
            &rules[0],
            Rule::IpCidr {
                target,
                no_resolve: true,
                ..
            } if target == "DIRECT"
        ));
        assert!(matches!(&rules[1], Rule::DomainKeyword { .. }));
        assert!(matches!(&rules[2], Rule::DomainSuffix { .. }));
        assert!(matches!(&rules[3], Rule::DomainSuffix { .. }));
        assert!(matches!(&rules[4], Rule::Domain { .. }));
    }

    #[test]
    fn filters_geosite_by_attribute() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::GeoSite {
                code: "TEST@CN".to_string(),
                target: "DIRECT".to_string(),
            }],
            None,
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 1);
        assert!(matches!(
            &rules[0],
            Rule::DomainSuffix { value, .. } if value == "example.com"
        ));
    }

    #[test]
    fn expands_nested_logical_geo_conditions() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::And {
                rules: vec![
                    Rule::GeoSite {
                        code: "TEST".to_string(),
                        target: String::new(),
                    },
                    Rule::ProcessName {
                        value: "git".to_string(),
                        target: String::new(),
                    },
                ],
                target: "Git".to_string(),
            }],
            None,
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::And { rules, target } => {
                assert_eq!(target, "Git");
                assert!(matches!(
                    &rules[0],
                    Rule::Or { rules, .. } if rules.len() == 4
                ));
                assert!(matches!(
                    &rules[1],
                    Rule::ProcessName { value, .. } if value == "git"
                ));
            }
            other => panic!("expected AND, got {other:?}"),
        }
    }

    #[test]
    fn public_geosite_helper_returns_match_patterns() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);

        let patterns = geosite_domains(&geosite_path, "TEST").expect("expand geosite");
        assert_eq!(
            patterns,
            vec![
                "*keyword*".to_string(),
                "+.example.com".to_string(),
                "+.global.example".to_string(),
                "full.example.com".to_string(),
            ]
        );

        let data = GeoSiteData::load(&geosite_path).expect("load geosite");
        let filtered = data.domains("test@CN").expect("expand attribute");
        assert_eq!(filtered, vec!["+.example.com".to_string()]);
        assert!(data.domains("MISSING").is_err());
    }

    #[test]
    fn expands_private_geoip_without_database() {
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::GeoIp {
                code: "PRIVATE".to_string(),
                no_resolve: true,
                target: "DIRECT".to_string(),
            }],
            None,
            None,
            None,
            &mut warnings,
        )
        .expect("expand rules");
        assert_eq!(rules.len(), 12);
        assert!(rules.iter().all(|rule| matches!(
            rule,
            Rule::IpCidr {
                no_resolve: true,
                ..
            }
        )));
    }
}
