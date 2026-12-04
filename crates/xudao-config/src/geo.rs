use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use geosite_rs::{GeoIpList, GeoSiteList, decode_geoip, decode_geosite};
use ipnet::IpNet;
use xudao_rules::Rule;

use crate::error::ConfigError;

const MAX_GEO_FILE_BYTES: u64 = 256 * 1024 * 1024;

pub(crate) fn expand_geo_rules(
    rules: Vec<Rule>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    let needs_geoip = rules
        .iter()
        .any(|rule| matches!(rule, Rule::GeoIp { code, .. } if !is_private_code(code)));
    let needs_geosite = rules
        .iter()
        .any(|rule| matches!(rule, Rule::GeoSite { .. }));
    if !needs_geoip && !needs_geosite {
        return Ok(rules);
    }

    let geoip = if needs_geoip {
        let path = resolve_path(geoip_path, "XUDAO_GEOIP_PATH", "geoip.dat").ok_or_else(|| {
            ConfigError::Invalid(
                "GEOIP rules require geoip.dat; set general.geoip_path or XUDAO_GEOIP_PATH"
                    .to_string(),
            )
        })?;
        Some(decode_geoip(&read_file(&path)?).map_err(|error| {
            ConfigError::Invalid(format!(
                "failed to parse geoip data {}: {error}",
                path.display()
            ))
        })?)
    } else {
        None
    };
    let geosite = if needs_geosite {
        let path =
            resolve_path(geosite_path, "XUDAO_GEOSITE_PATH", "geosite.dat").ok_or_else(|| {
                ConfigError::Invalid(
                    "GEOSITE rules require geosite.dat; set general.geosite_path or XUDAO_GEOSITE_PATH"
                        .to_string(),
                )
            })?;
        Some(decode_geosite(&read_file(&path)?).map_err(|error| {
            ConfigError::Invalid(format!(
                "failed to parse geosite data {}: {error}",
                path.display()
            ))
        })?)
    } else {
        None
    };

    let mut expanded = Vec::with_capacity(rules.len());
    for rule in rules {
        match rule {
            Rule::GeoIp { code, target } => {
                if is_private_code(&code) {
                    expand_private(&target, &mut expanded);
                    continue;
                }
                let list = geoip
                    .as_ref()
                    .ok_or_else(|| ConfigError::Invalid("geoip data was not loaded".to_string()))?;
                expand_geoip(list, &code, &target, &mut expanded)?;
            }
            Rule::GeoSite { code, target } => {
                let list = geosite.as_ref().ok_or_else(|| {
                    ConfigError::Invalid("geosite data was not loaded".to_string())
                })?;
                expand_geosite(list, &code, &target, &mut expanded, warnings)?;
            }
            other => expanded.push(other),
        }
    }
    Ok(expanded)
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
    let entry = list
        .entry
        .iter()
        .find(|entry| entry.country_code.eq_ignore_ascii_case(code))
        .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOSITE code `{code}`")))?;

    let mut skipped_regex = 0;
    for domain in &entry.domain {
        if domain.value.trim().is_empty() {
            continue;
        }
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
            "GEOSITE `{code}` skipped {skipped_regex} regex entries"
        ));
    }
    Ok(())
}

fn resolve_path(explicit: Option<&Path>, env: &str, default: &str) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Some(path) = std::env::var_os(env) {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from(default);
    path.exists().then_some(path)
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
    use geosite_rs::{Cidr, Domain, GeoIp, GeoSite};

    #[test]
    fn expands_geoip_and_geosite_rules() {
        let directory = tempfile::tempdir().expect("temp dir");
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

        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![
                Rule::GeoIp {
                    code: "TEST".to_string(),
                    target: "DIRECT".to_string(),
                },
                Rule::GeoSite {
                    code: "TEST".to_string(),
                    target: "REJECT".to_string(),
                },
            ],
            Some(&geoip_path),
            Some(&geosite_path),
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 4);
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
        assert!(matches!(&rules[3], Rule::Domain { .. }));
    }
}
