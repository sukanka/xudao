use std::collections::BTreeMap;

use serde::Deserialize;

use crate::{ConfigError, PortRange, SnifferConfig, SnifferProtocol, warn_extra};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct SnifferInput {
    #[serde(default, deserialize_with = "crate::present")]
    enable: Option<bool>,
    #[serde(default)]
    force_dns_mapping: Option<bool>,
    #[serde(default)]
    parse_pure_ip: Option<bool>,
    #[serde(default)]
    override_destination: Option<bool>,
    #[serde(default)]
    sniff: BTreeMap<String, ProtocolInput>,
    #[serde(default, deserialize_with = "crate::present")]
    skip_domain: Option<Vec<String>>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

impl SnifferInput {
    pub(crate) fn overlay(&mut self, other: Self) {
        self.enable = other.enable.or(self.enable);
        self.force_dns_mapping = other.force_dns_mapping.or(self.force_dns_mapping);
        self.parse_pure_ip = other.parse_pure_ip.or(self.parse_pure_ip);
        self.override_destination = other.override_destination.or(self.override_destination);
        self.skip_domain = other.skip_domain.or(self.skip_domain.take());
        self.extra.extend(other.extra);
        for (name, protocol) in other.sniff {
            let key = SnifferProtocol::parse(&name)
                .and_then(|_| {
                    self.sniff
                        .keys()
                        .find(|key| key.eq_ignore_ascii_case(&name))
                })
                .cloned()
                .unwrap_or(name);
            let entry = self.sniff.entry(key).or_default();
            entry.ports = protocol.ports.or(entry.ports.take());
            entry.extra.extend(protocol.extra);
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct ProtocolInput {
    #[serde(default, deserialize_with = "crate::present")]
    ports: Option<Vec<PortSpecValue>>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PortSpecValue {
    Number(u16),
    Text(String),
}

impl PortSpecValue {
    fn into_range(self, context: &str) -> Result<PortRange, ConfigError> {
        match self {
            Self::Number(port) => PortRange::new(port, port).ok_or_else(|| {
                ConfigError::Invalid(format!("{context}: port {port} is not a valid port number"))
            }),
            Self::Text(value) => PortRange::parse(&value).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "{context}: `{value}` is not a valid port or port range"
                ))
            }),
        }
    }
}

pub(crate) fn convert_sniffer(
    sniffer: Option<SnifferInput>,
    warnings: &mut Vec<String>,
) -> Result<SnifferConfig, ConfigError> {
    let Some(sniffer) = sniffer else {
        return Ok(SnifferConfig::default());
    };
    warn_extra(warnings, "sniffer", &sniffer.extra);
    let mut protocols = BTreeMap::new();
    for (protocol, spec) in sniffer.sniff {
        let Some(protocol) = SnifferProtocol::parse(&protocol) else {
            warnings.push(format!(
                "sniffer protocol `{protocol}` is not supported; ignored"
            ));
            continue;
        };
        let specs = spec.ports.unwrap_or_default();
        if protocol == SnifferProtocol::Dns
            && sniffer.enable.unwrap_or_default()
            && sniffer.parse_pure_ip.unwrap_or(false)
            && !specs.is_empty()
            && let Some(key) = sniffer
                .extra
                .keys()
                .chain(spec.extra.keys())
                .find(|key| key.starts_with("skip-") || key.starts_with("skip_"))
        {
            return Err(ConfigError::Unsupported(format!(
                "DNS sniffing cannot honor sniffer exclusion `{key}`"
            )));
        }
        warn_extra(
            warnings,
            &format!("sniffer {}", protocol.as_str()),
            &spec.extra,
        );
        let mut ports = Vec::with_capacity(specs.len());
        for port in specs {
            ports.push(port.into_range(&format!("sniffer {}", protocol.as_str()))?);
        }
        protocols.insert(protocol, ports);
    }

    Ok(SnifferConfig {
        enable: sniffer.enable.unwrap_or_default(),
        force_dns_mapping: sniffer.force_dns_mapping.unwrap_or(false),
        parse_pure_ip: sniffer.parse_pure_ip.unwrap_or(false),
        override_destination: sniffer.override_destination.unwrap_or(false),
        protocols,
        skip_domain: sniffer.skip_domain.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_mihomo, parse_native};

    const TOML: &str = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[sniffer]
enable = true
parse-pure-ip = true
skip-domain = ["+.private.test"]
[sniffer.sniff.DNS]
ports = [53, "5300-5302"]
"#;
    const YAML: &str = "mixed-port: 7890\nsniffer:\n  enable: true\n  parse-pure-ip: true\n  skip-domain: ['+.private.test']\n  sniff:\n    dns: {ports: [53, '5300-5302']}\n";

    #[test]
    fn dns_sniff_maps_explicit_ports_in_both_frontends() {
        let native = parse_native(TOML).expect("native").config.sniffer;
        let yaml = parse_mihomo(YAML).expect("YAML").config.sniffer;
        assert_eq!(native, yaml);
        assert!(native.enable && native.parse_pure_ip);
        assert_eq!(native.skip_domain, ["+.private.test"]);
        assert_eq!(
            native.protocols[&SnifferProtocol::Dns],
            [
                PortRange { start: 53, end: 53 },
                PortRange {
                    start: 5300,
                    end: 5302
                }
            ]
        );
        for ports in ["[]", "[0]", "['5302-5300']"] {
            let native = parse_native(&TOML.replace("[53, \"5300-5302\"]", ports));
            let yaml = parse_mihomo(&YAML.replace("[53, '5300-5302']", ports));
            if ports == "[]" {
                for loaded in [native, yaml] {
                    assert!(
                        loaded.expect("empty ports").config.sniffer.protocols
                            [&SnifferProtocol::Dns]
                            .is_empty()
                    );
                }
            } else {
                assert!(native.is_err() && yaml.is_err(), "{ports}");
            }
        }
    }

    #[test]
    fn dns_sniff_fails_closed_on_unsupported_exclusions() {
        let yaml = YAML.replace("  sniff:", "  skip-src-address: [127.0.0.0/8]\n  sniff:");
        assert!(
            parse_mihomo(&yaml)
                .expect_err("unsupported exclusion")
                .to_string()
                .contains("skip-src-address")
        );
        let toml = TOML.replace(
            "[sniffer.sniff.DNS]",
            "skip-dst-address = ['::1/128']\n[sniffer.sniff.DNS]",
        );
        assert!(
            parse_native(&toml)
                .expect_err("unsupported exclusion")
                .to_string()
                .contains("skip-dst-address")
        );
        let http = parse_mihomo(&yaml.replace("    dns:", "    HTTP:")).expect("HTTP config");
        assert!(
            http.warnings
                .iter()
                .any(|warning| warning.contains("skip-src-address"))
        );
    }
}
