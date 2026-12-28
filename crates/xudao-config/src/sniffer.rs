use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::Deserialize;

use crate::{ConfigError, PortRange, SnifferConfig, SnifferProtocol, warn_extra};

/// Configuration frontend that produced the sniffer section.
///
/// Deprecated mihomo aliases are expanded only for mihomo YAML; native TOML
/// keeps warning about them so existing native files do not change meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Frontend {
    Mihomo,
    Native,
}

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
    sniff: BTreeMap<String, Option<ProtocolInput>>,
    #[serde(default, deserialize_with = "crate::present")]
    skip_domain: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::present")]
    skip_src_address: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::present")]
    skip_dst_address: Option<Vec<String>>,
    /// Deprecated mihomo alias: protocols to sniff.
    #[serde(default, deserialize_with = "crate::present")]
    sniffing: Option<Vec<String>>,
    /// Deprecated mihomo alias: one port list shared by `sniffing`.
    #[serde(default, deserialize_with = "crate::present")]
    port_whitelist: Option<Vec<PortSpecValue>>,
    /// Original YAML authority to enable mihomo's omitted sniffer defaults.
    #[serde(skip)]
    yaml_defaults_eligible: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

impl SnifferInput {
    pub(crate) fn overlay(&mut self, other: Self) {
        // Decide eligibility from the original YAML document before a native
        // include can add or enable a sniffer block.
        if self.yaml_defaults_eligible.is_none() {
            self.yaml_defaults_eligible = Some(self.declared_defaults_eligible());
        }
        self.enable = other.enable.or(self.enable);
        self.force_dns_mapping = other.force_dns_mapping.or(self.force_dns_mapping);
        self.parse_pure_ip = other.parse_pure_ip.or(self.parse_pure_ip);
        self.override_destination = other.override_destination.or(self.override_destination);
        self.skip_domain = other.skip_domain.or(self.skip_domain.take());
        self.skip_src_address = other.skip_src_address.or(self.skip_src_address.take());
        self.skip_dst_address = other.skip_dst_address.or(self.skip_dst_address.take());
        // An included native file must not activate mihomo-only legacy keys.
        // Only the YAML document's own `sniffing`/`port-whitelist` may expand.
        self.extra.extend(other.extra);
        for (name, protocol) in other.sniff {
            self.merge_protocol(name, protocol);
        }
    }

    /// Whether this document itself enabled a non-DNS mihomo sniffer.
    fn declared_defaults_eligible(&self) -> bool {
        if self.enable != Some(true) {
            return false;
        }
        let mut any_non_dns = false;
        let mut has_dns = false;
        let mut inspect = |name: &str| {
            if let Some(protocol) = SnifferProtocol::parse(name) {
                if protocol == SnifferProtocol::Dns {
                    has_dns = true;
                } else {
                    any_non_dns = true;
                }
            }
        };
        if self.sniff.is_empty() {
            if let Some(names) = &self.sniffing {
                for name in names {
                    inspect(name);
                }
            }
        } else {
            for name in self.sniff.keys() {
                inspect(name);
            }
        }
        any_non_dns && !has_dns
    }

    fn merge_protocol(&mut self, name: String, protocol: Option<ProtocolInput>) {
        // Unknown keys are warned about during conversion and never activate
        // sniffing. Insert them without scanning the protocol map so an
        // include with many unknown names stays linear.
        if SnifferProtocol::parse(&name).is_none() {
            self.sniff.insert(name, protocol);
            return;
        }
        let Some(mut overlay) = protocol else {
            if !self.sniff.keys().any(|key| key.eq_ignore_ascii_case(&name)) {
                self.sniff.insert(
                    name,
                    Some(ProtocolInput {
                        native_default: true,
                        ..ProtocolInput::default()
                    }),
                );
            }
            return;
        };
        if overlay.ports.is_some() {
            let mut inherited_extra = BTreeMap::new();
            self.sniff.retain(|key, entry| {
                if !key.eq_ignore_ascii_case(&name) {
                    return true;
                }
                if let Some(mut entry) = entry.take() {
                    inherited_extra.append(&mut entry.extra);
                    if overlay.override_destination.is_none() {
                        overlay.override_destination = entry.override_destination;
                    }
                }
                false
            });
            overlay.extra.append(&mut inherited_extra);
            overlay.native_default = false;
            self.sniff.insert(name, Some(overlay));
            return;
        }

        let mut matched = false;
        for (key, entry) in self.sniff.iter_mut() {
            if !key.eq_ignore_ascii_case(&name) {
                continue;
            }
            matched = true;
            match entry {
                Some(entry) => {
                    entry.extra.extend(overlay.extra.clone());
                    if overlay.override_destination.is_some() {
                        entry.override_destination = overlay.override_destination;
                    }
                }
                None => {
                    // The YAML entry owns the default-port decision.
                    let mut inherited = overlay.clone();
                    inherited.native_default = false;
                    *entry = Some(inherited);
                }
            }
        }
        if !matched {
            // A protocol added only by the native overlay keeps no ports.
            overlay.native_default = true;
            self.sniff.insert(name, Some(overlay));
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ProtocolInput {
    #[serde(default, deserialize_with = "crate::present")]
    ports: Option<Vec<PortSpecValue>>,
    #[serde(default, deserialize_with = "crate::present")]
    override_destination: Option<bool>,
    /// Set when the native overlay introduces this protocol without ports.
    #[serde(skip)]
    native_default: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Deserialize)]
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

fn parse_ports(specs: Vec<PortSpecValue>, context: &str) -> Result<Vec<PortRange>, ConfigError> {
    specs
        .into_iter()
        .map(|spec| spec.into_range(context))
        .collect()
}

/// Mihomo defaults for a protocol whose `ports` list is omitted.
fn default_ports(protocol: SnifferProtocol) -> Vec<PortRange> {
    match protocol {
        SnifferProtocol::Http => vec![PortRange { start: 80, end: 80 }],
        SnifferProtocol::Tls | SnifferProtocol::Quic => vec![PortRange {
            start: 443,
            end: 443,
        }],
        // DNS sniffing is an opt-in xudao extension and stays disabled by default.
        SnifferProtocol::Dns => Vec::new(),
    }
}

fn parse_address_list(entries: Vec<String>, key: &str) -> Result<Vec<IpNet>, ConfigError> {
    let mut nets = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "sniffer {key}: empty address"
            )));
        }
        let lower = entry.to_ascii_lowercase();
        if lower.starts_with("geoip:") || lower.starts_with("rule-set:") {
            return Err(ConfigError::Unsupported(format!(
                "sniffer {key} entry `{entry}` is not supported; use an IP address or CIDR"
            )));
        }
        let net = if let Ok(net) = IpNet::from_str(entry) {
            net
        } else if let Ok(ip) = IpAddr::from_str(entry) {
            IpNet::from(ip)
        } else {
            return Err(ConfigError::Invalid(format!(
                "sniffer {key}: `{entry}` is not an IP address or CIDR"
            )));
        };
        nets.push(net);
    }
    Ok(nets)
}

/// Unknown exclusions are security-sensitive: rejecting them prevents a typo
/// from silently sniffing traffic the user meant to skip.
fn reject_unknown_exclusions(
    context: &str,
    extra: &BTreeMap<String, serde::de::IgnoredAny>,
) -> Result<(), ConfigError> {
    if let Some(key) = extra
        .keys()
        .find(|key| key.starts_with("skip-") || key.starts_with("skip_"))
    {
        return Err(ConfigError::Unsupported(format!(
            "{context} exclusion `{key}` is not supported"
        )));
    }
    Ok(())
}

pub(crate) fn convert_sniffer(
    sniffer: Option<SnifferInput>,
    warnings: &mut Vec<String>,
    frontend: Frontend,
) -> Result<SnifferConfig, ConfigError> {
    let Some(mut sniffer) = sniffer else {
        return Ok(SnifferConfig::default());
    };
    reject_unknown_exclusions("sniffer", &sniffer.extra)?;
    warn_extra(warnings, "sniffer", &sniffer.extra);

    let yaml_eligible = sniffer
        .yaml_defaults_eligible
        .unwrap_or_else(|| sniffer.declared_defaults_eligible());
    let sniff_empty = sniffer.sniff.is_empty();
    let mut protocols = BTreeMap::new();
    let mut protocol_overrides = BTreeMap::new();
    for (protocol, spec) in std::mem::take(&mut sniffer.sniff) {
        let Some(protocol) = SnifferProtocol::parse(&protocol) else {
            warnings.push(format!(
                "sniffer protocol `{protocol}` is not supported; ignored"
            ));
            continue;
        };
        let spec = spec.unwrap_or_default();
        reject_unknown_exclusions(&format!("sniffer {}", protocol.as_str()), &spec.extra)?;
        warn_extra(
            warnings,
            &format!("sniffer {}", protocol.as_str()),
            &spec.extra,
        );
        let ports = match spec.ports {
            Some(specs) => parse_ports(specs, &format!("sniffer {}", protocol.as_str()))?,
            // Mihomo applies protocol defaults; native TOML keeps an omitted
            // port list empty so existing native files and overlays are stable.
            None if frontend == Frontend::Mihomo && !spec.native_default => default_ports(protocol),
            None => Vec::new(),
        };
        if let Some(override_destination) = spec.override_destination {
            protocol_overrides.insert(protocol, override_destination);
        }
        protocols.insert(protocol, ports);
    }

    apply_legacy_aliases(
        &mut sniffer,
        frontend,
        sniff_empty,
        warnings,
        &mut protocols,
    )?;

    let enabled = sniffer.enable.unwrap_or_default();
    let non_dns = !protocols.is_empty() && !protocols.contains_key(&SnifferProtocol::Dns);
    // Mihomo enables pure-IP sniffing and destination replacement by default
    // for its HTTP/TLS/QUIC sniffer. Keep native TOML and DNS-bearing blocks
    // on the conservative xudao defaults so DNS payload inspection remains an
    // explicit opt-in.
    let implied_defaults = frontend == Frontend::Mihomo && yaml_eligible && enabled && non_dns;
    if frontend == Frontend::Mihomo
        && enabled
        && protocols.contains_key(&SnifferProtocol::Dns)
        && sniffer.parse_pure_ip.is_none()
    {
        warnings.push(
            "sniffer with DNS requires explicit parse-pure-ip; omitted defaults are not applied"
                .to_string(),
        );
    }

    if protocol_overrides.get(&SnifferProtocol::Quic) == Some(&true) {
        warnings.push(
            "sniffer QUIC override-destination is not applied; xudao keeps the original IP"
                .to_string(),
        );
    }

    Ok(SnifferConfig {
        enable: enabled,
        force_dns_mapping: sniffer.force_dns_mapping.unwrap_or(false),
        parse_pure_ip: sniffer.parse_pure_ip.unwrap_or(implied_defaults),
        override_destination: sniffer.override_destination.unwrap_or(implied_defaults),
        protocols,
        protocol_overrides,
        skip_src_address: parse_address_list(
            sniffer.skip_src_address.take().unwrap_or_default(),
            "skip-src-address",
        )?,
        skip_dst_address: parse_address_list(
            sniffer.skip_dst_address.take().unwrap_or_default(),
            "skip-dst-address",
        )?,
        skip_domain: sniffer.skip_domain.unwrap_or_default(),
    })
}

/// Expand mihomo's deprecated `sniffing` and `port-whitelist` aliases.
///
/// Mihomo ignores both when `sniff` is present. Native TOML never supported
/// them; it keeps warning instead of silently accepting a mihomo-only form.
fn apply_legacy_aliases(
    sniffer: &mut SnifferInput,
    frontend: Frontend,
    sniff_empty: bool,
    warnings: &mut Vec<String>,
    protocols: &mut BTreeMap<SnifferProtocol, Vec<PortRange>>,
) -> Result<(), ConfigError> {
    let sniffing = sniffer.sniffing.take().filter(|names| !names.is_empty());
    let whitelist = sniffer.port_whitelist.take();
    if sniffing.is_none() && whitelist.is_none() {
        return Ok(());
    }

    if frontend == Frontend::Native {
        warnings.push(
            "mihomo legacy keys `sniffing` and `port-whitelist` are not supported in native TOML; ignored"
                .to_string(),
        );
        return Ok(());
    }
    if !sniff_empty {
        warnings.push(
            "sniffer `sniffing` and `port-whitelist` are ignored because `sniff` is configured"
                .to_string(),
        );
        return Ok(());
    }
    let Some(sniffing) = sniffing else {
        warnings.push("sniffer `port-whitelist` is ignored without `sniffing`".to_string());
        return Ok(());
    };

    warnings.push("sniffer `sniffing` is deprecated; use `sniff`".to_string());
    let ports = match whitelist {
        Some(specs) => parse_ports(specs, "sniffer port-whitelist")?,
        None => Vec::new(),
    };
    let mut seen = BTreeSet::new();
    for name in sniffing {
        let Some(protocol) = SnifferProtocol::parse(&name) else {
            warnings.push(format!(
                "sniffer sniffing protocol `{name}` is not supported; ignored"
            ));
            continue;
        };
        if !seen.insert(protocol) {
            continue;
        }
        let protocol_ports = if ports.is_empty() {
            default_ports(protocol)
        } else {
            ports.clone()
        };
        protocols.insert(protocol, protocol_ports);
    }
    Ok(())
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

    fn overlay_sniffer(yaml: &str, native: &str) -> Result<SnifferConfig, ConfigError> {
        let mut input: SnifferInput = serde_yaml_ng::from_str(yaml).expect("YAML sniffer");
        input.overlay(toml::from_str(native).expect("native sniffer"));
        convert_sniffer(Some(input), &mut Vec::new(), Frontend::Mihomo)
    }

    fn mihomo(sniffer: &str) -> String {
        format!("mixed-port: 7890\n{sniffer}")
    }

    #[test]
    fn native_ports_override_all_yaml_protocol_spellings() {
        let yaml = "sniff: {TLS: {ports: [443]}, tls: {ports: [8443]}}";
        let replaced = overlay_sniffer(yaml, "[sniff.Tls]\nports = [9443]").expect("replace");
        assert_eq!(
            replaced.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 9443,
                end: 9443
            }]
        );
        let cleared = overlay_sniffer(yaml, "[sniff.tls]\nports = []").expect("clear");
        assert!(cleared.protocols[&SnifferProtocol::Tls].is_empty());
    }

    #[test]
    fn native_dns_overlays_keep_exclusions_across_spellings() {
        for (yaml, native) in [
            ("skip-src-port: [53]", "ports = [53]"),
            ("ports: [53]", "skip-src-port = ['53']"),
        ] {
            let yaml = format!("sniff:\n  DNS: {{}}\n  dns:\n    {yaml}");
            let error =
                overlay_sniffer(&yaml, &format!("[sniff.DNS]\n{native}")).expect_err("exclusion");
            assert!(
                matches!(error, ConfigError::Unsupported(message) if message.contains("skip-src-port"))
            );
        }
    }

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
        let yaml = YAML.replace("  sniff:", "  skip-src-port: [53]\n  sniff:");
        assert!(
            parse_mihomo(&yaml)
                .expect_err("unsupported exclusion")
                .to_string()
                .contains("skip-src-port")
        );
        let toml = TOML.replace(
            "[sniffer.sniff.DNS]",
            "skip-dst-port = [53]\n[sniffer.sniff.DNS]",
        );
        assert!(
            parse_native(&toml)
                .expect_err("unsupported exclusion")
                .to_string()
                .contains("skip-dst-port")
        );
        // Address exclusions are supported, but an unknown security key still
        // fails closed on every protocol and frontend.
        for document in [
            mihomo(
                "sniffer:\n  enable: true\n  skip-src-port: [53]\n  sniff:\n    HTTP: {ports: [80]}\n",
            ),
            mihomo("sniffer:\n  enable: true\n  sniff:\n    HTTP: {skip-src-port: [53]}\n"),
        ] {
            assert!(parse_mihomo(&document).is_err());
        }
    }

    #[test]
    fn address_exclusions_accept_v4_v6_mapped_and_bare_ip_in_both_frontends() {
        let entries = [
            "10.0.0.0/8",
            "192.168.1.5",
            "fc00::/7",
            "2001:db8::1",
            "::ffff:192.0.2.0/120",
        ];
        let yaml =
            format!("sniffer:\n  skip-src-address: {entries:?}\n  skip-dst-address: {entries:?}\n");
        let toml = format!(
            "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[sniffer]\nskip-src-address = {entries:?}\nskip-dst-address = {entries:?}\n"
        );
        let yaml = parse_mihomo(&mihomo(&yaml)).expect("yaml").config.sniffer;
        let native = parse_native(&toml).expect("native").config.sniffer;
        assert_eq!(yaml.skip_src_address, native.skip_src_address);
        assert_eq!(yaml.skip_dst_address, native.skip_dst_address);
        assert_eq!(yaml.skip_src_address.len(), entries.len());
        assert!(
            yaml.skip_src_address
                .iter()
                .any(|net| net.to_string() == "192.168.1.5/32")
        );
        assert!(
            yaml.skip_dst_address
                .iter()
                .any(|net| net.to_string() == "2001:db8::1/128")
        );
    }

    #[test]
    fn unsupported_address_kinds_and_invalid_entries_fail_closed() {
        for entry in ["geoip:cn", "rule-set:private", "not-an-address", ""] {
            let yaml = mihomo(&format!(
                "sniffer:\n  enable: true\n  skip-dst-address: ['{entry}']\n"
            ));
            assert!(parse_mihomo(&yaml).is_err(), "{entry}");
        }
    }

    #[test]
    fn protocol_overrides_and_default_ports_follow_mihomo() {
        let yaml = "sniffer:\n  enable: true\n  sniff:\n    HTTP: {ports: [80], override-destination: true}\n    TLS:\n    QUIC:\n";
        let loaded = parse_mihomo(&mihomo(yaml)).expect("yaml");
        let sniffer = loaded.config.sniffer;
        assert_eq!(
            sniffer.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 443,
                end: 443
            }]
        );
        assert_eq!(
            sniffer.protocols[&SnifferProtocol::Quic],
            [PortRange {
                start: 443,
                end: 443
            }]
        );
        assert!(sniffer.protocol_overrides[&SnifferProtocol::Http]);
        assert!(sniffer.override_destination_for(SnifferProtocol::Tls));
        assert!(
            loaded
                .warnings
                .iter()
                .all(|warning| !warning.contains("QUIC override-destination"))
        );

        let explicit_empty = parse_mihomo(&mihomo(
            "sniffer:\n  enable: true\n  sniff:\n    TLS: {ports: []}\n",
        ))
        .expect("explicit empty");
        assert!(explicit_empty.config.sniffer.protocols[&SnifferProtocol::Tls].is_empty());

        let native = parse_native(
            "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[sniffer]\nenable = true\n[sniffer.sniff.HTTP]\noverride-destination = true\n[sniffer.sniff.TLS]\n",
        )
        .expect("native omitted ports");
        assert!(native.config.sniffer.protocols[&SnifferProtocol::Http].is_empty());
        assert!(native.config.sniffer.protocols[&SnifferProtocol::Tls].is_empty());
        assert!(native.config.sniffer.protocol_overrides[&SnifferProtocol::Http]);

        let quic_override = parse_mihomo(&mihomo(
            "sniffer:\n  enable: true\n  sniff:\n    QUIC: {override-destination: true}\n",
        ))
        .expect("QUIC override");
        assert!(
            quic_override
                .warnings
                .iter()
                .any(|warning| { warning.contains("QUIC override-destination is not applied") })
        );
    }

    #[test]
    fn official_mihomo_defaults_apply_only_to_enabled_non_dns_sniffers() {
        let official = "sniffer:\n  enable: true\n  sniff:\n    HTTP:\n      ports: [80, 8080-8880]\n      override-destination: true\n    TLS:\n      ports: [443, 8443]\n    QUIC:\n      ports: [443, 8443]\n  skip-domain:\n    - \"Mijia Cloud\"\n    - \"+.push.apple.com\"\n";
        let loaded = parse_mihomo(&mihomo(official)).expect("official");
        let sniffer = loaded.config.sniffer;
        assert!(sniffer.parse_pure_ip && sniffer.override_destination);
        assert_eq!(sniffer.protocols[&SnifferProtocol::Http].len(), 2);
        assert_eq!(sniffer.protocols[&SnifferProtocol::Tls].len(), 2);
        assert_eq!(sniffer.protocols[&SnifferProtocol::Quic].len(), 2);
        assert!(sniffer.protocol_overrides[&SnifferProtocol::Http]);
        assert!(sniffer.override_destination_for(SnifferProtocol::Tls));
        assert_eq!(sniffer.skip_domain.len(), 2);

        let explicit = parse_mihomo(&mihomo(&official.replace(
            "  enable: true\n",
            "  enable: true\n  parse-pure-ip: false\n  override-destination: false\n",
        )))
        .expect("explicit false");
        assert!(!explicit.config.sniffer.parse_pure_ip);
        assert!(!explicit.config.sniffer.override_destination);

        let disabled = parse_mihomo(&mihomo(&official.replace("enable: true", "enable: false")))
            .expect("disabled");
        assert!(!disabled.config.sniffer.parse_pure_ip);
        assert!(!disabled.config.sniffer.override_destination);

        let with_dns = parse_mihomo(&mihomo(
            &official.replace("    QUIC:", "    DNS: {ports: [53]}\n    QUIC:"),
        ))
        .expect("with DNS");
        assert!(!with_dns.config.sniffer.parse_pure_ip);
        assert!(!with_dns.config.sniffer.override_destination);
        assert!(
            with_dns
                .warnings
                .iter()
                .any(|warning| warning.contains("requires explicit parse-pure-ip"))
        );

        let native = parse_native(
            "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[sniffer]\nenable = true\n[sniffer.sniff.HTTP]\nports = [80]\n",
        )
        .expect("native");
        assert!(!native.config.sniffer.parse_pure_ip);
        assert!(!native.config.sniffer.override_destination);

        // Native overlays keep explicit false values over mihomo defaults.
        let overlaid = overlay_sniffer(
            "enable: true\nsniff:\n  HTTP: {ports: [80]}\n",
            "parse-pure-ip = false\noverride-destination = false\n",
        )
        .expect("overlaid");
        assert!(!overlaid.parse_pure_ip);
        assert!(!overlaid.override_destination);
    }

    #[test]
    fn included_native_sniffer_never_implies_mihomo_yaml_defaults() {
        // YAML has no sniffer; the include must not gain pure-IP sniffing or
        // an implicit destination rewrite.
        let native_added =
            overlay_sniffer("sniff: {}\n", "enable = true\n[sniff.HTTP]\nports = [80]")
                .expect("native added");
        assert!(!native_added.parse_pure_ip);
        assert!(!native_added.override_destination);
        assert_eq!(
            native_added.protocols[&SnifferProtocol::Http],
            [PortRange { start: 80, end: 80 }]
        );

        // An explicit native parse-pure-ip enables sniffing but still must not
        // add the implicit rewrite.
        let native_parse = overlay_sniffer(
            "sniff: {}\n",
            "enable = true\nparse-pure-ip = true\n[sniff.HTTP]\nports = [80]",
        )
        .expect("native parse");
        assert!(native_parse.parse_pure_ip);
        assert!(!native_parse.override_destination);

        // A disabled YAML block stays ineligible even when the include enables
        // the sniffer and adds protocols.
        let disabled_yaml = overlay_sniffer(
            "enable: false\nsniff: {}\n",
            "enable = true\n[sniff.HTTP]\nports = [80]",
        )
        .expect("disabled YAML");
        assert!(!disabled_yaml.parse_pure_ip);
        assert!(!disabled_yaml.override_destination);

        // The original YAML block keeps its mihomo defaults after a native
        // include only adds another protocol.
        let original_yaml = overlay_sniffer(
            "enable: true\nsniff:\n  HTTP: {ports: [80]}\n",
            "[sniff.TLS]\nports = [443]",
        )
        .expect("original YAML");
        assert!(original_yaml.parse_pure_ip);
        assert!(original_yaml.override_destination);
        assert_eq!(
            original_yaml.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 443,
                end: 443
            }]
        );

        // A DNS protocol added by the include keeps mixed-DNS privacy: no
        // implied defaults are applied.
        let mut input: SnifferInput =
            serde_yaml_ng::from_str("enable: true\nsniff:\n  HTTP: {ports: [80]}\n").expect("YAML");
        let native: SnifferInput =
            toml::from_str("enable = true\n[sniff.DNS]\nports = [53]").expect("native DNS");
        input.overlay(native);
        let mut warnings = Vec::new();
        let mixed = convert_sniffer(Some(input), &mut warnings, Frontend::Mihomo).expect("mixed");
        assert!(!mixed.parse_pure_ip);
        assert!(!mixed.override_destination);
        assert!(
            warnings
                .iter()
                .any(|warning| { warning.contains("requires explicit parse-pure-ip") })
        );
    }

    #[test]
    fn native_overlay_inherits_ports_and_never_activates_legacy_keys() {
        let inherited = overlay_sniffer(
            "sniff: {TLS: {ports: [8443]}}",
            "[sniff.TLS]\noverride-destination = true",
        )
        .expect("inherit");
        assert_eq!(
            inherited.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 8443,
                end: 8443
            }]
        );
        assert!(inherited.override_destination_for(SnifferProtocol::Tls));

        // YAML omits the port list, so mihomo's TLS default still applies.
        let defaulted = overlay_sniffer(
            "sniff:\n  TLS:\n",
            "[sniff.TLS]\noverride-destination = true",
        )
        .expect("defaulted");
        assert_eq!(
            defaulted.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 443,
                end: 443
            }]
        );
        assert!(defaulted.override_destination_for(SnifferProtocol::Tls));

        // A protocol introduced only by the native overlay stays dormant even
        // though mihomo YAML would default it to port 80.
        let dormant = overlay_sniffer("sniff: {}", "[sniff.HTTP]\noverride-destination = true")
            .expect("dormant");
        assert!(dormant.protocols[&SnifferProtocol::Http].is_empty());
        assert!(dormant.override_destination_for(SnifferProtocol::Http));

        // Unknown names do not disturb known protocol merging.
        let mixed = overlay_sniffer(
            "sniff: {}",
            "[sniff.SMTP]\nports = [25]\n[sniff.TLS]\nports = [443]",
        )
        .expect("mixed");
        assert!(mixed.protocols.contains_key(&SnifferProtocol::Tls));
        assert_eq!(
            mixed.protocols[&SnifferProtocol::Tls],
            [PortRange {
                start: 443,
                end: 443
            }]
        );

        // An include overlay is parsed as native input. Its mihomo-only legacy
        // keys must not become active in the merged YAML document.
        let mut input: SnifferInput = serde_yaml_ng::from_str("sniff: {}\n").expect("yaml");
        let native: SnifferInput =
            toml::from_str("sniffing = [\"tls\"]\nport-whitelist = [\"443\"]\n").expect("native");
        input.overlay(native);
        let mut warnings = Vec::new();
        let converted =
            convert_sniffer(Some(input), &mut warnings, Frontend::Mihomo).expect("converted");
        assert!(converted.protocols.is_empty());
    }

    #[test]
    fn legacy_aliases_expand_only_without_sniff_and_native_keeps_warning() {
        let legacy = parse_mihomo(&mihomo(
            "sniffer:\n  enable: true\n  sniffing: [tls, tls, TLS, quic]\n  port-whitelist: ['443', '8443-8444']\n",
        ))
        .expect("legacy");
        assert_eq!(
            legacy.config.sniffer.protocols[&SnifferProtocol::Tls],
            [
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8443,
                    end: 8444
                }
            ]
        );
        assert_eq!(
            legacy.config.sniffer.protocols[&SnifferProtocol::Quic],
            [
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8443,
                    end: 8444
                }
            ]
        );
        assert!(
            legacy
                .warnings
                .iter()
                .any(|warning| warning.contains("deprecated"))
        );

        let defaults = parse_mihomo(&mihomo(
            "sniffer:\n  enable: true\n  sniffing: [http, tls, quic]\n",
        ))
        .expect("defaults");
        assert_eq!(
            defaults.config.sniffer.protocols[&SnifferProtocol::Http],
            [PortRange { start: 80, end: 80 }]
        );
        assert_eq!(
            defaults.config.sniffer.protocols[&SnifferProtocol::Quic],
            [PortRange {
                start: 443,
                end: 443
            }]
        );

        let both = parse_mihomo(&mihomo(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  sniff:\n    HTTP: {ports: [80]}\n",
        ))
        .expect("both");
        assert!(
            !both
                .config
                .sniffer
                .protocols
                .contains_key(&SnifferProtocol::Tls)
        );
        assert!(
            both.warnings
                .iter()
                .any(|warning| warning.contains("ignored because `sniff`"))
        );

        let native = parse_native(
            "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[sniffer]\nenable = true\nsniffing = [\"tls\"]\n",
        )
        .expect("native");
        assert!(native.config.sniffer.protocols.is_empty());
        assert!(
            native
                .warnings
                .iter()
                .any(|warning| warning.contains("not supported in native TOML"))
        );

        assert!(
            parse_mihomo(&mihomo(
                "sniffer:\n  enable: true\n  sniffing: [tls]\n  port-whitelist: ['9999-1']\n",
            ))
            .is_err()
        );
    }
}
