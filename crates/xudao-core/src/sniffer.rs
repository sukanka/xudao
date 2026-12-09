use xudao_config::{SnifferConfig, SnifferProtocol as ConfigProtocol};
use xudao_proxy::sniff::{PortRange, SniffConfig, SniffProtocol, SniffRule};

/// Engine-side view of the configured protocol sniffer.
///
/// The proxy crate owns payload parsing and port matching; this type maps the
/// configuration model into that API and carries the routing flags.
pub(crate) struct SnifferSettings {
    config: SniffConfig,
    parse_pure_ip: bool,
    force_dns_mapping: bool,
    override_destination: bool,
}

impl SnifferSettings {
    pub(crate) fn from_config(config: &SnifferConfig) -> Option<Self> {
        if !config.enable {
            return None;
        }
        let rules = config
            .protocols
            .iter()
            .map(|(protocol, ports)| SniffRule {
                protocol: match protocol {
                    ConfigProtocol::Http => SniffProtocol::Http,
                    ConfigProtocol::Tls => SniffProtocol::Tls,
                    ConfigProtocol::Quic => SniffProtocol::Quic,
                },
                ports: ports
                    .iter()
                    .filter_map(|range| PortRange::new(range.start, range.end))
                    .collect(),
            })
            .collect();

        Some(Self {
            config: SniffConfig::new(rules, config.skip_domain.clone()),
            parse_pure_ip: config.parse_pure_ip,
            force_dns_mapping: config.force_dns_mapping,
            override_destination: config.override_destination,
        })
    }

    /// TCP protocols configured for a destination port.
    pub(crate) fn protocols_for_port(&self, port: u16) -> Vec<SniffProtocol> {
        self.config
            .protocols_for_port(port)
            .into_iter()
            .filter(|protocol| !matches!(protocol, SniffProtocol::Quic))
            .collect()
    }

    pub(crate) fn sniffs_quic(&self, port: u16) -> bool {
        self.parse_pure_ip && self.config.matches(SniffProtocol::Quic, port)
    }

    pub(crate) fn is_skipped(&self, domain: &str) -> bool {
        self.config.is_skipped(domain)
    }

    pub(crate) fn parse_pure_ip(&self) -> bool {
        self.parse_pure_ip
    }

    pub(crate) fn force_dns_mapping(&self) -> bool {
        self.force_dns_mapping
    }

    pub(crate) fn override_destination(&self) -> bool {
        self.override_destination
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use xudao_config::{PortRange as ConfigPortRange, SnifferProtocol as ConfigProtocol};

    use super::*;

    fn config() -> SnifferConfig {
        let mut protocols = BTreeMap::new();
        protocols.insert(
            ConfigProtocol::Http,
            vec![
                ConfigPortRange::parse("80").expect("port"),
                ConfigPortRange::parse("8080-8880").expect("range"),
            ],
        );
        protocols.insert(
            ConfigProtocol::Tls,
            vec![ConfigPortRange::parse("443").expect("port")],
        );
        protocols.insert(
            ConfigProtocol::Quic,
            vec![ConfigPortRange::parse("443").expect("port")],
        );
        SnifferConfig {
            enable: true,
            force_dns_mapping: true,
            parse_pure_ip: true,
            override_destination: false,
            protocols,
            skip_domain: vec!["+.push.apple.com".to_string()],
        }
    }

    #[test]
    fn disabled_sniffer_is_not_built() {
        let mut config = config();
        config.enable = false;
        assert!(SnifferSettings::from_config(&config).is_none());
    }

    #[test]
    fn maps_protocols_ports_and_flags() {
        let settings = SnifferSettings::from_config(&config()).expect("settings");
        assert!(settings.parse_pure_ip());
        assert!(settings.force_dns_mapping());
        assert!(!settings.override_destination());
        assert_eq!(settings.protocols_for_port(80), vec![SniffProtocol::Http]);
        assert_eq!(settings.protocols_for_port(8443), vec![SniffProtocol::Http]);
        assert_eq!(settings.protocols_for_port(443), vec![SniffProtocol::Tls]);
        assert!(settings.protocols_for_port(53).is_empty());
        assert!(settings.sniffs_quic(443));
        assert!(!settings.sniffs_quic(8443));
        assert!(settings.is_skipped("a.push.apple.com"));
        assert!(!settings.is_skipped("apple.com"));
    }
}
