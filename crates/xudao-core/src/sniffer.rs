use xudao_config::{SnifferConfig, SnifferProtocol as ConfigProtocol};
use xudao_proxy::sniff::{PortRange, SniffConfig, SniffProtocol, SniffRule};
use xudao_rules::Network;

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
                    ConfigProtocol::Dns => SniffProtocol::Dns,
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

    /// Only a configured protocol on this transport can trigger a first-payload read.
    pub(crate) fn protocols_for_port(
        &self,
        port: u16,
        network: Network,
    ) -> Option<Vec<SniffProtocol>> {
        if !self.parse_pure_ip {
            return None;
        }
        let mut protocols = self.config.protocols_for_port(port);
        protocols.retain(|protocol| match network {
            Network::Tcp => matches!(
                protocol,
                SniffProtocol::Http | SniffProtocol::Tls | SniffProtocol::Dns
            ),
            Network::Udp => matches!(protocol, SniffProtocol::Quic | SniffProtocol::Dns),
        });
        (!protocols.is_empty()).then_some(protocols)
    }

    pub(crate) fn is_skipped(&self, domain: &str) -> bool {
        self.config.is_skipped(domain)
    }

    pub(crate) fn force_dns_mapping(&self) -> bool {
        self.force_dns_mapping
    }

    pub(crate) fn override_destination(&self, protocol: SniffProtocol) -> bool {
        self.override_destination && matches!(protocol, SniffProtocol::Http | SniffProtocol::Tls)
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
        protocols.insert(
            ConfigProtocol::Dns,
            vec![ConfigPortRange::parse("53").expect("port")],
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
        assert!(settings.force_dns_mapping());
        assert!(!settings.override_destination(SniffProtocol::Http));
        for (port, network, protocol) in [
            (80, Network::Tcp, SniffProtocol::Http),
            (8443, Network::Tcp, SniffProtocol::Http),
            (443, Network::Tcp, SniffProtocol::Tls),
            (443, Network::Udp, SniffProtocol::Quic),
            (53, Network::Tcp, SniffProtocol::Dns),
            (53, Network::Udp, SniffProtocol::Dns),
        ] {
            assert_eq!(
                settings.protocols_for_port(port, network),
                Some(vec![protocol])
            );
        }
        assert!(settings.protocols_for_port(8443, Network::Udp).is_none());
        assert!(settings.is_skipped("a.push.apple.com"));
        assert!(!settings.is_skipped("apple.com"));
    }
}
