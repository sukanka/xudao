use std::net::IpAddr;

use xudao_config::{SnifferConfig, SnifferProtocol as ConfigProtocol};
use xudao_proxy::sniff::{PortRange, SniffConfig, SniffProtocol, SniffRule};
use xudao_rules::Network;

/// Engine-side view of the configured protocol sniffer.
///
/// The proxy crate owns payload parsing and port matching; this type maps the
/// configuration model into that API and carries the routing flags.
pub(crate) struct SnifferSettings {
    config: SniffConfig,
    policy: SnifferConfig,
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
            policy: config.clone(),
        })
    }

    /// Only a configured protocol on this transport can trigger a first-payload read.
    pub(crate) fn protocols_for_port(
        &self,
        port: u16,
        network: Network,
        source: IpAddr,
        destination: Option<IpAddr>,
    ) -> Option<Vec<SniffProtocol>> {
        if self.policy.skips_address(source, destination) {
            return None;
        }
        if !self.policy.parse_pure_ip {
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
        self.policy.force_dns_mapping
    }

    pub(crate) fn override_destination(&self, protocol: SniffProtocol) -> bool {
        let config_protocol = match protocol {
            SniffProtocol::Http => ConfigProtocol::Http,
            SniffProtocol::Tls => ConfigProtocol::Tls,
            SniffProtocol::Quic => ConfigProtocol::Quic,
            SniffProtocol::Dns => ConfigProtocol::Dns,
        };
        self.policy.override_destination_for(config_protocol)
            && matches!(protocol, SniffProtocol::Http | SniffProtocol::Tls)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use xudao_config::{
        PortRange as ConfigPortRange, SnifferProtocol as ConfigProtocol, parse_mihomo,
    };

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
            ..SnifferConfig::default()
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
        let source = "198.51.100.7".parse().unwrap();
        let destination = "203.0.113.9".parse().unwrap();
        for (port, network, protocol) in [
            (80, Network::Tcp, SniffProtocol::Http),
            (8443, Network::Tcp, SniffProtocol::Http),
            (443, Network::Tcp, SniffProtocol::Tls),
            (443, Network::Udp, SniffProtocol::Quic),
            (53, Network::Tcp, SniffProtocol::Dns),
            (53, Network::Udp, SniffProtocol::Dns),
        ] {
            assert_eq!(
                settings.protocols_for_port(port, network, source, Some(destination)),
                Some(vec![protocol])
            );
        }
        assert!(
            settings
                .protocols_for_port(8443, Network::Udp, source, Some(destination))
                .is_none()
        );
        assert!(settings.is_skipped("a.push.apple.com"));
        assert!(!settings.is_skipped("apple.com"));
    }

    #[test]
    fn address_exclusions_cover_both_directions_and_mapped_v4() {
        let mut config = config();
        config.skip_src_address = vec!["10.0.0.0/8".parse().unwrap(), "fc00::/7".parse().unwrap()];
        config.skip_dst_address = vec![
            "192.168.0.0/16".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let settings = SnifferSettings::from_config(&config).expect("settings");
        let ok = (
            "198.51.100.7".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        );
        assert!(
            settings
                .protocols_for_port(443, Network::Udp, ok.0, Some(ok.1))
                .is_some()
        );
        for (source, destination) in [
            ("10.1.2.3".parse().unwrap(), ok.1),
            ("::ffff:10.1.2.3".parse().unwrap(), ok.1),
            (ok.0, "192.168.5.5".parse().unwrap()),
            (ok.0, "::ffff:192.168.5.5".parse().unwrap()),
            (ok.0, "2001:db8::1".parse().unwrap()),
            ("fd00::1".parse().unwrap(), ok.1),
        ] {
            assert!(
                settings
                    .protocols_for_port(443, Network::Udp, source, Some(destination))
                    .is_none(),
                "{source} -> {destination}"
            );
        }
        assert!(
            settings
                .protocols_for_port(443, Network::Udp, ok.0, None)
                .is_some()
        );
    }

    #[test]
    fn protocol_overrides_replace_the_global_flag_per_protocol() {
        let mut config = config();
        config.override_destination = false;
        config.protocol_overrides.insert(ConfigProtocol::Http, true);
        config.protocol_overrides.insert(ConfigProtocol::Tls, false);
        let settings = SnifferSettings::from_config(&config).expect("settings");
        assert!(settings.override_destination(SniffProtocol::Http));
        assert!(!settings.override_destination(SniffProtocol::Tls));
        assert!(!settings.override_destination(SniffProtocol::Quic));

        config.override_destination = true;
        config.protocol_overrides.clear();
        config
            .protocol_overrides
            .insert(ConfigProtocol::Http, false);
        let settings = SnifferSettings::from_config(&config).expect("settings");
        assert!(!settings.override_destination(SniffProtocol::Http));
        assert!(settings.override_destination(SniffProtocol::Tls));
    }

    #[test]
    fn official_mihomo_defaults_enable_sniff_and_keep_quic_ip_preserving() {
        let official = parse_mihomo(
            "mixed-port: 7890
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
rules: ['MATCH,DIRECT']",
        )
        .expect("official")
        .config;
        let settings = SnifferSettings::from_config(&official.sniffer).expect("settings");
        let source = "198.51.100.7".parse().unwrap();
        let destination = "203.0.113.9".parse().unwrap();
        assert_eq!(
            settings.protocols_for_port(8080, Network::Tcp, source, Some(destination)),
            Some(vec![SniffProtocol::Http])
        );
        assert_eq!(
            settings.protocols_for_port(443, Network::Tcp, source, Some(destination)),
            Some(vec![SniffProtocol::Tls])
        );
        assert_eq!(
            settings.protocols_for_port(443, Network::Udp, source, Some(destination)),
            Some(vec![SniffProtocol::Quic])
        );
        assert!(settings.override_destination(SniffProtocol::Http));
        assert!(settings.override_destination(SniffProtocol::Tls));
        // The effective QUIC override stays IP-preserving.
        assert!(!settings.override_destination(SniffProtocol::Quic));

        let mut disabled = official.sniffer.clone();
        disabled.parse_pure_ip = false;
        let settings = SnifferSettings::from_config(&disabled).expect("settings");
        assert!(
            settings
                .protocols_for_port(8080, Network::Tcp, source, Some(destination))
                .is_none()
        );

        let with_dns = parse_mihomo(
            "mixed-port: 7890
sniffer:
  enable: true
  sniff:
    HTTP: {ports: [80]}
    DNS: {ports: [53]}
rules: ['MATCH,DIRECT']",
        )
        .expect("DNS")
        .config;
        let settings = SnifferSettings::from_config(&with_dns.sniffer).expect("settings");
        assert!(
            settings
                .protocols_for_port(80, Network::Tcp, source, Some(destination))
                .is_none()
        );
    }
}
