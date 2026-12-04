use std::net::IpAddr;

use ipnet::IpNet;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("tcp") {
            Some(Self::Tcp)
        } else if value.eq_ignore_ascii_case("udp") {
            Some(Self::Udp)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Domain {
        value: String,
        target: String,
    },
    DomainSuffix {
        value: String,
        target: String,
    },
    DomainKeyword {
        value: String,
        target: String,
    },
    IpCidr {
        value: IpNet,
        target: String,
        no_resolve: bool,
    },
    DstPort {
        value: u16,
        target: String,
    },
    Network {
        value: Network,
        target: String,
    },
    GeoIp {
        code: String,
        target: String,
    },
    GeoSite {
        code: String,
        target: String,
    },
    Match {
        target: String,
    },
}

impl Rule {
    pub fn target(&self) -> &str {
        match self {
            Self::Domain { target, .. }
            | Self::DomainSuffix { target, .. }
            | Self::DomainKeyword { target, .. }
            | Self::IpCidr { target, .. }
            | Self::DstPort { target, .. }
            | Self::Network { target, .. }
            | Self::GeoIp { target, .. }
            | Self::GeoSite { target, .. }
            | Self::Match { target } => target,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Domain { .. } => "Domain",
            Self::DomainSuffix { .. } => "DomainSuffix",
            Self::DomainKeyword { .. } => "DomainKeyword",
            Self::IpCidr { .. } => "IPCIDR",
            Self::DstPort { .. } => "DstPort",
            Self::Network { .. } => "Network",
            Self::GeoIp { .. } => "GeoIP",
            Self::GeoSite { .. } => "GeoSite",
            Self::Match { .. } => "Match",
        }
    }

    pub fn payload(&self) -> String {
        match self {
            Self::Domain { value, .. }
            | Self::DomainSuffix { value, .. }
            | Self::DomainKeyword { value, .. } => value.clone(),
            Self::IpCidr { value, .. } => value.to_string(),
            Self::DstPort { value, .. } => value.to_string(),
            Self::Network { value, .. } => match value {
                Network::Tcp => "tcp".to_string(),
                Network::Udp => "udp".to_string(),
            },
            Self::GeoIp { code, .. } | Self::GeoSite { code, .. } => code.clone(),
            Self::Match { .. } => String::new(),
        }
    }

    pub fn no_resolve(&self) -> bool {
        matches!(
            self,
            Self::IpCidr {
                no_resolve: true,
                ..
            }
        )
    }

    pub fn parse_mihomo(input: &str) -> Result<Self, RuleParseError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleParseError::Empty);
        }

        let fields: Vec<&str> = input.split(',').map(str::trim).collect();
        let kind = fields[0].to_ascii_uppercase();

        match kind.as_str() {
            "MATCH" => {
                require_len(&fields, 2)?;
                Ok(Self::Match {
                    target: require_target(fields[1])?,
                })
            }
            "DOMAIN" => {
                require_len(&fields, 3)?;
                Ok(Self::Domain {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-SUFFIX" => {
                require_len(&fields, 3)?;
                Ok(Self::DomainSuffix {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "DOMAIN-KEYWORD" => {
                require_len(&fields, 3)?;
                Ok(Self::DomainKeyword {
                    value: require_value(fields[1])?,
                    target: require_target(fields[2])?,
                })
            }
            "IP-CIDR" | "IP-CIDR6" => {
                if fields.len() != 3 && fields.len() != 4 {
                    return Err(RuleParseError::Invalid(format!(
                        "{kind} expects 3 or 4 fields"
                    )));
                }
                let no_resolve = match fields.get(3) {
                    None => false,
                    Some(value) if value.eq_ignore_ascii_case("no-resolve") => true,
                    Some(value) => {
                        return Err(RuleParseError::Invalid(format!(
                            "unexpected {kind} option: {value}"
                        )));
                    }
                };
                let value = fields[1].parse::<IpNet>().map_err(|error| {
                    RuleParseError::InvalidCidr(format!("{}: {error}", fields[1]))
                })?;
                Ok(Self::IpCidr {
                    value,
                    target: require_target(fields[2])?,
                    no_resolve,
                })
            }
            "DST-PORT" => {
                require_len(&fields, 3)?;
                let port = fields[1]
                    .parse::<u16>()
                    .map_err(|_| RuleParseError::InvalidPort(fields[1].to_string()))?;
                if port == 0 {
                    return Err(RuleParseError::InvalidPort(fields[1].to_string()));
                }
                Ok(Self::DstPort {
                    value: port,
                    target: require_target(fields[2])?,
                })
            }
            "NETWORK" => {
                require_len(&fields, 3)?;
                let network = Network::parse(fields[1])
                    .ok_or_else(|| RuleParseError::InvalidNetwork(fields[1].to_string()))?;
                Ok(Self::Network {
                    value: network,
                    target: require_target(fields[2])?,
                })
            }
            "GEOIP" => {
                require_len(&fields, 3)?;
                Ok(Self::GeoIp {
                    code: require_value(fields[1])?.to_ascii_uppercase(),
                    target: require_target(fields[2])?,
                })
            }
            "GEOSITE" => {
                require_len(&fields, 3)?;
                Ok(Self::GeoSite {
                    code: require_value(fields[1])?.to_ascii_uppercase(),
                    target: require_target(fields[2])?,
                })
            }
            other => Err(RuleParseError::UnsupportedType(other.to_string())),
        }
    }

    fn matches(&self, flow: &Flow<'_>) -> bool {
        match self {
            Self::Domain { value, .. } => flow
                .domain
                .is_some_and(|domain| domain.as_bytes().eq_ignore_ascii_case(value.as_bytes())),
            Self::DomainSuffix { value, .. } => flow
                .domain
                .is_some_and(|domain| domain_suffix_matches(domain, value)),
            Self::DomainKeyword { value, .. } => flow.domain.is_some_and(|domain| {
                contains_ignore_ascii_case(domain.as_bytes(), value.as_bytes())
            }),
            Self::IpCidr { value, .. } => {
                flow.dst_ip.is_some_and(|address| value.contains(&address))
            }
            Self::DstPort { value, .. } => flow.dst_port == *value,
            Self::Network { value, .. } => flow.network == *value,
            Self::GeoIp { .. } | Self::GeoSite { .. } => false,
            Self::Match { .. } => true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Flow<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub network: Network,
}

#[derive(Debug, Clone, Default)]
pub struct Engine {
    rules: Vec<Rule>,
}

impl Engine {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn route(&self, flow: &Flow<'_>) -> Option<&str> {
        self.rules
            .iter()
            .find(|rule| rule.matches(flow))
            .map(Rule::target)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuleParseError {
    #[error("empty rule")]
    Empty,
    #[error("unsupported rule type: {0}")]
    UnsupportedType(String),
    #[error("invalid rule: {0}")]
    Invalid(String),
    #[error("invalid destination port: {0}")]
    InvalidPort(String),
    #[error("invalid IP CIDR: {0}")]
    InvalidCidr(String),
    #[error("invalid network: {0}")]
    InvalidNetwork(String),
}

fn require_len(fields: &[&str], expected: usize) -> Result<(), RuleParseError> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(RuleParseError::Invalid(format!(
            "expected {expected} fields, found {}",
            fields.len()
        )))
    }
}

fn require_value(value: &str) -> Result<String, RuleParseError> {
    if value.is_empty() {
        Err(RuleParseError::Invalid("rule value is empty".to_string()))
    } else {
        Ok(value.to_string())
    }
}

fn require_target(value: &str) -> Result<String, RuleParseError> {
    if value.is_empty() {
        Err(RuleParseError::Invalid("rule target is empty".to_string()))
    } else {
        Ok(value.to_string())
    }
}

fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    let domain = domain.as_bytes();
    let suffix = suffix.as_bytes();

    if domain.len() == suffix.len() {
        return domain.eq_ignore_ascii_case(suffix);
    }

    if domain.len() > suffix.len() {
        let start = domain.len() - suffix.len();
        return domain[start - 1] == b'.' && domain[start..].eq_ignore_ascii_case(suffix);
    }

    false
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow<'a>(domain: Option<&'a str>, dst_ip: Option<IpAddr>, port: u16) -> Flow<'a> {
        Flow {
            domain,
            dst_ip,
            dst_port: port,
            network: Network::Tcp,
        }
    }

    #[test]
    fn suffix_matches_label_boundary() {
        assert!(domain_suffix_matches("www.example.com", "example.com"));
        assert!(domain_suffix_matches("EXAMPLE.COM", "example.com"));
        assert!(!domain_suffix_matches("notexample.com", "example.com"));
        assert!(!domain_suffix_matches("example.com.evil", "example.com"));
    }

    #[test]
    fn parses_and_routes_rules_in_order() {
        let rules = vec![
            Rule::parse_mihomo("DOMAIN-SUFFIX,example.com,proxy").expect("rule"),
            Rule::parse_mihomo("DST-PORT,443,secure").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(Some("www.example.com"), None, 80)),
            Some("proxy")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 443)),
            Some("secure")
        );
        assert_eq!(
            engine.route(&flow(Some("other.test"), None, 80)),
            Some("DIRECT")
        );
    }

    #[test]
    fn matches_ip_and_network() {
        let rules = vec![
            Rule::parse_mihomo("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").expect("rule"),
            Rule::parse_mihomo("NETWORK,udp,DIRECT").expect("rule"),
        ];
        let engine = Engine::new(rules);

        assert_eq!(
            engine.route(&flow(None, Some("10.1.2.3".parse().expect("ip")), 53)),
            Some("DIRECT")
        );
        assert_eq!(
            engine.route(&flow(None, Some("192.0.2.1".parse().expect("ip")), 53)),
            None
        );
    }

    #[test]
    fn rejects_unsupported_rule_types() {
        assert!(matches!(
            Rule::parse_mihomo("PROCESS-NAME,curl,DIRECT"),
            Err(RuleParseError::UnsupportedType(_))
        ));
    }

    #[test]
    fn keyword_match_is_case_insensitive() {
        let rule = Rule::parse_mihomo("DOMAIN-KEYWORD,example,proxy").expect("rule");
        let engine = Engine::new(vec![rule]);
        assert_eq!(
            engine.route(&flow(Some("cdn.EXAMPLE.net"), None, 443)),
            Some("proxy")
        );
    }
}
