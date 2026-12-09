use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use indexmap::IndexMap;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::model::DnsServerSpec;

const KNOWN_SCHEMES: &[&str] = &["udp", "tcp", "https", "tls", "quic"];

/// Parse a mihomo DNS server list, validating each entry lightly.
pub(crate) fn parse_servers(
    values: &[String],
    field: &str,
) -> Result<Vec<DnsServerSpec>, ConfigError> {
    let mut servers = Vec::with_capacity(values.len());
    for raw in values {
        servers.push(parse_server(raw, field)?);
    }
    Ok(servers)
}

pub(crate) fn parse_server(raw: &str, field: &str) -> Result<DnsServerSpec, ConfigError> {
    let spec = DnsServerSpec::parse(raw);
    validate_value(&spec.value, field)?;
    Ok(spec)
}

/// A `hosts` entry: one IP address or a list of IP addresses.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum HostsValue {
    One(String),
    Many(Vec<String>),
}

impl HostsValue {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

/// Parse a `hosts` map into normalized domain keys and IP addresses.
///
/// Keys are exact domain names; matching is case-insensitive and ignores
/// trailing dots. mihomo wildcard and suffix keys are not supported.
pub(crate) fn parse_hosts(
    values: BTreeMap<String, HostsValue>,
    field: &str,
) -> Result<IndexMap<String, Vec<IpAddr>>, ConfigError> {
    let mut hosts: IndexMap<String, Vec<IpAddr>> = IndexMap::with_capacity(values.len());
    for (raw_name, value) in values {
        let name = normalize_host_name(&raw_name, field)?;
        let raw_addresses = value.into_vec();
        if raw_addresses.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{field}: hosts entry `{raw_name}` must list at least one IP address"
            )));
        }
        let mut addresses = Vec::with_capacity(raw_addresses.len());
        for raw_address in raw_addresses {
            let address = raw_address.trim().parse::<IpAddr>().map_err(|error| {
                ConfigError::Invalid(format!(
                    "{field}: hosts entry `{raw_name}` has invalid IP address `{raw_address}`: {error}"
                ))
            })?;
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        let entry = hosts.entry(name).or_default();
        for address in addresses {
            if !entry.contains(&address) {
                entry.push(address);
            }
        }
    }
    Ok(hosts)
}

fn normalize_host_name(raw: &str, field: &str) -> Result<String, ConfigError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{field}: hosts key must not be empty"
        )));
    }
    if name.starts_with('.') || name.contains('*') {
        return Err(ConfigError::Unsupported(format!(
            "{field}: hosts wildcard `{raw}` is not supported; use an exact domain name"
        )));
    }
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{field}: hosts key `{raw}` must not be empty"
        )));
    }
    if name.chars().any(char::is_whitespace) {
        return Err(ConfigError::Invalid(format!(
            "{field}: hosts key `{raw}` must be a domain name without whitespace"
        )));
    }
    Ok(name)
}

fn validate_value(value: &str, field: &str) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{field}: DNS server must not be empty"
        )));
    }
    if value.eq_ignore_ascii_case("system") {
        return Ok(());
    }

    if let Some((scheme, rest)) = value.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !KNOWN_SCHEMES.contains(&scheme.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "{field}: DNS server `{value}` uses unsupported scheme `{scheme}`; expected udp, tcp, https, tls, or quic"
            )));
        }
        if rest.trim().is_empty() || rest.starts_with('/') {
            return Err(ConfigError::Invalid(format!(
                "{field}: DNS server `{value}` is missing a host"
            )));
        }
        return Ok(());
    }

    if value.parse::<IpAddr>().is_ok() || value.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }

    Err(ConfigError::Invalid(format!(
        "{field}: DNS server `{value}` must be `system`, an IP address, or a udp://, tcp://, https://, tls://, or quic:// URL"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_supported_servers() {
        for value in [
            "system",
            "1.1.1.1",
            "1.1.1.1:53",
            "2001:4860:4860::8888",
            "udp://1.1.1.1",
            "tcp://1.1.1.1:53",
            "https://1.1.1.1/dns-query",
            "tls://dns.example",
            "quic://dns.example:853",
        ] {
            assert!(parse_server(value, "dns.nameserver").is_ok(), "{value}");
        }
    }

    #[test]
    fn rejects_unknown_schemes_and_bare_names() {
        assert!(parse_server("dhcp://eth0", "dns.nameserver").is_err());
        assert!(parse_server("dns.example", "dns.nameserver").is_err());
        assert!(parse_server("https://", "dns.nameserver").is_err());
        assert!(parse_server("", "dns.nameserver").is_err());
    }

    #[test]
    fn splits_proxy_at_last_hash() {
        let spec = parse_server("https://1.1.1.1/dns-query#auto", "dns.nameserver").expect("spec");
        assert_eq!(spec.value, "https://1.1.1.1/dns-query");
        assert_eq!(spec.proxy.as_deref(), Some("auto"));
    }

    #[test]
    fn parses_hosts_with_normalized_keys_and_multiple_addresses() {
        let values = BTreeMap::from([
            (
                "Example.COM.".to_string(),
                HostsValue::One("192.0.2.1".to_string()),
            ),
            (
                "dual.example".to_string(),
                HostsValue::Many(vec![
                    "192.0.2.2".to_string(),
                    "2001:db8::2".to_string(),
                    "192.0.2.2".to_string(),
                ]),
            ),
        ]);
        let hosts = parse_hosts(values, "dns.hosts").expect("hosts");
        assert_eq!(
            hosts["example.com"],
            ["192.0.2.1".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(
            hosts["dual.example"],
            [
                "192.0.2.2".parse::<IpAddr>().expect("ip"),
                "2001:db8::2".parse::<IpAddr>().expect("ip")
            ]
        );
    }

    #[test]
    fn rejects_malformed_hosts_entries() {
        let not_ip = BTreeMap::from([(
            "bad.example".to_string(),
            HostsValue::One("not-an-ip".to_string()),
        )]);
        let error = parse_hosts(not_ip, "dns.hosts").expect_err("invalid address");
        assert!(error.to_string().contains("bad.example"), "{error}");

        let empty = BTreeMap::from([("empty.example".to_string(), HostsValue::Many(Vec::new()))]);
        let error = parse_hosts(empty, "dns.hosts").expect_err("empty entry");
        assert!(error.to_string().contains("at least one"), "{error}");

        let wildcard = BTreeMap::from([(
            "*.example".to_string(),
            HostsValue::One("192.0.2.1".to_string()),
        )]);
        let error = parse_hosts(wildcard, "dns.hosts").expect_err("wildcard");
        assert!(matches!(error, ConfigError::Unsupported(_)), "{error}");
    }
}
