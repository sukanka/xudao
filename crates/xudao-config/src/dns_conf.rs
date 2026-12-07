use std::net::{IpAddr, SocketAddr};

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
}
