use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use indexmap::IndexMap;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::model::{DnsConfig, DnsServerSpec, FakeIpFilterMode};

const KNOWN_SCHEMES: &[&str] = &["udp", "tcp", "https", "tls", "quic"];

/// Upper bound for a configured DNS answer cache. Larger values are rejected
/// while loading so a typo or hostile profile cannot request unbounded memory.
pub(crate) const MAX_DNS_CACHE_SIZE: usize = 65_536;

/// Mihomo defaults an omitted or zero cache size to 4096 entries.
pub(crate) const MIHOMO_DNS_CACHE_DEFAULT: usize = 4096;

/// Native TOML keeps the resolver's existing 8192-entry default.
pub(crate) const NATIVE_DNS_CACHE_DEFAULT: usize = 8192;

pub(crate) fn resolve_cache_size(
    value: Option<i64>,
    default: usize,
    field: &str,
) -> Result<usize, ConfigError> {
    match value {
        None | Some(0) => Ok(default),
        Some(value) if value < 0 => Err(ConfigError::Invalid(format!(
            "{field}: cache size must be a non-negative integer [dns-cache-size]"
        ))),
        Some(value) if value as u64 > MAX_DNS_CACHE_SIZE as u64 => {
            Err(ConfigError::Invalid(format!(
                "{field}: cache size {value} exceeds the maximum of {MAX_DNS_CACHE_SIZE} entries [dns-cache-size]"
            )))
        }
        Some(value) => Ok(value as usize),
    }
}

impl DnsConfig {
    /// Check the effective settings before routed provider bootstrap can use them.
    pub(crate) fn validate_strict(&self) -> Result<(), ConfigError> {
        if self.strict && !self.enable {
            return Err(ConfigError::Invalid(
                "dns.strict requires dns.enable = true [dns-strict-disabled]".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn parse_fake_ip_filter_mode(
    value: Option<&str>,
    field: &str,
) -> Result<FakeIpFilterMode, ConfigError> {
    let Some(value) = value else {
        return Ok(FakeIpFilterMode::default());
    };
    FakeIpFilterMode::parse(value).ok_or_else(|| {
        ConfigError::Invalid(format!(
            "{field}: expected blacklist or whitelist [dns-fake-ip-filter-mode]"
        ))
    })
}

/// Parse a DNS server list, validating each entry lightly.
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

/// A `hosts` entry: an IP address, a list of IP addresses, or a domain alias.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum HostsValue {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Default)]
pub(crate) struct ParsedHosts {
    pub addresses: IndexMap<String, Vec<IpAddr>>,
    pub aliases: IndexMap<String, String>,
}

pub(crate) fn parse_hosts(
    values: BTreeMap<String, HostsValue>,
    field: &str,
) -> Result<ParsedHosts, ConfigError> {
    let mut hosts = ParsedHosts::default();
    for (raw_name, value) in values {
        let name = normalize_host_pattern(&raw_name, field)?;
        let values = match value {
            HostsValue::One(value) => vec![value],
            HostsValue::Many(values) => values,
        };
        if values.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{field}: hosts entry `{raw_name}` must list at least one IP address"
            )));
        }
        if let [target] = values.as_slice()
            && target.trim().parse::<IpAddr>().is_err()
        {
            let target = normalize_alias_target(target).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "{field}: hosts entry `{raw_name}` must specify an IP address or a dotted domain alias"
                ))
            })?;
            if hosts.addresses.contains_key(&name)
                || hosts
                    .aliases
                    .get(&name)
                    .is_some_and(|existing| existing != &target)
            {
                return Err(conflicting_hosts_entry(field, &raw_name));
            }
            hosts.aliases.insert(name, target);
            continue;
        }

        if hosts.aliases.contains_key(&name) {
            return Err(conflicting_hosts_entry(field, &raw_name));
        }
        let addresses = hosts.addresses.entry(name).or_default();
        for raw_address in values {
            let address = raw_address.trim().parse::<IpAddr>().map_err(|error| {
                ConfigError::Invalid(format!(
                    "{field}: hosts entry `{raw_name}` has invalid IP address `{raw_address}`: {error}"
                ))
            })?;
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    Ok(hosts)
}

fn conflicting_hosts_entry(field: &str, name: &str) -> ConfigError {
    ConfigError::Invalid(format!(
        "{field}: conflicting hosts entries normalize to the same key as `{name}`"
    ))
}

pub(crate) fn host_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_host_pattern(raw: &str, field: &str) -> Result<String, ConfigError> {
    let pattern = host_key(raw);
    let domain = pattern
        .strip_prefix("+.")
        .or_else(|| pattern.strip_prefix('.'))
        .unwrap_or(&pattern);
    if domain.len() > 253
        || !domain.split('.').all(|label| {
            label == "*"
                || (!label.is_empty()
                    && label.len() <= 63
                    && !label.contains(['*', '+', '?', '[', ']', ':', ','])
                    && !label.chars().any(char::is_whitespace))
        })
    {
        return Err(ConfigError::Invalid(format!(
            "{field}: invalid hosts key `{raw}`; use a domain, a whole-label `*`, or a leading `.` or `+.` suffix pattern"
        )));
    }
    Ok(pattern)
}

fn normalize_alias_target(raw: &str) -> Option<String> {
    let domain = raw.trim().trim_end_matches('.');
    (domain.contains('.')
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }))
    .then(|| domain.to_ascii_lowercase())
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
                "{field}: DNS server uses an unsupported scheme; expected udp, tcp, https, tls, or quic"
            )));
        }
        if rest.trim().is_empty() || rest.starts_with('/') {
            return Err(ConfigError::Invalid(format!(
                "{field}: DNS server is missing a host"
            )));
        }
        return Ok(());
    }

    if value.parse::<IpAddr>().is_ok() || value.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }

    Err(ConfigError::Invalid(format!(
        "{field}: DNS server must be `system`, an IP address, or a udp://, tcp://, https://, tls://, or quic:// URL"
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
            hosts.addresses["example.com"],
            ["192.0.2.1".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(
            hosts.addresses["dual.example"],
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

        for pattern in [
            "bad*.example",
            "a.+.example",
            "+",
            "..example",
            "a..example",
            "a?.example",
            "rule-set:example",
        ] {
            let values = BTreeMap::from([(
                pattern.to_string(),
                HostsValue::One("192.0.2.1".to_string()),
            )]);
            let error = parse_hosts(values, "dns.hosts").expect_err("invalid pattern");
            assert!(error.to_string().contains(pattern), "{error}");
        }

        let mixed_values = BTreeMap::from([(
            "example.test".to_string(),
            HostsValue::Many(vec!["192.0.2.1".to_string(), "alias.test".to_string()]),
        )]);
        let error = parse_hosts(mixed_values, "dns.hosts").expect_err("mixed alias and IP");
        assert!(error.to_string().contains("invalid IP address"), "{error}");
    }

    #[test]
    fn resolves_cache_size_defaults_and_bounds() {
        assert_eq!(
            resolve_cache_size(None, MIHOMO_DNS_CACHE_DEFAULT, "dns.cache-max-size")
                .expect("default"),
            MIHOMO_DNS_CACHE_DEFAULT
        );
        assert_eq!(
            resolve_cache_size(Some(0), NATIVE_DNS_CACHE_DEFAULT, "dns.cache_max_size")
                .expect("zero default"),
            NATIVE_DNS_CACHE_DEFAULT
        );
        assert_eq!(
            resolve_cache_size(Some(8192), MIHOMO_DNS_CACHE_DEFAULT, "dns.cache-max-size")
                .expect("configured"),
            8192
        );
        assert_eq!(
            resolve_cache_size(
                Some(MAX_DNS_CACHE_SIZE as i64),
                MIHOMO_DNS_CACHE_DEFAULT,
                "dns.cache-max-size"
            )
            .expect("maximum"),
            MAX_DNS_CACHE_SIZE
        );

        for value in [-1, MAX_DNS_CACHE_SIZE as i64 + 1] {
            let error =
                resolve_cache_size(Some(value), MIHOMO_DNS_CACHE_DEFAULT, "dns.cache-max-size")
                    .expect_err("invalid cache size");
            assert!(error.to_string().contains("[dns-cache-size]"), "{error}");
        }
    }
}
