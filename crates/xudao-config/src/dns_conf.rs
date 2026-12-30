use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use indexmap::IndexMap;
use ipnet::IpNet;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::model::{DnsConfig, DnsServerSpec, FakeIpFilterMode, FallbackFilterConfig};

const KNOWN_SCHEMES: &[&str] = &[
    "udp", "tcp", "https", "h3", "http3", "tls", "quic", "rcode", "dhcp",
];

/// Response codes `rcode://` can answer locally.
const RCODE_NAMES: &[&str] = &[
    "success",
    "format_error",
    "server_failure",
    "name_error",
    "not_implemented",
    "refused",
    // Accepted spellings from earlier releases and common profile idioms.
    "noerror",
    "refused",
    "nxdomain",
    "servfail",
    "notimp",
    "formerr",
];

/// Upper bound for a configured DNS answer cache. Larger values are rejected
/// while loading so a typo or hostile profile cannot request unbounded memory.
pub(crate) const MAX_DNS_CACHE_SIZE: usize = 65_536;

/// Mihomo defaults an omitted or zero cache size to 4096 entries.
pub(crate) const MIHOMO_DNS_CACHE_DEFAULT: usize = 4096;

/// Native TOML keeps the resolver's existing 8192-entry default.
pub(crate) const NATIVE_DNS_CACHE_DEFAULT: usize = 8192;

/// Bound one compound nameserver-policy key before it is split.
const MAX_NAMESERVER_POLICY_TOKENS_PER_KEY: usize = 256;

/// Bound the total expanded policy patterns to avoid excessive copying.
const MAX_NAMESERVER_POLICY_EXPANSIONS: usize = 4096;

/// Bound the number of resolver specs copied by policy expansion.
const MAX_NAMESERVER_POLICY_CLONED_SPECS: usize = 65_536;

/// Bound the resolver-spec bytes copied by policy expansion.
const MAX_NAMESERVER_POLICY_CLONED_BYTES: usize = 64 * 1024 * 1024;

/// Bound one `dns.fallback-filter` list so a hostile profile cannot request
/// unbounded matching or memory.
const MAX_FALLBACK_FILTER_DOMAINS: usize = 4096;
const MAX_FALLBACK_FILTER_GEOSITE: usize = 256;
const MAX_FALLBACK_FILTER_IPCIDR: usize = 4096;
const MAX_FALLBACK_FILTER_PATTERN_BYTES: usize = 253;
const MAX_FALLBACK_FILTER_CODE_BYTES: usize = 64;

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

/// Split mihomo's comma-separated `nameserver-policy` keys into ordered
/// patterns. `geosite:` and `rule-set:` keys split only the list after the
/// prefix, so later tokens keep their prefix. Other keys split the whole key,
/// matching the reference parser.
pub(crate) fn expand_nameserver_policy(
    policy: IndexMap<String, Vec<DnsServerSpec>>,
    warnings: &mut Vec<String>,
) -> Result<IndexMap<String, Vec<DnsServerSpec>>, ConfigError> {
    let mut expanded = IndexMap::with_capacity(policy.len());
    let mut total = 0usize;
    let mut cloned_specs = 0usize;
    let mut cloned_bytes = 0usize;
    for (raw_key, servers) in policy {
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(ConfigError::Invalid(
                "dns.nameserver-policy key must not be empty [dns-nameserver-policy-key]".into(),
            ));
        }
        let mut patterns = nameserver_policy_patterns(key)?;
        total = total
            .checked_add(patterns.len())
            .ok_or_else(policy_limit_error)?;
        if total > MAX_NAMESERVER_POLICY_EXPANSIONS {
            return Err(ConfigError::Invalid(format!(
                "dns.nameserver-policy expands to more than {MAX_NAMESERVER_POLICY_EXPANSIONS} patterns [dns-nameserver-policy-limit]"
            )));
        }
        let last = patterns.pop();
        let (specs_per_clone, bytes_per_clone) = if patterns.is_empty() {
            (0, 0)
        } else {
            nameserver_spec_cost(&servers).ok_or_else(policy_limit_error)?
        };
        for pattern in patterns {
            if let Some(existing) = expanded.get(&pattern) {
                if existing != &servers {
                    warnings.push(format!(
                        "dns.nameserver-policy pattern `{pattern}` appears more than once; keeping the first match"
                    ));
                }
            } else {
                charge_nameserver_clone(
                    specs_per_clone,
                    bytes_per_clone,
                    &mut cloned_specs,
                    &mut cloned_bytes,
                )?;
                expanded.insert(pattern, servers.clone());
            }
        }
        if let Some(pattern) = last {
            if let Some(existing) = expanded.get(&pattern) {
                if existing != &servers {
                    warnings.push(format!(
                        "dns.nameserver-policy pattern `{pattern}` appears more than once; keeping the first match"
                    ));
                }
            } else {
                expanded.insert(pattern, servers);
            }
        }
    }
    Ok(expanded)
}

fn nameserver_policy_patterns(key: &str) -> Result<Vec<String>, ConfigError> {
    if let Some(rest) = strip_policy_prefix(key, "geosite:") {
        return split_policy_patterns(rest, "geosite:");
    }
    if let Some(rest) = strip_policy_prefix(key, "rule-set:") {
        return split_policy_patterns(rest, "rule-set:");
    }
    split_policy_patterns(key, "")
}

fn strip_policy_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn split_policy_patterns(value: &str, prefix: &str) -> Result<Vec<String>, ConfigError> {
    let mut patterns = Vec::new();
    for token in value.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(ConfigError::Invalid(
                "dns.nameserver-policy contains an empty pattern [dns-nameserver-policy-key]"
                    .into(),
            ));
        }
        patterns.push(format!("{prefix}{token}"));
        if patterns.len() > MAX_NAMESERVER_POLICY_TOKENS_PER_KEY {
            return Err(ConfigError::Invalid(format!(
                "dns.nameserver-policy key expands to more than {MAX_NAMESERVER_POLICY_TOKENS_PER_KEY} patterns [dns-nameserver-policy-limit]"
            )));
        }
    }
    Ok(patterns)
}

fn nameserver_spec_cost(servers: &[DnsServerSpec]) -> Option<(usize, usize)> {
    let bytes = servers.iter().try_fold(0usize, |total, server| {
        total
            .checked_add(std::mem::size_of::<DnsServerSpec>())?
            .checked_add(server.value.len())?
            .checked_add(server.proxy.as_ref().map_or(0, String::len))
    })?;
    Some((servers.len(), bytes))
}

fn charge_nameserver_clone(
    specs: usize,
    bytes: usize,
    cloned_specs: &mut usize,
    cloned_bytes: &mut usize,
) -> Result<(), ConfigError> {
    *cloned_specs = (*cloned_specs)
        .checked_add(specs)
        .ok_or_else(policy_limit_error)?;
    *cloned_bytes = (*cloned_bytes)
        .checked_add(bytes)
        .ok_or_else(policy_limit_error)?;
    if *cloned_specs > MAX_NAMESERVER_POLICY_CLONED_SPECS
        || *cloned_bytes > MAX_NAMESERVER_POLICY_CLONED_BYTES
    {
        return Err(policy_limit_error());
    }
    Ok(())
}

fn policy_limit_error() -> ConfigError {
    ConfigError::Invalid(
        "dns.nameserver-policy expansion exceeds the DNS resolver limit [dns-nameserver-policy-limit]"
            .into(),
    )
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

/// The unfiltered `dns.fallback-filter` section of either frontend.
#[derive(Debug, Default)]
pub(crate) struct RawFallbackFilter {
    pub(crate) geoip: Option<bool>,
    pub(crate) geoip_code: Option<String>,
    pub(crate) geosite: Vec<String>,
    pub(crate) ipcidr: Vec<String>,
    pub(crate) domain: Vec<String>,
}

/// Validate and normalize `dns.fallback-filter`.
///
/// Mihomo treats an omitted `geoip` as enabled with country `CN`. A missing or
/// empty `geoip-code` keeps that default. Every entry is trimmed and bounded
/// before it reaches the resolver.
pub(crate) fn parse_fallback_filter(
    raw: RawFallbackFilter,
) -> Result<FallbackFilterConfig, ConfigError> {
    let geoip_code = match raw.geoip_code.as_deref().map(str::trim) {
        None | Some("") => "CN".to_string(),
        Some(code) => {
            if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err(ConfigError::Invalid(format!(
                    "dns.fallback-filter.geoip-code `{code}` must be a two-letter country code [dns-fallback-filter]"
                )));
            }
            code.to_ascii_uppercase()
        }
    };

    if raw.geosite.len() > MAX_FALLBACK_FILTER_GEOSITE {
        return Err(ConfigError::Invalid(format!(
            "dns.fallback-filter.geosite lists more than {MAX_FALLBACK_FILTER_GEOSITE} codes [dns-fallback-filter-limit]"
        )));
    }
    let mut geosite = Vec::with_capacity(raw.geosite.len());
    for entry in raw.geosite {
        let entry = entry.trim();
        let code = strip_filter_prefix(entry, "geosite:")
            .unwrap_or(entry)
            .trim();
        if code.is_empty()
            || code.len() > MAX_FALLBACK_FILTER_CODE_BYTES
            || code.chars().any(char::is_whitespace)
        {
            return Err(ConfigError::Invalid(format!(
                "dns.fallback-filter.geosite entry `{entry}` must be a GeoSite code without spaces [dns-fallback-filter]"
            )));
        }
        let code = code.to_ascii_lowercase();
        if !geosite.contains(&code) {
            geosite.push(code);
        }
    }

    if raw.ipcidr.len() > MAX_FALLBACK_FILTER_IPCIDR {
        return Err(ConfigError::Invalid(format!(
            "dns.fallback-filter.ipcidr lists more than {MAX_FALLBACK_FILTER_IPCIDR} ranges [dns-fallback-filter-limit]"
        )));
    }
    let mut ipcidr = Vec::with_capacity(raw.ipcidr.len());
    for entry in raw.ipcidr {
        let value = entry.trim();
        let network = value.parse::<IpNet>().map_err(|error| {
            ConfigError::Invalid(format!(
                "dns.fallback-filter.ipcidr entry `{value}` is not a CIDR: {error} [dns-fallback-filter]"
            ))
        })?;
        ipcidr.push(network);
    }

    if raw.domain.len() > MAX_FALLBACK_FILTER_DOMAINS {
        return Err(ConfigError::Invalid(format!(
            "dns.fallback-filter.domain lists more than {MAX_FALLBACK_FILTER_DOMAINS} patterns [dns-fallback-filter-limit]"
        )));
    }
    let mut domain = Vec::with_capacity(raw.domain.len());
    for entry in raw.domain {
        let pattern = entry.trim();
        if pattern.is_empty()
            || pattern.len() > MAX_FALLBACK_FILTER_PATTERN_BYTES
            || pattern.chars().any(char::is_whitespace)
            || pattern.contains(['/', ',', ':'])
        {
            return Err(ConfigError::Invalid(format!(
                "dns.fallback-filter.domain entry `{entry}` must be a domain, `+.suffix` or `*.suffix` pattern [dns-fallback-filter]"
            )));
        }
        domain.push(pattern.to_string());
    }

    Ok(FallbackFilterConfig {
        geoip: raw.geoip.unwrap_or(true),
        geoip_code,
        geosite,
        ipcidr,
        domain,
    })
}

fn strip_filter_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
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
    let mut spec = DnsServerSpec::parse(raw);
    validate_value(&spec.value, field)?;
    // Every frontend and the downstream system-resolver sweep compare the
    // stored value, so spell the aliases as the canonical `system`.
    if is_system_alias(&spec.value) {
        spec.value = "system".to_string();
    }
    Ok(spec)
}

/// `system`, `system://` and the reference's `dhcp://system` are one upstream.
fn is_system_alias(value: &str) -> bool {
    value.eq_ignore_ascii_case("system")
        || value.eq_ignore_ascii_case("system://")
        || value.eq_ignore_ascii_case("dhcp://system")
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
    if is_system_alias(value) {
        return Ok(());
    }

    if let Some((scheme, rest)) = value.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !KNOWN_SCHEMES.contains(&scheme.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "{field}: DNS server uses an unsupported scheme; expected udp, tcp, https, h3, http3, tls, quic, rcode, or dhcp://system"
            )));
        }
        if scheme == "dhcp" {
            return Err(ConfigError::Invalid(format!(
                "{field}: DNS server dhcp:// address is unsupported; only dhcp://system is accepted"
            )));
        }
        if scheme == "rcode" {
            return if RCODE_NAMES
                .iter()
                .any(|known| rest.trim().eq_ignore_ascii_case(known))
            {
                Ok(())
            } else {
                Err(ConfigError::Invalid(format!(
                    "{field}: DNS server has an unsupported response code; expected success, refused, nxdomain, name_error, servfail, notimp, or formerr"
                )))
            };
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
            "system://",
            "rcode://success",
            "rcode://refused",
            "rcode://nxdomain",
            "rcode://name_error",
            "rcode://servfail",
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
        assert!(parse_server("rcode://bogus", "dns.nameserver").is_err());
    }

    #[test]
    fn normalizes_system_aliases_and_rcode_names() {
        for (raw, expected) in [("system://", "system"), ("dhcp://system", "system")] {
            let spec = parse_server(raw, "dns.nameserver").expect(raw);
            assert_eq!(spec.value, expected, "{raw}");
        }
        for raw in [
            "rcode://success",
            "rcode://format_error",
            "rcode://server_failure",
            "rcode://name_error",
            "rcode://not_implemented",
            "rcode://refused",
        ] {
            assert!(parse_server(raw, "dns.nameserver").is_ok(), "{raw}");
        }
        assert!(parse_server("dhcp://eth0", "dns.nameserver").is_err());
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

    fn policy(entries: &[(&str, &[&str])]) -> IndexMap<String, Vec<DnsServerSpec>> {
        entries
            .iter()
            .map(|(key, servers)| {
                (
                    (*key).to_string(),
                    servers
                        .iter()
                        .map(|server| DnsServerSpec::parse(server))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn expands_geosite_and_mixed_nameserver_policy_keys_in_order() {
        let expanded = expand_nameserver_policy(
            policy(&[
                ("geosite:cn,private,apple", &["223.5.5.5"]),
                ("www.baidu.com,+.google.cn", &["114.114.114.114"]),
                ("time.*.example", &["1.1.1.1"]),
                ("Rule-Set:Global,Dns", &["192.0.2.1"]),
            ]),
            &mut Vec::new(),
        )
        .expect("expand policy");
        assert_eq!(
            expanded.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "geosite:cn",
                "geosite:private",
                "geosite:apple",
                "www.baidu.com",
                "+.google.cn",
                "time.*.example",
                "rule-set:Global",
                "rule-set:Dns"
            ]
        );
        assert_eq!(expanded["geosite:private"][0].value, "223.5.5.5");
        assert_eq!(expanded["+.google.cn"][0].value, "114.114.114.114");
    }

    #[test]
    fn normalizes_compound_prefix_case() {
        let expanded = expand_nameserver_policy(
            policy(&[
                ("GeoSite:CN,Private", &["223.5.5.5"]),
                ("Rule-Set:Global,Dns", &["1.1.1.1"]),
            ]),
            &mut Vec::new(),
        )
        .expect("expand policy");
        assert_eq!(
            expanded.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "geosite:CN",
                "geosite:Private",
                "rule-set:Global",
                "rule-set:Dns"
            ]
        );
    }

    #[test]
    fn keeps_first_nameserver_policy_match_and_warns_on_conflict() {
        let mut warnings = Vec::new();
        let expanded = expand_nameserver_policy(
            policy(&[("a.test,b.test", &["1.1.1.1"]), ("b.test", &["8.8.8.8"])]),
            &mut warnings,
        )
        .expect("expand policy");
        assert_eq!(expanded["b.test"][0].value, "1.1.1.1");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("b.test"), "{}", warnings[0]);
        assert!(warnings[0].contains("first match"), "{}", warnings[0]);
        assert!(!warnings[0].contains("8.8.8.8"), "{}", warnings[0]);
    }

    #[test]
    fn rejects_empty_and_oversized_nameserver_policy_expansions() {
        let error =
            expand_nameserver_policy(policy(&[("a.test,,b.test", &["1.1.1.1"])]), &mut Vec::new())
                .expect_err("empty pattern");
        assert!(error.to_string().contains("empty pattern"), "{error}");

        let mut too_many = IndexMap::new();
        too_many.insert(
            (0..=MAX_NAMESERVER_POLICY_TOKENS_PER_KEY)
                .map(|index| format!("g{index}.test"))
                .collect::<Vec<_>>()
                .join(","),
            vec![DnsServerSpec::parse("1.1.1.1")],
        );
        let error = expand_nameserver_policy(too_many, &mut Vec::new())
            .expect_err("per-key expansion limit");
        assert!(
            error.to_string().contains("[dns-nameserver-policy-limit]"),
            "{error}"
        );

        let mut global = IndexMap::new();
        for key in 0..17 {
            let patterns = (0..MAX_NAMESERVER_POLICY_TOKENS_PER_KEY)
                .map(|index| format!("g{key}.{index}.test"))
                .collect::<Vec<_>>()
                .join(",");
            global.insert(patterns, vec![DnsServerSpec::parse("1.1.1.1")]);
        }
        let error =
            expand_nameserver_policy(global, &mut Vec::new()).expect_err("global expansion limit");
        assert!(
            error.to_string().contains("[dns-nameserver-policy-limit]"),
            "{error}"
        );
    }

    #[test]
    fn bounds_aggregate_cloned_resolver_specs_and_bytes() {
        let mut specs = MAX_NAMESERVER_POLICY_CLONED_SPECS;
        let mut bytes = 0;
        assert!(charge_nameserver_clone(1, 0, &mut specs, &mut bytes).is_err());

        let mut specs = 0;
        let mut bytes = MAX_NAMESERVER_POLICY_CLONED_BYTES;
        assert!(charge_nameserver_clone(0, 1, &mut specs, &mut bytes).is_err());

        let mut specs = usize::MAX;
        let mut bytes = 0;
        assert!(charge_nameserver_clone(1, 0, &mut specs, &mut bytes).is_err());

        let mut specs = 0;
        let mut bytes = 0;
        charge_nameserver_clone(1, 1, &mut specs, &mut bytes).expect("within limit");
        assert_eq!((specs, bytes), (1, 1));
    }
}
