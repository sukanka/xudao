use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::BuildResult;
use crate::error::ConfigError;
use crate::mihomo;
use crate::model::{
    Config, DIRECT, DnsConfig, DnsMode, GroupKind, Mode, Outbound, ProxyGroup, REJECT,
};
use crate::native;

pub const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Toml,
    MihomoYaml,
}

impl ConfigFormat {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("toml") => Some(Self::Toml),
            Some("yaml" | "yml") => Some(Self::MihomoYaml),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
}

pub fn load_from_path(path: &Path) -> Result<LoadedConfig, ConfigError> {
    let base = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    load_from_path_with_base(path, base)
}

/// Load a configuration, resolving relative provider paths against `base`.
///
/// mihomo resolves provider paths against its `-d` data directory, which may
/// differ from the configuration file's parent directory.
pub fn load_from_path_with_base(path: &Path, base: &Path) -> Result<LoadedConfig, ConfigError> {
    let metadata = std::fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
            size: metadata.len(),
            limit: MAX_CONFIG_BYTES,
        });
    }

    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;

    let format = ConfigFormat::from_path(path).ok_or_else(|| {
        ConfigError::Unsupported(format!(
            "cannot infer config format from `{}`; use .toml, .yaml, or .yml",
            path.display()
        ))
    })?;

    match format {
        ConfigFormat::Toml => finish(
            native::parse_at(&text, Some(base))?,
            ConfigFormat::Toml,
            Some(base),
        ),
        ConfigFormat::MihomoYaml => finish(
            mihomo::parse_at(&text, Some(base))?,
            ConfigFormat::MihomoYaml,
            Some(base),
        ),
    }
}

pub fn parse_native(text: &str) -> Result<LoadedConfig, ConfigError> {
    finish(native::parse(text)?, ConfigFormat::Toml, None)
}

pub fn parse_mihomo(text: &str) -> Result<LoadedConfig, ConfigError> {
    finish(mihomo::parse(text)?, ConfigFormat::MihomoYaml, None)
}

fn finish(
    mut result: BuildResult,
    format: ConfigFormat,
    base: Option<&Path>,
) -> Result<LoadedConfig, ConfigError> {
    let geoip_path = result.config.geoip_path.clone();
    let geosite_path = result.config.geosite_path.clone();
    let rules = std::mem::take(&mut result.config.rules);
    result.config.rules = crate::geo::expand_geo_rules(
        rules,
        geoip_path.as_deref(),
        geosite_path.as_deref(),
        base,
        &mut result.warnings,
    )?;
    validate(&result.config, &mut result.warnings, format)?;
    Ok(LoadedConfig {
        config: result.config,
        warnings: result.warnings,
    })
}

fn validate(
    config: &Config,
    warnings: &mut Vec<String>,
    format: ConfigFormat,
) -> Result<(), ConfigError> {
    if config.inbounds.is_empty() {
        return Err(ConfigError::Invalid(
            "no inbound listeners are configured".to_string(),
        ));
    }
    if config
        .inbounds
        .iter()
        .filter(|inbound| inbound.transparent)
        .count()
        > 1
    {
        return Err(ConfigError::Invalid(
            "only one transparent inbound is supported".to_string(),
        ));
    }

    let mut listens = BTreeSet::new();
    let mut inbound_names = BTreeSet::new();
    for inbound in &config.inbounds {
        if inbound.name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "inbound name must not be empty".to_string(),
            ));
        }
        if !inbound_names.insert(inbound.name.to_ascii_lowercase()) {
            return Err(ConfigError::Invalid(format!(
                "duplicate inbound name `{}`",
                inbound.name
            )));
        }
        if inbound.protocols.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "inbound `{}` enables no protocols",
                inbound.name
            )));
        }
        if inbound.transparent && inbound.listen.port() == 0 {
            return Err(ConfigError::Invalid(format!(
                "transparent inbound `{}` must use a fixed non-zero port",
                inbound.name
            )));
        }
        if inbound.transparent && !inbound.block_quic {
            warnings.push(format!(
                "transparent inbound `{}` does not block QUIC; UDP/443 will bypass the proxy",
                inbound.name
            ));
        }
        if !listens.insert(inbound.listen) {
            return Err(ConfigError::Invalid(format!(
                "duplicate inbound listen address {}",
                inbound.listen
            )));
        }
    }

    let mut outbound_names = BTreeSet::new();
    for (name, outbound) in &config.outbounds {
        if !outbound_names.insert(name.to_ascii_lowercase()) {
            return Err(ConfigError::Invalid(format!(
                "outbound name `{name}` collides with another name ignoring case"
            )));
        }
        let reserved = name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT);
        if reserved
            && !matches!(
                outbound,
                crate::model::Outbound::Direct | crate::model::Outbound::Reject
            )
        {
            return Err(ConfigError::Invalid(format!(
                "outbound name `{name}` is reserved"
            )));
        }
    }

    for (index, rule) in config.rules.iter().enumerate() {
        if config.resolve_outbound(rule.target()).is_none()
            && find_group(config, rule.target()).is_none()
        {
            return Err(ConfigError::Invalid(format!(
                "rule {} targets unknown outbound or group `{}`",
                index + 1,
                rule.target()
            )));
        }
    }
    validate_groups(config)?;

    if config.mode == Mode::Rule && config.rules.is_empty() {
        warnings.push("mode is `rule` but no rules are configured".to_string());
    }
    if !matches!(config.rules.last(), Some(xudao_rules::Rule::Match { .. })) {
        warnings.push("no final MATCH rule; unmatched traffic will be rejected".to_string());
    }
    if config.dns.enable {
        if config.dns.mode == DnsMode::FakeIp {
            warnings.push(
                "fake-IP mode is not implemented; real DNS answers are used for domain association"
                    .to_string(),
            );
        }
        if config.dns.listen.is_none() {
            warnings.push(
                "dns.listen is not set; using 127.0.0.1:1053 for the DNS service".to_string(),
            );
        }
    }
    if let Some(listen) = config.dns.listen {
        if listen.port() == 0 {
            return Err(ConfigError::Invalid(
                "dns.listen must use a fixed non-zero port".to_string(),
            ));
        }
    }
    if dns_has_unimplemented_settings(&config.dns) {
        warnings.push(
            "advanced DNS settings (DoH/DoT/QUIC upstreams, fallback, or policy) are stored but the DNS runtime does not implement them yet; only bare IP, udp://, and tcp:// nameservers are used"
                .to_string(),
        );
    }
    if let Some(api) = &config.api {
        if !api.listen.ip().is_loopback() && api.secret.is_none() {
            if format == ConfigFormat::MihomoYaml {
                warnings.push(format!(
                    "external-controller listens on {} without a secret; the API is reachable from the network. Set `secret` or bind to loopback",
                    api.listen
                ));
            } else {
                return Err(ConfigError::Invalid(
                    "API must require a secret when listening off-loopback".to_string(),
                ));
            }
        }
    }
    if let Some(tun) = &config.tun {
        if tun.enable {
            warnings.push(
                "TUN is enabled but the TUN datapath is not implemented yet; `check` validates the model and `run` will fail at startup"
                    .to_string(),
            );
        }
    }
    if config.sniffer.enable {
        warnings.push(
            "sniffer is enabled but packet sniffing is not implemented yet; the settings are stored and unused"
                .to_string(),
        );
    }
    if config.rules.iter().any(rule_uses_process_metadata) {
        warnings.push(
            "PROCESS-NAME, PROCESS-PATH, and UID rules are parsed but connection metadata does not include process or UID information yet; those rules will not match"
                .to_string(),
        );
    }
    if config
        .inbounds
        .iter()
        .any(|inbound| inbound.transparent && inbound.block_quic)
        && config.outbounds.values().any(
            |outbound| matches!(outbound, Outbound::Hysteria2(settings) if settings.port == 443),
        )
    {
        return Err(ConfigError::Invalid(
            "Hysteria2 uses UDP/443; set block_quic = false in the transparent inbound".to_string(),
        ));
    }
    if config.mode == Mode::Global
        && !config
            .outbounds
            .keys()
            .any(|name| !name.eq_ignore_ascii_case(DIRECT) && !name.eq_ignore_ascii_case(REJECT))
    {
        warnings.push(
            "mode is `global` but no proxy outbound is configured; DIRECT will be used".to_string(),
        );
    }

    Ok(())
}

fn dns_has_unimplemented_settings(dns: &DnsConfig) -> bool {
    if !dns.fallback.is_empty()
        || !dns.default_nameservers.is_empty()
        || !dns.proxy_server_nameservers.is_empty()
        || !dns.direct_nameservers.is_empty()
        || !dns.nameserver_policy.is_empty()
    {
        return true;
    }
    dns.nameservers.iter().any(|server| {
        let value = server.value.as_str();
        !(value.eq_ignore_ascii_case("system")
            || value.starts_with("udp://")
            || value.starts_with("tcp://")
            || value.parse::<IpAddr>().is_ok()
            || value.parse::<SocketAddr>().is_ok())
    })
}

fn rule_uses_process_metadata(rule: &xudao_rules::Rule) -> bool {
    match rule {
        xudao_rules::Rule::ProcessName { .. }
        | xudao_rules::Rule::ProcessPath { .. }
        | xudao_rules::Rule::Uid { .. } => true,
        xudao_rules::Rule::And { rules, .. }
        | xudao_rules::Rule::Or { rules, .. }
        | xudao_rules::Rule::Not { rules, .. } => rules.iter().any(rule_uses_process_metadata),
        _ => false,
    }
}

fn validate_groups(config: &Config) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for (name, group) in &config.groups {
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "proxy group name `{name}` is reserved"
            )));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(ConfigError::Invalid(format!(
                "duplicate proxy group name `{name}`"
            )));
        }
        if config
            .outbounds
            .keys()
            .any(|outbound| outbound.eq_ignore_ascii_case(name))
        {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` collides with an outbound name"
            )));
        }
        if group.members.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` has no members"
            )));
        }
        if group.interval_secs == Some(0) {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` interval must be greater than zero"
            )));
        }
        if group.kind != GroupKind::Select {
            if let Some(url) = &group.url {
                let url = url.trim();
                if !(url.starts_with("http://")
                    || url.starts_with("https://")
                    || url.starts_with("HTTP://")
                    || url.starts_with("HTTPS://"))
                {
                    return Err(ConfigError::Invalid(format!(
                        "proxy group `{name}` health check URL must use http:// or https://"
                    )));
                }
            }
        }
    }

    for name in config.groups.keys() {
        let mut stack = Vec::new();
        validate_group_members(config, name, &mut stack)?;
    }
    Ok(())
}

fn validate_group_members(
    config: &Config,
    name: &str,
    stack: &mut Vec<String>,
) -> Result<(), ConfigError> {
    let Some((canonical, group)) = find_group(config, name) else {
        return Err(ConfigError::Invalid(format!(
            "unknown proxy group `{name}`"
        )));
    };
    if stack
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(canonical))
    {
        return Err(ConfigError::Invalid(format!(
            "proxy group cycle involving `{canonical}`"
        )));
    }

    stack.push(canonical.to_string());
    for member in &group.members {
        if config.resolve_outbound(member).is_some() {
            continue;
        }
        if find_group(config, member).is_some() {
            validate_group_members(config, member, stack)?;
        } else {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{canonical}` references unknown member `{member}`"
            )));
        }
    }
    stack.pop();
    Ok(())
}

fn find_group<'a>(config: &'a Config, name: &str) -> Option<(&'a str, &'a ProxyGroup)> {
    config
        .groups
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(key, group)| (key.as_str(), group))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOML_CONFIG: &str = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "DIRECT"
"#;

    const YAML_CONFIG: &str = r#"
mixed-port: 7890
rules:
  - MATCH,DIRECT
"#;

    #[test]
    fn parses_both_frontends() {
        let toml_config = parse_native(TOML_CONFIG).expect("toml");
        let yaml_config = parse_mihomo(YAML_CONFIG).expect("yaml");
        assert_eq!(toml_config.config.inbounds.len(), 1);
        assert_eq!(yaml_config.config.inbounds.len(), 1);
    }

    #[test]
    fn rejects_unknown_rule_target() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "missing"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn rejects_quic_block_with_hysteria2_on_443() {
        let config = r#"
version = 1
[inbounds.tproxy]
listen = "127.0.0.1:7891"
transparent = true
[outbounds.hy]
type = "hysteria2"
server = "127.0.0.1"
port = 443
password = "fixture"
[[rules]]
type = "match"
target = "hy"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn rejects_invalid_group_health_url() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.auto]
type = "url-test"
proxies = ["DIRECT"]
url = "ftp://example.com/generate_204"
[[rules]]
type = "match"
target = "auto"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn resolves_provider_paths_relative_to_the_base_directory() {
        let data = tempfile::tempdir().expect("data dir");
        let configs = tempfile::tempdir().expect("config dir");
        std::fs::write(
            data.path().join("rules.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write provider");
        let config_path = configs.path().join("config.yaml");
        std::fs::write(
            &config_path,
            r#"
mixed-port: 7890
rule-providers:
  local:
    type: file
    behavior: domain
    path: rules.yaml
rules:
  - RULE-SET,local,DIRECT
  - MATCH,DIRECT
"#,
        )
        .expect("write config");

        let loaded = load_from_path_with_base(&config_path, data.path()).expect("load config");
        assert_eq!(loaded.config.rules.len(), 2);

        assert!(load_from_path(&config_path).is_err());
    }

    #[test]
    fn mihomo_allows_unauthenticated_off_loopback_api_with_warning() {
        let config = r#"
mixed-port: 7890
external-controller: 0.0.0.0:9090
rules:
  - MATCH,DIRECT
"#;
        let loaded = parse_mihomo(config).expect("config");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("without a secret"))
        );
    }

    #[test]
    fn native_rejects_unauthenticated_off_loopback_api() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[api]
listen = "0.0.0.0:9090"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn infers_format_from_extension() {
        assert_eq!(
            ConfigFormat::from_path(Path::new("config.toml")),
            Some(ConfigFormat::Toml)
        );
        assert_eq!(
            ConfigFormat::from_path(Path::new("config.YAML")),
            Some(ConfigFormat::MihomoYaml)
        );
        assert_eq!(ConfigFormat::from_path(Path::new("config.json")), None);
    }

    fn write_geo_data(base: &Path) {
        use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList};

        let geoip = GeoIpList {
            entry: vec![GeoIp {
                country_code: "TEST".to_string(),
                cidr: vec![Cidr {
                    ip: vec![192, 0, 2, 0],
                    prefix: 24,
                }],
                reverse_match: false,
            }],
        };
        let geosite = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "TEST".to_string(),
                domain: vec![Domain {
                    r#type: 2,
                    value: "example.com".to_string(),
                    attribute: Vec::new(),
                }],
            }],
        };
        std::fs::write(base.join("GeoIP.dat"), geosite_rs::encode_geoip(geoip))
            .expect("write geoip");
        std::fs::write(
            base.join("GeoSite.dat"),
            geosite_rs::encode_geosite(geosite),
        )
        .expect("write geosite");
    }

    #[test]
    fn discovers_geo_data_in_the_base_directory() {
        let data = tempfile::tempdir().expect("data dir");
        let configs = tempfile::tempdir().expect("config dir");
        write_geo_data(data.path());

        let config_path = configs.path().join("config.yaml");
        std::fs::write(
            &config_path,
            r#"
mixed-port: 7890
rules:
  - GEOIP,TEST,DIRECT
  - GEOSITE,TEST,DIRECT
  - MATCH,DIRECT
"#,
        )
        .expect("write config");

        let loaded = load_from_path_with_base(&config_path, data.path()).expect("load config");
        assert_eq!(loaded.config.rules.len(), 3);
        assert!(matches!(
            &loaded.config.rules[0],
            xudao_rules::Rule::IpCidr { .. }
        ));
        assert!(matches!(
            &loaded.config.rules[1],
            xudao_rules::Rule::DomainSuffix { .. }
        ));
        assert!(matches!(
            &loaded.config.rules[2],
            xudao_rules::Rule::Match { .. }
        ));
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geoip.dat was not found"))
        );
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geosite.dat was not found"))
        );
    }
}
