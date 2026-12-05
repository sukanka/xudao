use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::Rule;

use crate::BuildResult;
use crate::error::ConfigError;
use crate::model::{
    ApiConfig, Config, DIRECT, DnsConfig, DnsMode, GroupKind, HttpOutbound, Hysteria2Outbound,
    Inbound, InboundProtocols, LogLevel, Mode, Outbound, ProxyGroup, REJECT, ShadowsocksOutbound,
    Socks5Outbound, TrojanOutbound, VlessOutbound,
};
use crate::providers::{ProviderBehavior, ProviderFormat, ProviderSet, ProviderSpec};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoConfig {
    #[serde(default)]
    mixed_port: Option<u16>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    socks_port: Option<u16>,
    #[serde(default)]
    allow_lan: Option<bool>,
    #[serde(default)]
    bind_address: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    proxies: Vec<MihomoProxy>,
    #[serde(default)]
    proxy_groups: Vec<MihomoGroup>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    dns: Option<MihomoDns>,
    #[serde(default)]
    tun: Option<MihomoTun>,
    #[serde(default)]
    listeners: Vec<serde_yaml_ng::Value>,
    #[serde(default)]
    external_controller: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default, rename = "rule-providers")]
    rule_providers: BTreeMap<String, MihomoRuleProvider>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
struct MihomoGroup {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    proxies: Vec<String>,
    #[serde(default, rename = "use")]
    providers: Vec<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    tolerance: Option<u64>,
    #[serde(default)]
    lazy: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
struct MihomoRuleProvider {
    #[serde(rename = "type")]
    kind: String,
    behavior: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    format: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
struct MihomoProxy {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    cipher: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    servername: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    obfs: Option<String>,
    #[serde(default, rename = "obfs-password")]
    obfs_password: Option<String>,
    #[serde(default, rename = "skip-cert-verify")]
    skip_cert_verify: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoDns {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    enhanced_mode: Option<String>,
    #[serde(default)]
    fake_ip_range: Option<String>,
    #[serde(default, alias = "nameserver")]
    nameserver: Vec<String>,
    #[serde(default)]
    fallback: Vec<String>,
    #[serde(flatten)]
    _extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct MihomoTun {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(flatten)]
    _extra: BTreeMap<String, serde_yaml_ng::Value>,
}

pub(crate) fn parse(text: &str) -> Result<BuildResult, ConfigError> {
    parse_at(text, None)
}

pub(crate) fn parse_at(text: &str, base: Option<&Path>) -> Result<BuildResult, ConfigError> {
    let raw: MihomoConfig = serde_yaml_ng::from_str(text)?;
    let mut warnings = Vec::new();

    for key in raw.extra.keys() {
        warnings.push(format!("unknown top-level mihomo key `{key}`"));
    }
    if !raw.listeners.is_empty() {
        return Err(ConfigError::Unsupported(
            "custom listeners are not implemented yet".to_string(),
        ));
    }
    if raw.tun.as_ref().and_then(|tun| tun.enable).unwrap_or(false) {
        return Err(ConfigError::Unsupported(
            "TUN is not implemented yet; set tun.enable to false".to_string(),
        ));
    }

    let mode = match raw.mode.as_deref() {
        Some(value) => Mode::parse(value)
            .ok_or_else(|| ConfigError::Invalid(format!("unknown mode `{value}`")))?,
        None => Mode::default(),
    };
    let log_level = match raw.log_level.as_deref() {
        Some(value) => LogLevel::parse(value)
            .ok_or_else(|| ConfigError::Invalid(format!("unknown log level `{value}`")))?,
        None => LogLevel::default(),
    };

    let bind = choose_bind(raw.bind_address.as_deref(), raw.allow_lan.unwrap_or(false));
    let mut inbounds = Vec::new();
    if let Some(port) = raw.mixed_port {
        inbounds.push(make_inbound("mixed", &bind, port, InboundProtocols::MIXED)?);
    }
    if let Some(port) = raw.port {
        inbounds.push(make_inbound("http", &bind, port, InboundProtocols::HTTP)?);
    }
    if let Some(port) = raw.socks_port {
        inbounds.push(make_inbound("socks", &bind, port, InboundProtocols::SOCKS)?);
    }
    if inbounds.is_empty() {
        return Err(ConfigError::Invalid(
            "mihomo config does not define mixed-port, port, or socks-port".to_string(),
        ));
    }

    let mut outbounds = BTreeMap::new();
    for proxy in raw.proxies {
        let name = proxy.name.clone();
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "proxy name `{name}` is reserved"
            )));
        }
        if !proxy.extra.is_empty() {
            warnings.push(format!(
                "proxy `{name}` has unsupported keys: {}",
                proxy.extra.keys().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        let outbound = convert_proxy(proxy)?;
        if outbounds.insert(name.clone(), outbound).is_some() {
            return Err(ConfigError::Invalid(format!(
                "duplicate proxy name `{name}`"
            )));
        }
    }

    let mut groups = BTreeMap::new();
    for group in raw.proxy_groups {
        let name = group.name.clone();
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "proxy group name `{name}` is reserved"
            )));
        }
        if !group.providers.is_empty() {
            return Err(ConfigError::Unsupported(format!(
                "proxy group `{name}` uses proxy providers, which are not implemented yet"
            )));
        }
        if !group.extra.is_empty() {
            warnings.push(format!(
                "proxy group `{name}` has unsupported keys: {}",
                group.extra.keys().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if group.lazy.unwrap_or(false) {
            warnings.push(format!(
                "proxy group `{name}` sets lazy; health checks run unconditionally"
            ));
        }
        let kind = GroupKind::parse(&group.kind).ok_or_else(|| {
            ConfigError::Unsupported(format!(
                "proxy group `{name}` uses unsupported type `{}`",
                group.kind
            ))
        })?;
        if group.proxies.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` has no members"
            )));
        }
        if group.interval == Some(0) {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` interval must be greater than zero"
            )));
        }
        groups.insert(
            name.clone(),
            ProxyGroup {
                name,
                kind,
                members: group.proxies,
                url: group.url,
                interval_secs: group.interval,
                tolerance_ms: group.tolerance,
            },
        );
    }

    let mut providers = ProviderSet::new(base);
    for (name, provider) in raw.rule_providers {
        if !provider.extra.is_empty() {
            warnings.push(format!(
                "rule provider `{name}` has unsupported keys: {}",
                provider
                    .extra
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !provider.kind.eq_ignore_ascii_case("file") {
            return Err(ConfigError::Unsupported(format!(
                "rule provider `{name}` uses unsupported type `{}`; only file providers are implemented",
                provider.kind
            )));
        }
        if provider.url.is_some() {
            return Err(ConfigError::Unsupported(format!(
                "rule provider `{name}` sets url; remote providers are not implemented"
            )));
        }
        if provider.interval.is_some() {
            warnings.push(format!(
                "rule provider `{name}` interval is ignored; file providers are loaded once"
            ));
        }
        let path = provider.path.ok_or_else(|| {
            ConfigError::Invalid(format!("rule provider `{name}` is missing path"))
        })?;
        if path.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "rule provider `{name}` path must not be empty"
            )));
        }
        let behavior = ProviderBehavior::parse(&provider.behavior).ok_or_else(|| {
            ConfigError::Unsupported(format!(
                "rule provider `{name}` uses unsupported behavior `{}`",
                provider.behavior
            ))
        })?;
        let format = match provider.format.as_deref() {
            None => ProviderFormat::Yaml,
            Some(value) => ProviderFormat::parse(value).ok_or_else(|| {
                ConfigError::Unsupported(format!(
                    "rule provider `{name}` uses unsupported format `{value}`"
                ))
            })?,
        };
        providers.insert(
            name,
            ProviderSpec {
                behavior,
                format,
                path: PathBuf::from(path),
            },
        )?;
    }

    let mut rules = Vec::with_capacity(raw.rules.len());
    for (index, rule) in raw.rules.iter().enumerate() {
        let fields: Vec<&str> = rule.split(',').map(str::trim).collect();
        if fields
            .first()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("RULE-SET"))
        {
            if fields.len() != 3 {
                return Err(ConfigError::Invalid(format!(
                    "rule {} (`{rule}`): RULE-SET expects 3 fields",
                    index + 1
                )));
            }
            if fields[1].is_empty() || fields[2].is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "rule {} (`{rule}`): RULE-SET provider and target must not be empty",
                    index + 1
                )));
            }
            let expanded = providers.expand(fields[1], fields[2]).map_err(|error| {
                ConfigError::Invalid(format!("rule {} (`{rule}`): {error}", index + 1))
            })?;
            rules.extend(expanded);
            continue;
        }
        let parsed = Rule::parse_mihomo(rule).map_err(|error| {
            ConfigError::Invalid(format!("rule {} (`{rule}`): {error}", index + 1))
        })?;
        rules.push(parsed);
    }

    if mode == Mode::Rule && rules.is_empty() {
        warnings.push("mode is `rule` but no rules are configured".to_string());
    }
    if !matches!(rules.last(), Some(Rule::Match { .. })) {
        warnings.push("no final MATCH rule; unmatched traffic will be rejected".to_string());
    }

    let dns = convert_dns(raw.dns)?;
    let api = match raw.external_controller.as_deref() {
        Some(value) => Some(ApiConfig {
            listen: parse_socket_addr(value, "external-controller")?,
            secret: raw.secret.filter(|value| !value.is_empty()),
        }),
        None => {
            if raw.secret.is_some() {
                warnings.push("`secret` is set but `external-controller` is missing".to_string());
            }
            None
        }
    };

    let mut config = Config {
        mode,
        log_level,
        api,
        inbounds,
        outbounds,
        groups,
        rules,
        dns,
        geoip_path: None,
        geosite_path: None,
    };
    config.ensure_builtins();

    Ok(BuildResult { config, warnings })
}

fn choose_bind(bind_address: Option<&str>, allow_lan: bool) -> String {
    match bind_address {
        Some(value) if !value.trim().is_empty() && value != "*" => value.to_string(),
        _ if allow_lan => "0.0.0.0".to_string(),
        _ => "127.0.0.1".to_string(),
    }
}

fn make_inbound(
    name: &str,
    bind: &str,
    port: u16,
    protocols: InboundProtocols,
) -> Result<Inbound, ConfigError> {
    if port == 0 {
        return Err(ConfigError::Invalid(format!(
            "inbound `{name}` port must not be zero"
        )));
    }
    let ip = bind.parse::<IpAddr>().map_err(|error| {
        ConfigError::Invalid(format!(
            "inbound `{name}` has invalid bind address `{bind}`: {error}"
        ))
    })?;
    Ok(Inbound {
        name: name.to_string(),
        listen: SocketAddr::new(ip, port),
        protocols,
        transparent: false,
        block_quic: false,
    })
}

fn parse_socket_addr(value: &str, field: &str) -> Result<SocketAddr, ConfigError> {
    value.parse().map_err(|error| {
        ConfigError::Invalid(format!(
            "{field}: invalid socket address `{value}`: {error}"
        ))
    })
}

fn convert_proxy(proxy: MihomoProxy) -> Result<Outbound, ConfigError> {
    let name = proxy.name.clone();
    let kind = proxy.kind.to_ascii_lowercase();
    match kind.as_str() {
        "socks5" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("socks5 proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("socks5 proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "socks5")?;
            validate_credentials(&name, &proxy.username, &proxy.password, "socks5")?;
            Ok(Outbound::Socks5(Socks5Outbound {
                server,
                port,
                username: proxy.username,
                password: proxy.password,
            }))
        }
        "http" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("http proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("http proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "http")?;
            validate_credentials(&name, &proxy.username, &proxy.password, "http")?;
            Ok(Outbound::Http(HttpOutbound {
                server,
                port,
                username: proxy.username,
                password: proxy.password,
            }))
        }
        "ss" | "shadowsocks" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("shadowsocks proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("shadowsocks proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "shadowsocks")?;
            let method = proxy.method.or(proxy.cipher).ok_or_else(|| {
                ConfigError::Invalid(format!("shadowsocks proxy `{name}` is missing method"))
            })?;
            let password = proxy.password.ok_or_else(|| {
                ConfigError::Invalid(format!("shadowsocks proxy `{name}` is missing password"))
            })?;
            require_nonempty(&name, &method, "method")?;
            require_nonempty(&name, &password, "password")?;
            Ok(Outbound::Shadowsocks(ShadowsocksOutbound {
                server,
                port,
                method,
                password,
            }))
        }
        "trojan" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "trojan")?;
            reject_insecure(&name, proxy.skip_cert_verify)?;
            ensure_tcp(&name, proxy.network.as_deref())?;
            let password = proxy.password.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing password"))
            })?;
            require_nonempty(&name, &password, "password")?;
            Ok(Outbound::Trojan(TrojanOutbound {
                server,
                port,
                password,
                sni: proxy.sni.or(proxy.servername),
            }))
        }
        "vless" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "vless")?;
            reject_insecure(&name, proxy.skip_cert_verify)?;
            ensure_tcp(&name, proxy.network.as_deref())?;
            let uuid = proxy.uuid.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing uuid"))
            })?;
            require_nonempty(&name, &uuid, "uuid")?;
            Ok(Outbound::Vless(VlessOutbound {
                server,
                port,
                uuid,
                tls: proxy.tls.unwrap_or(false),
                sni: proxy.sni.or(proxy.servername),
            }))
        }
        "hysteria2" => {
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "hysteria2")?;
            let password = proxy.password.ok_or_else(|| {
                ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing password"))
            })?;
            require_nonempty(&name, &password, "password")?;
            if let Some(obfs) = proxy.obfs.as_deref() {
                if !obfs.eq_ignore_ascii_case("salamander") {
                    return Err(ConfigError::Unsupported(format!(
                        "hysteria2 proxy `{name}` uses unsupported obfs `{obfs}`"
                    )));
                }
            }
            if proxy.obfs_password.is_some() && proxy.obfs.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "hysteria2 proxy `{name}` sets obfs-password without obfs"
                )));
            }
            Ok(Outbound::Hysteria2(Hysteria2Outbound {
                server,
                port,
                password,
                sni: proxy.sni.or(proxy.servername),
                skip_cert_verify: proxy.skip_cert_verify.unwrap_or(false),
                obfs_password: proxy.obfs_password,
            }))
        }
        "direct" => Ok(Outbound::Direct),
        "reject" => Ok(Outbound::Reject),
        other => Err(ConfigError::Unsupported(format!(
            "proxy `{name}` uses unsupported type `{other}`"
        ))),
    }
}

fn require_nonempty(name: &str, value: &str, field: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Err(ConfigError::Invalid(format!(
            "proxy `{name}` {field} must not be empty"
        )))
    } else {
        Ok(())
    }
}

fn reject_insecure(name: &str, skip_cert_verify: Option<bool>) -> Result<(), ConfigError> {
    if skip_cert_verify.unwrap_or(false) {
        Err(ConfigError::Unsupported(format!(
            "proxy `{name}` enables skip-cert-verify, which is not supported"
        )))
    } else {
        Ok(())
    }
}

fn ensure_tcp(name: &str, network: Option<&str>) -> Result<(), ConfigError> {
    match network {
        Some(value) if !value.eq_ignore_ascii_case("tcp") => Err(ConfigError::Unsupported(
            format!("proxy `{name}` uses unsupported network `{value}`"),
        )),
        _ => Ok(()),
    }
}

fn validate_remote(name: &str, server: &str, port: u16, kind: &str) -> Result<(), ConfigError> {
    if server.trim().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{kind} proxy `{name}` server must not be empty"
        )));
    }
    if port == 0 {
        return Err(ConfigError::Invalid(format!(
            "{kind} proxy `{name}` port must not be zero"
        )));
    }
    Ok(())
}

fn validate_credentials(
    name: &str,
    username: &Option<String>,
    password: &Option<String>,
    kind: &str,
) -> Result<(), ConfigError> {
    if password.is_some() && username.is_none() {
        return Err(ConfigError::Invalid(format!(
            "{kind} proxy `{name}` password requires a username"
        )));
    }
    Ok(())
}

fn convert_dns(dns: Option<MihomoDns>) -> Result<DnsConfig, ConfigError> {
    let Some(dns) = dns else {
        return Ok(DnsConfig::default());
    };
    let listen = dns
        .listen
        .as_deref()
        .map(|value| parse_socket_addr(value, "dns.listen"))
        .transpose()?;
    let mode = match dns.enhanced_mode.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("fake-ip") => DnsMode::FakeIp,
        Some(value) if value.eq_ignore_ascii_case("redir-host") => DnsMode::RedirHost,
        Some(value) => {
            return Err(ConfigError::Invalid(format!(
                "unknown DNS enhanced-mode `{value}`; expected fake-ip or redir-host"
            )));
        }
        None => DnsMode::default(),
    };
    let fake_ip_range = dns
        .fake_ip_range
        .as_deref()
        .map(|value| {
            value.parse::<IpNet>().map_err(|error| {
                ConfigError::Invalid(format!("invalid fake-IP range `{value}`: {error}"))
            })
        })
        .transpose()?;

    Ok(DnsConfig {
        enable: dns.enable.unwrap_or(true),
        listen,
        mode,
        nameservers: dns.nameserver,
        fallback: dns.fallback,
        fake_ip_range,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
mixed-port: 7890
mode: rule
log-level: info
proxies: []
rules:
  - MATCH,DIRECT
"#;

    #[test]
    fn parses_minimal_yaml() {
        let result = parse(MINIMAL).expect("config should parse");
        assert_eq!(result.config.inbounds.len(), 1);
        assert!(result.config.resolve_outbound("DIRECT").is_some());
    }

    #[test]
    fn maps_socks5_proxy() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: proxy
    type: socks5
    server: 127.0.0.1
    port: 1080
rules:
  - MATCH,proxy
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("proxy"),
            Some(Outbound::Socks5(_))
        ));
    }

    #[test]
    fn maps_extended_proxies() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: ss
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: tr
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
    sni: example.com
  - name: vl
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: example.com
  - name: hy
    type: hysteria2
    server: 127.0.0.1
    port: 8443
    password: secret
    sni: example.com
    skip-cert-verify: true
    obfs: salamander
    obfs-password: obfs-secret
rules:
  - MATCH,ss
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("ss"),
            Some(Outbound::Shadowsocks(_))
        ));
        assert!(matches!(
            result.config.resolve_outbound("tr"),
            Some(Outbound::Trojan(_))
        ));
        assert!(matches!(
            result.config.resolve_outbound("vl"),
            Some(Outbound::Vless(_))
        ));
        assert!(matches!(
            result.config.resolve_outbound("hy"),
            Some(Outbound::Hysteria2(_))
        ));
    }

    #[test]
    fn rejects_insecure_tls() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: tr
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
    skip-cert-verify: true
rules:
  - MATCH,tr
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn maps_proxy_groups() {
        let config = r#"
mixed-port: 7890
proxy-groups:
  - name: auto
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,auto
"#;
        let result = parse(config).expect("config should parse");
        assert_eq!(result.config.groups.len(), 1);
        assert_eq!(
            result.config.groups["auto"].kind,
            crate::model::GroupKind::Select
        );
    }

    #[test]
    fn maps_group_health_settings() {
        let config = r#"
mixed-port: 7890
proxy-groups:
  - name: auto
    type: url-test
    proxies:
      - DIRECT
    url: https://example.com/generate_204
    interval: 600
    tolerance: 100
rules:
  - MATCH,auto
"#;
        let result = parse(config).expect("config should parse");
        let group = &result.config.groups["auto"];
        assert_eq!(group.kind, crate::model::GroupKind::UrlTest);
        assert_eq!(
            group.url.as_deref(),
            Some("https://example.com/generate_204")
        );
        assert_eq!(group.interval_secs, Some(600));
        assert_eq!(group.tolerance_ms, Some(100));
    }

    #[test]
    fn expands_file_rule_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("ads.yaml");
        std::fs::write(&path, "payload:\n  - '+.example.com'\n  - example.org\n")
            .expect("write provider");
        let config = format!(
            r#"
mixed-port: 7890
rule-providers:
  ads:
    type: file
    behavior: domain
    path: "{}"
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#,
            path.display()
        );
        let result = parse(&config).expect("config should parse");
        assert_eq!(result.config.rules.len(), 3);
        assert!(matches!(
            &result.config.rules[0],
            Rule::DomainSuffix { value, target }
                if value == "example.com" && target == "REJECT"
        ));
        assert!(matches!(
            &result.config.rules[2],
            Rule::Match { target } if target == "DIRECT"
        ));
    }

    #[test]
    fn rejects_unknown_rule_provider() {
        let config = r#"
mixed-port: 7890
rules:
  - RULE-SET,missing,DIRECT
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn rejects_remote_rule_provider() {
        let config = r#"
mixed-port: 7890
rule-providers:
  remote:
    type: http
    behavior: domain
    url: https://example.com/rules.yaml
rules:
  - MATCH,DIRECT
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn rejects_proxy_group_cycles() {
        let config = r#"
mixed-port: 7890
proxy-groups:
  - name: a
    type: select
    proxies: [b]
  - name: b
    type: select
    proxies: [a]
rules:
  - MATCH,a
"#;
        assert!(crate::parse_mihomo(config).is_err());
    }
}
