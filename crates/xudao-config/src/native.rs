use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::Deserialize;
use xudao_rules::{Network, Rule};

use crate::BuildResult;
use crate::error::ConfigError;
use crate::model::{
    ApiConfig, Config, DIRECT, DnsConfig, DnsMode, GroupKind, HttpOutbound, Hysteria2Outbound,
    Inbound, InboundProtocols, LogLevel, Mode, Outbound, ProxyGroup, REJECT, ShadowsocksOutbound,
    Socks5Outbound, TrojanOutbound, VlessOutbound,
};

#[derive(Debug, Deserialize)]
struct NativeConfig {
    version: u32,
    #[serde(default)]
    general: NativeGeneral,
    #[serde(default)]
    api: Option<NativeApi>,
    #[serde(default)]
    inbounds: BTreeMap<String, NativeInbound>,
    #[serde(default)]
    outbounds: BTreeMap<String, NativeOutbound>,
    #[serde(default, rename = "proxy-groups")]
    proxy_groups: BTreeMap<String, NativeGroup>,
    #[serde(default)]
    rules: Vec<NativeRule>,
    #[serde(default)]
    dns: NativeDns,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct NativeGeneral {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default, alias = "log-level")]
    log_level: Option<String>,
    #[serde(default)]
    geoip_path: Option<PathBuf>,
    #[serde(default)]
    geosite_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct NativeApi {
    listen: String,
    #[serde(default)]
    secret: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NativeInbound {
    listen: String,
    #[serde(default)]
    protocols: Option<Vec<String>>,
    #[serde(default)]
    transparent: bool,
    #[serde(default)]
    block_quic: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum NativeOutbound {
    Direct,
    Reject,
    Socks5 {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Http {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: String,
        password: String,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        sni: Option<String>,
    },
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        obfs_password: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct NativeGroup {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    proxies: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum NativeRule {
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
        value: String,
        target: String,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    DstPort {
        value: u16,
        target: String,
    },
    Network {
        value: String,
        target: String,
    },
    #[serde(rename = "geoip")]
    GeoIp {
        value: String,
        target: String,
    },
    #[serde(rename = "geosite")]
    GeoSite {
        value: String,
        target: String,
    },
    Match {
        target: String,
    },
}

#[derive(Debug, Default, Deserialize)]
struct NativeDns {
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    nameservers: Vec<String>,
    #[serde(default)]
    fallback: Vec<String>,
    #[serde(default, alias = "fake-ip-range")]
    fake_ip_range: Option<String>,
}

pub(crate) fn parse(text: &str) -> Result<BuildResult, ConfigError> {
    let raw: NativeConfig = toml::from_str(text)?;
    if raw.version != 1 {
        return Err(ConfigError::Unsupported(format!(
            "config version {} is not supported; expected 1",
            raw.version
        )));
    }

    let mut warnings = Vec::new();
    for key in raw.extra.keys() {
        warnings.push(format!("unknown top-level config key `{key}`"));
    }

    let mode = match raw.general.mode.as_deref() {
        Some(value) => Mode::parse(value)
            .ok_or_else(|| ConfigError::Invalid(format!("unknown mode `{value}`")))?,
        None => Mode::default(),
    };
    let log_level = match raw.general.log_level.as_deref() {
        Some(value) => LogLevel::parse(value)
            .ok_or_else(|| ConfigError::Invalid(format!("unknown log level `{value}`")))?,
        None => LogLevel::default(),
    };

    let api = raw
        .api
        .map(|api| {
            Ok::<_, ConfigError>(ApiConfig {
                listen: parse_socket_addr(&api.listen, "api.listen")?,
                secret: api.secret.filter(|value| !value.is_empty()),
            })
        })
        .transpose()?;

    let mut inbounds = Vec::with_capacity(raw.inbounds.len());
    for (name, inbound) in raw.inbounds {
        for key in inbound.extra.keys() {
            warnings.push(format!("unknown key `{key}` in inbounds.{name}"));
        }
        inbounds.push(Inbound {
            name: name.clone(),
            listen: parse_socket_addr(&inbound.listen, &format!("inbounds.{name}.listen"))?,
            protocols: parse_protocols(inbound.protocols.as_deref(), &name)?,
            transparent: inbound.transparent,
            block_quic: inbound.block_quic.unwrap_or(inbound.transparent),
        });
    }

    let mut outbounds = BTreeMap::new();
    for (name, outbound) in raw.outbounds {
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "outbound name `{name}` is reserved"
            )));
        }
        outbounds.insert(name, convert_outbound(outbound)?);
    }

    let mut rules = Vec::with_capacity(raw.rules.len());
    for rule in raw.rules {
        rules.push(convert_rule(rule)?);
    }

    let mut groups = BTreeMap::new();
    for (name, group) in raw.proxy_groups {
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "proxy group name `{name}` is reserved"
            )));
        }
        for key in group.extra.keys() {
            warnings.push(format!("unknown key `{key}` in proxy-groups.{name}"));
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
        groups.insert(
            name.clone(),
            ProxyGroup {
                name,
                kind,
                members: group.proxies,
            },
        );
    }

    let dns = convert_dns(raw.dns)?;
    let mut config = Config {
        mode,
        log_level,
        api,
        inbounds,
        outbounds,
        groups,
        rules,
        dns,
        geoip_path: raw.general.geoip_path,
        geosite_path: raw.general.geosite_path,
    };
    config.ensure_builtins();

    Ok(BuildResult { config, warnings })
}

fn parse_socket_addr(value: &str, field: &str) -> Result<SocketAddr, ConfigError> {
    value.parse().map_err(|error| {
        ConfigError::Invalid(format!(
            "{field}: invalid socket address `{value}`: {error}"
        ))
    })
}

fn parse_protocols(
    values: Option<&[String]>,
    inbound: &str,
) -> Result<InboundProtocols, ConfigError> {
    let Some(values) = values else {
        return Ok(InboundProtocols::MIXED);
    };
    if values.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "inbounds.{inbound}.protocols must not be empty"
        )));
    }

    let mut protocols = InboundProtocols {
        socks: false,
        http: false,
    };
    for value in values {
        match value.to_ascii_lowercase().as_str() {
            "socks" | "socks5" => protocols.socks = true,
            "http" => protocols.http = true,
            "mixed" => {
                protocols.socks = true;
                protocols.http = true;
            }
            other => {
                return Err(ConfigError::Invalid(format!(
                    "inbounds.{inbound}.protocols: unknown protocol `{other}`"
                )));
            }
        }
    }
    if protocols.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "inbounds.{inbound}.protocols must enable at least one protocol"
        )));
    }
    Ok(protocols)
}

fn convert_outbound(outbound: NativeOutbound) -> Result<Outbound, ConfigError> {
    match outbound {
        NativeOutbound::Direct => Ok(Outbound::Direct),
        NativeOutbound::Reject => Ok(Outbound::Reject),
        NativeOutbound::Socks5 {
            server,
            port,
            username,
            password,
        } => {
            validate_remote(&server, port, "socks5")?;
            validate_credentials(&username, &password, "socks5")?;
            Ok(Outbound::Socks5(Socks5Outbound {
                server,
                port,
                username,
                password,
            }))
        }
        NativeOutbound::Http {
            server,
            port,
            username,
            password,
        } => {
            validate_remote(&server, port, "http")?;
            validate_credentials(&username, &password, "http")?;
            Ok(Outbound::Http(HttpOutbound {
                server,
                port,
                username,
                password,
            }))
        }
        NativeOutbound::Shadowsocks {
            server,
            port,
            method,
            password,
        } => {
            validate_remote(&server, port, "shadowsocks")?;
            validate_nonempty(&method, "shadowsocks method")?;
            validate_nonempty(&password, "shadowsocks password")?;
            Ok(Outbound::Shadowsocks(ShadowsocksOutbound {
                server,
                port,
                method,
                password,
            }))
        }
        NativeOutbound::Trojan {
            server,
            port,
            password,
            sni,
        } => {
            validate_remote(&server, port, "trojan")?;
            validate_nonempty(&password, "trojan password")?;
            Ok(Outbound::Trojan(TrojanOutbound {
                server,
                port,
                password,
                sni,
            }))
        }
        NativeOutbound::Vless {
            server,
            port,
            uuid,
            tls,
            sni,
        } => {
            validate_remote(&server, port, "vless")?;
            validate_nonempty(&uuid, "vless uuid")?;
            Ok(Outbound::Vless(VlessOutbound {
                server,
                port,
                uuid,
                tls,
                sni,
            }))
        }
        NativeOutbound::Hysteria2 {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
        } => {
            validate_remote(&server, port, "hysteria2")?;
            validate_nonempty(&password, "hysteria2 password")?;
            Ok(Outbound::Hysteria2(Hysteria2Outbound {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                obfs_password,
            }))
        }
    }
}

fn validate_remote(server: &str, port: u16, kind: &str) -> Result<(), ConfigError> {
    if server.trim().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{kind} outbound server must not be empty"
        )));
    }
    if port == 0 {
        return Err(ConfigError::Invalid(format!(
            "{kind} outbound port must not be zero"
        )));
    }
    Ok(())
}

fn validate_credentials(
    username: &Option<String>,
    password: &Option<String>,
    kind: &str,
) -> Result<(), ConfigError> {
    if password.is_some() && username.is_none() {
        return Err(ConfigError::Invalid(format!(
            "{kind} outbound password requires a username"
        )));
    }
    Ok(())
}

fn convert_rule(rule: NativeRule) -> Result<Rule, ConfigError> {
    match rule {
        NativeRule::Domain { value, target } => {
            validate_nonempty(&value, "domain value")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Domain { value, target })
        }
        NativeRule::DomainSuffix { value, target } => {
            validate_nonempty(&value, "domain-suffix value")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::DomainSuffix { value, target })
        }
        NativeRule::DomainKeyword { value, target } => {
            validate_nonempty(&value, "domain-keyword value")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::DomainKeyword { value, target })
        }
        NativeRule::IpCidr {
            value,
            target,
            no_resolve,
        } => {
            let value = value.parse::<IpNet>().map_err(|error| {
                ConfigError::Invalid(format!("invalid IP CIDR `{value}`: {error}"))
            })?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::IpCidr {
                value,
                target,
                no_resolve,
            })
        }
        NativeRule::DstPort { value, target } => {
            if value == 0 {
                return Err(ConfigError::Invalid(
                    "destination port must not be zero".to_string(),
                ));
            }
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::DstPort { value, target })
        }
        NativeRule::Network { value, target } => {
            let value = Network::parse(&value).ok_or_else(|| {
                ConfigError::Invalid(format!("invalid network `{value}`; expected tcp or udp"))
            })?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Network { value, target })
        }
        NativeRule::Match { target } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Match { target })
        }
        NativeRule::GeoIp { value, target } => {
            validate_nonempty(&value, "geoip code")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::GeoIp {
                code: value.to_ascii_uppercase(),
                target,
            })
        }
        NativeRule::GeoSite { value, target } => {
            validate_nonempty(&value, "geosite code")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::GeoSite {
                code: value.to_ascii_uppercase(),
                target,
            })
        }
    }
}

fn convert_dns(dns: NativeDns) -> Result<DnsConfig, ConfigError> {
    let listen = dns
        .listen
        .as_deref()
        .map(|value| parse_socket_addr(value, "dns.listen"))
        .transpose()?;
    let mode = match dns.mode.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("fake-ip") => DnsMode::FakeIp,
        Some(value) if value.eq_ignore_ascii_case("redir-host") => DnsMode::RedirHost,
        Some(value) => {
            return Err(ConfigError::Invalid(format!(
                "unknown DNS mode `{value}`; expected fake-ip or redir-host"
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
        enable: dns.enable,
        listen,
        mode,
        nameservers: dns.nameservers,
        fallback: dns.fallback,
        fake_ip_range,
    })
}

fn validate_nonempty(value: &str, field: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Err(ConfigError::Invalid(format!("{field} must not be empty")))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
version = 1

[general]
mode = "rule"
log_level = "info"

[inbounds.mixed]
listen = "127.0.0.1:7890"

[outbounds.proxy]
type = "direct"

[[rules]]
type = "match"
target = "DIRECT"
"#;

    #[test]
    fn parses_minimal_toml() {
        let result = parse(MINIMAL).expect("config should parse");
        assert_eq!(result.config.inbounds.len(), 1);
        assert_eq!(result.config.rules.len(), 1);
        assert!(result.config.resolve_outbound("direct").is_some());
    }

    #[test]
    fn rejects_reserved_outbound_names() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.DIRECT]
type = "direct"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn parses_extended_outbounds() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.ss]
type = "shadowsocks"
server = "127.0.0.1"
port = 8388
method = "aes-256-gcm"
password = "secret"
[outbounds.trojan]
type = "trojan"
server = "127.0.0.1"
port = 443
password = "secret"
sni = "example.com"
[outbounds.vless]
type = "vless"
server = "127.0.0.1"
port = 443
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
tls = true
sni = "example.com"
[[rules]]
type = "match"
target = "ss"
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("ss"),
            Some(Outbound::Shadowsocks(_))
        ));
        assert!(matches!(
            result.config.resolve_outbound("trojan"),
            Some(Outbound::Trojan(_))
        ));
        assert!(matches!(
            result.config.resolve_outbound("vless"),
            Some(Outbound::Vless(_))
        ));
    }

    #[test]
    fn parses_transparent_inbound() {
        let config = r#"
version = 1
[inbounds.tproxy]
listen = "0.0.0.0:7891"
transparent = true
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert!(result.config.inbounds[0].transparent);
        assert!(result.config.inbounds[0].block_quic);
    }

    #[test]
    fn can_disable_quic_blocking() {
        let config = r#"
version = 1
[inbounds.tproxy]
listen = "0.0.0.0:7891"
transparent = true
block_quic = false
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert!(!result.config.inbounds[0].block_quic);
    }

    #[test]
    fn parses_proxy_group() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.auto]
type = "select"
proxies = ["DIRECT"]
[[rules]]
type = "match"
target = "auto"
"#;
        let result = parse(config).expect("config should parse");
        assert_eq!(result.config.groups.len(), 1);
        assert_eq!(
            result.config.groups["auto"].kind,
            crate::model::GroupKind::Select
        );
    }

    #[test]
    fn parses_hysteria2_outbound() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.hy]
type = "hysteria2"
server = "127.0.0.1"
port = 443
password = "secret"
sni = "example.com"
skip_cert_verify = true
obfs_password = "obfs-secret"
[[rules]]
type = "match"
target = "hy"
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("hy"),
            Some(Outbound::Hysteria2(_))
        ));
    }

    #[test]
    fn rejects_unknown_protocol() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
protocols = ["ftp"]
[outbounds.direct]
type = "direct"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        assert!(parse(config).is_err());
    }
}
