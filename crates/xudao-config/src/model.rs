use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use xudao_rules::Rule;

pub const DIRECT: &str = "DIRECT";
pub const REJECT: &str = "REJECT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("rule") {
            Some(Self::Rule)
        } else if value.eq_ignore_ascii_case("global") {
            Some(Self::Global)
        } else if value.eq_ignore_ascii_case("direct") {
            Some(Self::Direct)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("trace") {
            Some(Self::Trace)
        } else if value.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else if value.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if value.eq_ignore_ascii_case("warn") || value.eq_ignore_ascii_case("warning") {
            Some(Self::Warn)
        } else if value.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else {
            None
        }
    }

    pub fn as_filter(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundProtocols {
    pub socks: bool,
    pub http: bool,
}

impl InboundProtocols {
    pub const MIXED: Self = Self {
        socks: true,
        http: true,
    };
    pub const SOCKS: Self = Self {
        socks: true,
        http: false,
    };
    pub const HTTP: Self = Self {
        socks: false,
        http: true,
    };

    pub fn is_empty(self) -> bool {
        !self.socks && !self.http
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    pub name: String,
    pub listen: SocketAddr,
    pub protocols: InboundProtocols,
    pub transparent: bool,
    pub block_quic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiConfig {
    pub listen: SocketAddr,
    pub secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    Direct,
    Reject,
    Socks5(Socks5Outbound),
    Http(HttpOutbound),
    Shadowsocks(ShadowsocksOutbound),
    Trojan(TrojanOutbound),
    Vless(VlessOutbound),
    Hysteria2(Hysteria2Outbound),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Outbound {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOutbound {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksOutbound {
    pub server: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanOutbound {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessOutbound {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub tls: bool,
    pub sni: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2Outbound {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub obfs_password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    RedirHost,
    FakeIp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub enable: bool,
    pub listen: Option<SocketAddr>,
    pub mode: DnsMode,
    pub nameservers: Vec<String>,
    pub fallback: Vec<String>,
    pub fake_ip_range: Option<IpNet>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: None,
            mode: DnsMode::RedirHost,
            nameservers: Vec::new(),
            fallback: Vec::new(),
            fake_ip_range: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupKind {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("select") {
            Some(Self::Select)
        } else if value.eq_ignore_ascii_case("url-test") || value.eq_ignore_ascii_case("urltest") {
            Some(Self::UrlTest)
        } else if value.eq_ignore_ascii_case("fallback") {
            Some(Self::Fallback)
        } else if value.eq_ignore_ascii_case("load-balance") {
            Some(Self::LoadBalance)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
        }
    }

    pub fn clash_type(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGroup {
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<String>,
    /// Health check URL. Only used by url-test, fallback, and load-balance.
    pub url: Option<String>,
    /// Health check interval in seconds.
    pub interval_secs: Option<u64>,
    /// URL-test tolerance in milliseconds.
    pub tolerance_ms: Option<u64>,
}

impl ProxyGroup {
    pub fn new(name: impl Into<String>, kind: GroupKind, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind,
            members,
            url: None,
            interval_secs: None,
            tolerance_ms: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub log_level: LogLevel,
    pub api: Option<ApiConfig>,
    pub inbounds: Vec<Inbound>,
    pub outbounds: BTreeMap<String, Outbound>,
    pub groups: BTreeMap<String, ProxyGroup>,
    pub rules: Vec<Rule>,
    pub dns: DnsConfig,
    pub geoip_path: Option<PathBuf>,
    pub geosite_path: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        let mut config = Self {
            mode: Mode::Rule,
            log_level: LogLevel::Info,
            api: None,
            inbounds: Vec::new(),
            outbounds: BTreeMap::new(),
            groups: BTreeMap::new(),
            rules: Vec::new(),
            dns: DnsConfig::default(),
            geoip_path: None,
            geosite_path: None,
        };
        config.ensure_builtins();
        config
    }
}

impl Config {
    pub fn ensure_builtins(&mut self) {
        self.outbounds
            .entry(DIRECT.to_string())
            .or_insert(Outbound::Direct);
        self.outbounds
            .entry(REJECT.to_string())
            .or_insert(Outbound::Reject);
    }

    pub fn resolve_outbound(&self, name: &str) -> Option<&Outbound> {
        self.outbounds
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}
