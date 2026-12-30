use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use indexmap::IndexMap;

use ipnet::IpNet;
use xudao_common::http_transport::{Http2Options, HttpCamouflageOptions};
use xudao_common::vless::{VlessTlsProfile, VlessUdpMode};
use xudao_rules::{DomainMatcher, Network, Rule};

pub mod access;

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
    Vmess(VmessOutbound),
    Hysteria2(Hysteria2Outbound),
    Tuic(TuicOutbound),
    Ssh(crate::SshOutbound),
}

impl Outbound {
    pub(crate) fn skips_certificate_verification(&self) -> bool {
        match self {
            Self::Trojan(node) => node.skip_cert_verify,
            Self::Vless(node) => node.tls && node.skip_cert_verify,
            Self::Vmess(node) => node.tls && node.skip_cert_verify,
            Self::Hysteria2(node) => node.fingerprint.is_none() && node.skip_cert_verify,
            _ => false,
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WsOptions {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
}

impl WsOptions {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            host: None,
            headers: BTreeMap::new(),
        }
    }

    /// Validate user-provided WebSocket options before they reach a request.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.path.len() > 4096 {
            return Err("WebSocket path is longer than 4096 bytes".to_string());
        }
        if self.path.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
            return Err("WebSocket path contains whitespace or control characters".to_string());
        }
        if let Some(host) = &self.host {
            validate_header("Host", host)?;
        }
        if self.headers.len() > 32 {
            return Err("WebSocket has more than 32 headers".to_string());
        }
        for (name, value) in &self.headers {
            validate_header(name, value)?;
            if is_reserved_header(name) {
                return Err(format!(
                    "WebSocket header `{name}` is managed by the transport"
                ));
            }
        }
        Ok(())
    }
}

fn validate_header(name: &str, value: &str) -> std::result::Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err("WebSocket header name is empty or too long".to_string());
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }) {
        return Err(format!("WebSocket header name `{name}` is invalid"));
    }
    if value.len() > 8192 {
        return Err(format!(
            "WebSocket header `{name}` is longer than 8192 bytes"
        ));
    }
    if value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
    {
        return Err(format!(
            "WebSocket header `{name}` contains a control character"
        ));
    }
    Ok(())
}

fn is_reserved_header(name: &str) -> bool {
    [
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-accept",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    ]
    .iter()
    .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StreamTransport {
    #[default]
    Tcp,
    WebSocket(WsOptions),
    HttpCamouflage(HttpCamouflageOptions),
    Http2(Http2Options),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanOutbound {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub transport: StreamTransport,
    pub smux: Option<crate::SmuxConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessOutbound {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub tls: bool,
    pub tls_profile: VlessTlsProfile,
    pub udp: VlessUdpMode,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub transport: StreamTransport,
    pub smux: Option<crate::SmuxConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessOutbound {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub alter_id: u32,
    pub cipher: String,
    pub tls: bool,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub transport: StreamTransport,
    pub smux: Option<crate::SmuxConfig>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Hysteria2Outbound {
    pub server: String,
    pub port: u16,
    pub hopping: Option<crate::Hysteria2PortHopping>,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub fingerprint: Option<[u8; 32]>,
    pub obfs_password: Option<String>,
}

impl std::fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Outbound")
            .field("pinned", &self.fingerprint.is_some())
            .field("skip_cert_verify", &self.skip_cert_verify)
            .finish_non_exhaustive()
    }
}

impl Hysteria2Outbound {
    pub(crate) fn uses_server_port(&self, port: u16) -> bool {
        self.hopping
            .as_ref()
            .map_or(self.port == port, |hopping| hopping.contains(port))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TuicOutbound {
    pub server: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub password: String,
    pub sni: Option<String>,
}

impl std::fmt::Debug for TuicOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicOutbound")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    RedirHost,
    FakeIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FakeIpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
}

impl FakeIpFilterMode {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("blacklist") {
            Some(Self::Blacklist)
        } else if value.eq_ignore_ascii_case("whitelist") {
            Some(Self::Whitelist)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blacklist => "blacklist",
            Self::Whitelist => "whitelist",
        }
    }
}

/// Eviction policy for the DNS answer cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheAlgorithm {
    #[default]
    Lru,
    Arc,
}

impl CacheAlgorithm {
    /// Parse a mihomo `cache-algorithm` value. An empty value selects the
    /// default, matching mihomo's YAML decoding.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() || value.eq_ignore_ascii_case("lru") {
            Some(Self::Lru)
        } else if value.eq_ignore_ascii_case("arc") {
            Some(Self::Arc)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lru => "lru",
            Self::Arc => "arc",
        }
    }
}

/// A DNS upstream as written in mihomo configuration.
///
/// `url#proxy` selects the proxy used to reach the upstream; only the last
/// `#` separates the two so that URL fragments remain part of the URL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsServerSpec {
    pub value: String,
    pub proxy: Option<String>,
}

impl DnsServerSpec {
    pub fn parse(raw: &str) -> Self {
        match raw.rsplit_once('#') {
            Some((value, proxy)) => Self {
                value: value.trim().to_string(),
                proxy: (!proxy.trim().is_empty()).then(|| proxy.trim().to_string()),
            },
            None => Self {
                value: raw.trim().to_string(),
                proxy: None,
            },
        }
    }
}

/// Mihomo `dns.fallback-filter`: which primary answers are treated as polluted.
///
/// A polluted primary answer is replaced by the configured `fallback` answer.
/// `geoip` defaults to true with `geoip_code` `CN`, matching mihomo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackFilterConfig {
    /// Compare the primary answer with `geoip_code`; a different country is
    /// polluted. Ignored when the GeoIP database is unavailable.
    pub geoip: bool,
    /// ISO country code used by `geoip`, uppercased.
    pub geoip_code: String,
    /// GeoSite codes whose domains are answered by `fallback` only.
    pub geosite: Vec<String>,
    /// Address ranges that mark a primary answer as polluted.
    pub ipcidr: Vec<IpNet>,
    /// Exact, `+.suffix` and `*.suffix` domains answered by `fallback` only.
    pub domain: Vec<String>,
}

impl Default for FallbackFilterConfig {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".to_string(),
            geosite: Vec::new(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub enable: bool,
    /// Require proxied DNS for client and target lookups, not infrastructure bootstrap.
    pub strict: bool,
    pub listen: Option<SocketAddr>,
    pub mode: DnsMode,
    pub ipv6: bool,
    pub nameservers: Vec<DnsServerSpec>,
    pub fallback: Vec<DnsServerSpec>,
    /// Defer fallback until the ordinary response fails selection.
    pub fallback_lazy_query: bool,
    /// Mihomo `fallback-filter`. `None` keeps the ordinary fallback order.
    pub fallback_filter: Option<FallbackFilterConfig>,
    pub fake_ip_range: Option<IpNet>,
    /// An empty explicit IPv4 range disables A synthesis for IPv6-only pools.
    pub fake_ip_disable_v4: bool,
    pub fake_ip_range6: Option<IpNet>,
    /// Check for an assigned IPv6 unicast address when building a mihomo resolver.
    pub fake_ip_check_ipv6: bool,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    pub fake_ip_filter: Vec<String>,
    /// Static answers keyed by normalized hosts pattern. Entries are
    /// consulted only when `use_hosts` is true.
    pub hosts: IndexMap<String, Vec<IpAddr>>,
    /// Configured hosts patterns that redirect to a domain.
    pub host_aliases: IndexMap<String, String>,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    /// Route untagged regular upstreams by endpoint rather than query name.
    pub respect_rules: bool,
    pub default_nameservers: Vec<DnsServerSpec>,
    pub proxy_server_nameservers: Vec<DnsServerSpec>,
    pub nameserver_policy: IndexMap<String, Vec<DnsServerSpec>>,
    /// A matching mihomo policy owns the query even if all its servers fail.
    pub nameserver_policy_terminal: bool,
    pub direct_nameservers: Vec<DnsServerSpec>,
    pub direct_nameserver_follow_policy: bool,
    pub prefer_h3: Option<bool>,
    /// Eviction policy for the DNS answer cache.
    pub cache_algorithm: CacheAlgorithm,
    /// Maximum number of entries retained by the DNS answer cache.
    pub cache_max_size: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            strict: false,
            listen: None,
            mode: DnsMode::RedirHost,
            ipv6: false,
            nameservers: Vec::new(),
            fallback: Vec::new(),
            fallback_lazy_query: true,
            fallback_filter: None,
            fake_ip_range: None,
            fake_ip_disable_v4: false,
            fake_ip_range6: None,
            fake_ip_check_ipv6: false,
            fake_ip_filter_mode: FakeIpFilterMode::Blacklist,
            fake_ip_filter: Vec::new(),
            hosts: IndexMap::new(),
            host_aliases: IndexMap::new(),
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            default_nameservers: Vec::new(),
            proxy_server_nameservers: Vec::new(),
            nameserver_policy: IndexMap::new(),
            nameserver_policy_terminal: false,
            direct_nameservers: Vec::new(),
            direct_nameserver_follow_policy: false,
            prefer_h3: None,
            cache_algorithm: CacheAlgorithm::default(),
            cache_max_size: 8192,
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

/// Member selection policy for `load-balance` groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoadBalanceStrategy {
    /// Hash each flow onto a stable member and only that bucket changes when
    /// the membership does; the mihomo YAML default.
    ConsistentHashing,
    /// Advance one shared cursor per selected flow; the native default.
    #[default]
    RoundRobin,
    /// Pin a flow key to a member for a bounded, expiring window.
    StickySessions,
}

impl LoadBalanceStrategy {
    /// The reference names are case-sensitive, matching mihomo.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "consistent-hashing" => Some(Self::ConsistentHashing),
            "round-robin" => Some(Self::RoundRobin),
            "sticky-sessions" => Some(Self::StickySessions),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConsistentHashing => "consistent-hashing",
            Self::RoundRobin => "round-robin",
            Self::StickySessions => "sticky-sessions",
        }
    }

    pub fn hashes(self) -> bool {
        self != Self::RoundRobin
    }
}

/// Flow identity a hashing strategy pins on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoadBalanceHashKey {
    /// The destination site: the registrable domain, or the destination IP.
    #[default]
    Destination,
    /// The authenticated inbound user. A flow without an identity keeps the
    /// strategy's destination key instead of collapsing onto one member.
    InUser,
}

impl LoadBalanceHashKey {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "" => Some(Self::Destination),
            "in-user" => Some(Self::InUser),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Destination => "",
            Self::InUser => "in-user",
        }
    }
}

/// Resolve the `strategy` and `hash-key` options of a load-balance group.
///
/// `default_strategy` lets each frontend keep its own default: mihomo YAML
/// defaults to consistent hashing, while native TOML keeps round-robin.
pub(crate) fn load_balance_options(
    context: &str,
    strategy: Option<&str>,
    hash_key: Option<&str>,
    default_strategy: LoadBalanceStrategy,
) -> Result<(LoadBalanceStrategy, LoadBalanceHashKey), String> {
    let strategy = match strategy {
        // The reference accepts an explicit empty value as "unspecified".
        Some("") => default_strategy,
        Some(value) => LoadBalanceStrategy::parse(value)
            .ok_or_else(|| format!("{context} uses unsupported load-balance strategy `{value}`"))?,
        None => default_strategy,
    };
    let hash_key = match hash_key {
        Some(value) => LoadBalanceHashKey::parse(value)
            .ok_or_else(|| format!("{context} uses unsupported hash-key `{value}`"))?,
        None => LoadBalanceHashKey::Destination,
    };
    // Round-robin hashes nothing, so a hash-key here asks for stickiness the
    // strategy cannot provide. Reject it instead of ignoring the option.
    if !strategy.hashes() && hash_key != LoadBalanceHashKey::Destination {
        return Err(format!(
            "{context} round-robin load balancing does not hash, so `hash-key` is invalid"
        ));
    }
    Ok((strategy, hash_key))
}

/// Health checking as configured for a provider or a group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealthCheckConfig {
    pub enabled: bool,
    pub url: Option<String>,
    pub interval_secs: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub lazy: Option<bool>,
    pub expected_status: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGroup {
    pub name: String,
    pub kind: GroupKind,
    /// Programmatic transport restriction for application UDP. YAML and native
    /// parsing land in a separate stage; the default preserves existing routing.
    pub disable_udp: bool,
    pub members: Vec<String>,
    /// Health check URL. Only used by url-test, fallback, and load-balance.
    pub url: Option<String>,
    /// Health check interval in seconds.
    pub interval_secs: Option<u64>,
    /// URL-test tolerance in milliseconds.
    pub tolerance_ms: Option<u64>,
    /// Proxy providers referenced through `use:`.
    pub providers: Vec<String>,
    /// Include only provider-derived members matching this regex.
    pub filter: Option<String>,
    /// Exclude provider-derived members matching this regex.
    pub exclude_filter: Option<String>,
    /// Initially selected member recorded by the source format.
    pub default_selected: Option<String>,
    /// Member used when provider expansion produces an empty group.
    pub empty_fallback: Option<String>,
    /// Expected health check HTTP status.
    pub expected_status: Option<u16>,
    /// Consecutive failures before a member is considered dead.
    pub max_failed_times: Option<u32>,
    /// Health check timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Only run health checks lazily.
    pub lazy: Option<bool>,
    /// Dashboard icon URL.
    pub icon: Option<String>,
    /// Dashboard presentation flag. It never changes routing or membership.
    pub hidden: bool,
    /// Member selection policy. Only `load-balance` groups use it.
    pub strategy: LoadBalanceStrategy,
    /// Flow identity the hashing strategies pin on.
    pub hash_key: LoadBalanceHashKey,
}

impl ProxyGroup {
    pub fn new(name: impl Into<String>, kind: GroupKind, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind,
            disable_udp: false,
            members,
            url: None,
            interval_secs: None,
            tolerance_ms: None,
            providers: Vec::new(),
            filter: None,
            exclude_filter: None,
            default_selected: None,
            empty_fallback: None,
            expected_status: None,
            max_failed_times: None,
            timeout_ms: None,
            lazy: None,
            icon: None,
            hidden: false,
            strategy: LoadBalanceStrategy::RoundRobin,
            hash_key: LoadBalanceHashKey::Destination,
        }
    }

    /// Resolve the configured default against the members of this group.
    pub fn default_member(&self) -> Option<&String> {
        let selected = self.default_selected.as_deref()?;
        self.members
            .iter()
            .find(|member| member.eq_ignore_ascii_case(selected))
    }

    pub fn health_check(&self) -> HealthCheckConfig {
        HealthCheckConfig {
            enabled: self.url.is_some(),
            url: self.url.clone(),
            interval_secs: self.interval_secs,
            timeout_ms: self.timeout_ms,
            lazy: self.lazy,
            expected_status: self.expected_status,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProviderKind {
    Http,
    File,
    /// Payload declared in the configuration instead of a file or URL.
    Inline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProvider {
    pub kind: ProxyProviderKind,
    pub url: Option<String>,
    /// Local file path, or the cache path for HTTP providers.
    pub path: PathBuf,
    pub interval_secs: Option<u64>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub additional_prefix: Option<String>,
    pub additional_suffix: Option<String>,
    pub health_check: HealthCheckConfig,
    /// Outbound or group selected for HTTP downloads.
    pub proxy: Option<String>,
    /// Proxy names contributed by this provider after filtering and prefixing.
    pub nodes: Vec<String>,
}

/// Rule-provider metadata retained for the control API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProvider {
    pub kind: ProxyProviderKind,
    pub behavior: String,
    pub format: String,
    /// Number of rules expanded from this provider during loading.
    pub rule_count: usize,
}

/// Refresh metadata for a rule provider.
///
/// This is kept separate from [`RuleProvider`] so the control API never sees
/// provider URLs or request headers. The scheduled refresher consumes these
/// specs to download HTTP updates or watch the resolved local path for changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProviderCache {
    pub kind: ProxyProviderKind,
    pub url: Option<String>,
    /// Resolved local file path, or the cache path for HTTP providers.
    pub path: PathBuf,
    pub interval_secs: Option<u64>,
    pub headers: BTreeMap<String, Vec<String>>,
    /// Outbound or group selected for HTTP downloads.
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    pub device: Option<String>,
    pub stack: Option<String>,
    pub auto_route: Option<bool>,
    pub auto_redirect: Option<bool>,
    pub auto_detect_interface: Option<bool>,
    pub strict_route: Option<bool>,
    /// DNS hijack targets such as `any:53` or `tcp://any:53`.
    pub dns_hijack: Vec<String>,
    pub route_exclude_address: Vec<IpNet>,
    /// Destination CIDRs to capture; empty captures every eligible destination.
    pub route_address: Vec<IpNet>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<UidRange>,
    pub exclude_uid: Vec<UidRange>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub mtu: Option<u16>,
}

/// Inclusive UID range for TUN capture selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidRange {
    pub start: u32,
    pub end: u32,
}

impl UidRange {
    pub fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }
}

/// Parse `start:end` UID ranges; a single value is represented by equal bounds.
pub(crate) fn parse_uid_ranges(values: &[String]) -> Result<Vec<UidRange>, String> {
    values
        .iter()
        .map(|value| {
            let (start, end) = value
                .split_once(':')
                .ok_or_else(|| format!("expected `start:end`, got `{value}`"))?;
            let start: u32 = start
                .trim()
                .parse()
                .map_err(|_| format!("invalid start UID in `{value}`"))?;
            let end: u32 = end
                .trim()
                .parse()
                .map_err(|_| format!("invalid end UID in `{value}`"))?;
            if start > end {
                return Err(format!("UID range `{value}` starts after it ends"));
            }
            Ok(UidRange::new(start, end))
        })
        .collect()
}

pub(crate) fn parse_uid_values(values: &[u32]) -> Vec<UidRange> {
    values.iter().map(|uid| UidRange::new(*uid, *uid)).collect()
}

/// Parse a colon- or dash-separated unicast MAC address.
pub(crate) fn parse_mac_address(value: &str) -> Result<[u8; 6], String> {
    let mut address = [0u8; 6];
    let parts: Vec<&str> = value.split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(format!("expected six octets, got `{value}`"));
    }
    for (slot, part) in address.iter_mut().zip(parts) {
        if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!("invalid octet `{part}` in `{value}`"));
        }
        *slot = u8::from_str_radix(part, 16).map_err(|_| format!("invalid octet `{part}`"))?;
    }
    Ok(address)
}

pub(crate) fn parse_route_addresses(values: &[String]) -> Result<Vec<IpNet>, String> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpNet>()
                .map_err(|error| format!("invalid CIDR `{value}`: {error}"))
        })
        .collect()
}

impl TunConfig {
    /// Whether the wildcard selectors request capture for this DNS transport.
    pub fn hijacks_dns(&self, transport: Network) -> bool {
        self.dns_hijack
            .iter()
            .any(|entry| dns_hijack_entry(entry) == Some((transport, 53)))
    }
}

/// Parse a supported wildcard selector, retaining the port for validation.
pub(crate) fn dns_hijack_entry(entry: &str) -> Option<(Network, u16)> {
    let (network, target) = match entry.trim().split_once("://") {
        Some((scheme, target)) => (Network::parse(scheme)?, target),
        None => (Network::Udp, entry.trim()),
    };
    let (host, port) = target.rsplit_once(':')?;
    if !host.eq_ignore_ascii_case("any") {
        return None;
    }
    Some((network, port.parse().ok()?))
}

/// Default number of compiled fast-path rules.
///
/// This is a plan limit, not the size of the kernel map
/// ([`EBPF_MAX_RULES_HARD`]); see ADR 0010.
pub const EBPF_MAX_RULES_DEFAULT: u32 = 16_384;

/// Hard upper bound on the number of compiled fast-path rules.
pub const EBPF_MAX_RULES_HARD: u32 = 65_536;

/// eBPF fast-path settings (ADR 0010, ADR 0038).
///
/// Linux configuration defaults `enable` to true; attachment still requires an
/// explicit non-empty ingress list. Android and non-Linux targets default it to
/// false. All fields are topology: changing them requires a process restart.
/// Only the compiled rule maps reload in process. The runtime loader owns
/// kernel, BTF, capability, and interface existence checks; the config layer
/// validates only shape and conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfConfig {
    /// Eligible when true. Effective activation also needs an ingress interface,
    /// [`Self::local_tcp`], [`Self::udp_socket`], or [`Self::tcp_socket`].
    pub enable: bool,
    /// Ingress interfaces the classifier attaches to. Required for forwarded
    /// LAN activation; local-output admission does not need any interface.
    pub interfaces: Vec<String>,
    /// Admit literal-DIRECT IPv4/IPv6 locally generated TCP SYNs at the output
    /// hook (ADR 0039). Independent of the LAN ingress attachment.
    pub local_tcp: bool,
    /// Deliver captured local UDP to transparent sockets with `bpf_sk_assign`
    /// instead of forcing a TUN (ADR 0048). Needs no ingress interface and no
    /// eligible [`Self::local_tcp`] rule, but `tun.enable` stays the transparent
    /// capture switch. Linux only; disabled by default.
    pub udp_socket: bool,
    /// Deliver captured local TCP to transparent sockets with `bpf_sk_assign`
    /// instead of REDIRECT (ADR 0049). Needs no ingress interface and no
    /// eligible [`Self::local_tcp`] rule, but `tun.enable` stays the transparent
    /// capture switch. Linux only; disabled by default.
    pub tcp_socket: bool,
    /// Fail startup instead of falling back to TPROXY/TUN when eBPF is
    /// unavailable.
    pub require: bool,
    /// Maximum compiled rules accepted for the fast-path plan.
    pub max_rules: u32,
}

impl EbpfConfig {
    /// Default for an omitted `enable` key. Android and other targets stay
    /// opted out; only Linux distribution builds default to eligible.
    pub const DEFAULT_ENABLE: bool = cfg!(target_os = "linux");

    /// Whether the configuration requests the forwarded LAN attachment. This is
    /// only a request: the loader still validates capabilities and kernel state.
    pub fn attachment_requested(&self) -> bool {
        self.enable && !self.interfaces.is_empty()
    }

    /// Whether the configuration requests local-output TCP DIRECT admission.
    /// This is independent of [`Self::attachment_requested`] and needs no
    /// ingress interface.
    pub fn local_tcp_requested(&self) -> bool {
        self.enable && self.local_tcp
    }

    /// Whether the configuration requests socket-based local UDP delivery
    /// (ADR 0048). This is independent of [`Self::attachment_requested`] and
    /// [`Self::local_tcp_requested`] and needs no ingress interface.
    pub fn udp_socket_requested(&self) -> bool {
        self.enable && self.udp_socket
    }

    /// Whether the configuration requests socket-based local TCP delivery
    /// (ADR 0049). This is independent of [`Self::attachment_requested`],
    /// [`Self::local_tcp_requested`], and [`Self::udp_socket_requested`] and
    /// needs no ingress interface.
    pub fn tcp_socket_requested(&self) -> bool {
        self.enable && self.tcp_socket
    }

    /// Whether any eBPF consumer is requested. `attachment_requested` stays
    /// scoped to the forwarded LAN ingress attachment.
    pub fn any_attachment_requested(&self) -> bool {
        self.attachment_requested()
            || self.local_tcp_requested()
            || self.udp_socket_requested()
            || self.tcp_socket_requested()
    }
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enable: Self::DEFAULT_ENABLE,
            interfaces: Vec::new(),
            local_tcp: false,
            udp_socket: false,
            tcp_socket: false,
            require: false,
            max_rules: EBPF_MAX_RULES_DEFAULT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SnifferProtocol {
    Http,
    Tls,
    Quic,
    Dns,
}

impl SnifferProtocol {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("http") {
            Some(Self::Http)
        } else if value.eq_ignore_ascii_case("tls") {
            Some(Self::Tls)
        } else if value.eq_ignore_ascii_case("quic") {
            Some(Self::Quic)
        } else if value.eq_ignore_ascii_case("dns") {
            Some(Self::Dns)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::Dns => "dns",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// Inclusive lower bound.
    pub start: u16,
    /// Inclusive upper bound.
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Option<Self> {
        (start != 0 && end != 0 && start <= end).then_some(Self { start, end })
    }

    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        match value.split_once('-') {
            Some((start, end)) => {
                let start = start.trim().parse::<u16>().ok()?;
                let end = end.trim().parse::<u16>().ok()?;
                Self::new(start, end)
            }
            None => {
                let port = value.parse::<u16>().ok()?;
                Self::new(port, port)
            }
        }
    }

    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnifferConfig {
    pub enable: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    /// Sniffed protocols and the destination ports they apply to.
    pub protocols: BTreeMap<SnifferProtocol, Vec<PortRange>>,
    /// Explicit `override-destination` values that replace the global flag.
    pub protocol_overrides: BTreeMap<SnifferProtocol, bool>,
    /// Source addresses excluded from sniffing.
    pub skip_src_address: Vec<IpNet>,
    /// Original destination addresses excluded from sniffing.
    pub skip_dst_address: Vec<IpNet>,
    pub skip_domain: Vec<String>,
}

impl SnifferConfig {
    /// Whether the flow addresses exclude sniffing.
    ///
    /// Matching checks the address as given and, for an IPv4-mapped IPv6
    /// address, its IPv4 form so dual-stack captures cannot bypass a list.
    pub fn skips_address(&self, source: IpAddr, destination: Option<IpAddr>) -> bool {
        address_matches(&self.skip_src_address, source)
            || destination
                .is_some_and(|destination| address_matches(&self.skip_dst_address, destination))
    }

    /// Effective `override-destination` value for one protocol.
    pub fn override_destination_for(&self, protocol: SnifferProtocol) -> bool {
        self.protocol_overrides
            .get(&protocol)
            .copied()
            .unwrap_or(self.override_destination)
    }
}

fn address_matches(nets: &[IpNet], address: IpAddr) -> bool {
    if nets.iter().any(|net| net.contains(&address)) {
        return true;
    }
    if let IpAddr::V6(v6) = address
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return nets.iter().any(|net| net.contains(&IpAddr::V4(v4)));
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindProcessMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl FindProcessMode {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("strict") {
            Some(Self::Strict)
        } else if value.eq_ignore_ascii_case("always") {
            Some(Self::Always)
        } else if value.eq_ignore_ascii_case("off") {
            Some(Self::Off)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Always => "always",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExternalControllerCors {
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct ProfileInput {
    #[serde(alias = "store_selected", deserialize_with = "crate::present")]
    store_selected: Option<bool>,
    #[serde(alias = "store_fake_ip", deserialize_with = "crate::present")]
    store_fake_ip: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

impl ProfileInput {
    pub(crate) fn overlay(&mut self, other: Self) {
        self.store_selected = other.store_selected.or(self.store_selected);
        self.store_fake_ip = other.store_fake_ip.or(self.store_fake_ip);
        self.extra.extend(other.extra);
    }

    pub(crate) fn finish(self, warnings: &mut Vec<String>) -> ProfileConfig {
        crate::warn_extra(warnings, "profile", &self.extra);
        ProfileConfig {
            store_selected: self.store_selected.unwrap_or_default(),
            store_fake_ip: self.store_fake_ip.unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileConfig {
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

/// Native Linux routing policy for flows with missing or conflicting domain evidence.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub strict: bool,
    pub unknown_domain: Option<String>,
    pub ambiguous_domain: Option<String>,
    pub conflicting_metadata: Option<String>,
    /// Exact DNS names whose new application UDP/443 flows are rejected in
    /// ordinary Linux Rule mode. Empty by default; matching ignores ASCII case
    /// and one trailing root dot.
    pub block_udp_443_domains: Vec<String>,
}

/// Ranking strategy for eligible proxy leaves in an isolated Linux environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathObjective {
    #[default]
    LowestLatency,
    Availability,
    LowestCost,
}

/// Native `[policy.NAME]` for isolated Linux `--policy` launches only.
/// The 1–64 path references and up to 1024 keys per metadata map retain their
/// spelling and match routing names ignoring ASCII case. Group selection and
/// eligibility are fixed at launch.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathPolicy {
    pub allowed_paths: Vec<String>,
    pub objective: PathObjective,
    pub required_region: Option<String>,
    pub max_cost: Option<u32>,
    pub regions: BTreeMap<String, String>,
    pub costs: BTreeMap<String, u32>,
    pub allow_direct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub log_level: LogLevel,
    pub api: Option<ApiConfig>,
    pub inbounds: Vec<Inbound>,
    /// Canonical per-inbound access policy. Empty keeps legacy no-policy behavior.
    #[doc(hidden)]
    #[allow(private_interfaces)]
    pub inbound_access: BTreeMap<String, access::InboundAccessPolicy>,
    pub outbounds: BTreeMap<String, Outbound>,
    pub groups: BTreeMap<String, ProxyGroup>,
    /// Group names in declaration order for display, not routing. Empty if unspecified.
    pub group_order: Vec<String>,
    pub rules: Vec<Rule>,
    pub routing: RoutingConfig,
    /// Up to 64 isolated Linux policies keyed by original spelling, unique ignoring
    /// ASCII case. Policy, path and metadata names are limited to 4096 bytes each.
    pub policies: BTreeMap<String, PathPolicy>,
    /// Canonical outbound names with an effective explicit `udp = false`, for
    /// every load and provider refresh. Transport capability stays separate.
    #[doc(hidden)]
    pub isolated_udp_disabled: BTreeSet<String>,
    pub dns: DnsConfig,
    /// Compiled domain providers referenced by `rule-set:` DNS patterns.
    pub dns_rule_sets: BTreeMap<String, Arc<DomainMatcher>>,
    pub geoip_path: Option<PathBuf>,
    pub geosite_path: Option<PathBuf>,
    /// Proxy provider definitions after expansion, keyed by provider name.
    pub proxy_providers: BTreeMap<String, ProxyProvider>,
    /// Rule provider definitions retained for the control API.
    pub rule_providers: BTreeMap<String, RuleProvider>,
    /// HTTP rule-provider cache refresh metadata, keyed by provider name.
    pub rule_provider_caches: BTreeMap<String, RuleProviderCache>,
    pub tun: Option<TunConfig>,
    pub ebpf: EbpfConfig,
    pub sniffer: SnifferConfig,
    pub ipv6: bool,
    pub unified_delay: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    /// Allow QUIC stalls on a selected Hysteria2 leaf to fall back to TCP for new
    /// flows. Explicit routes and manual selections are never overridden (ADR 0074).
    pub adaptive_quic: bool,
    /// Opt-in xudao extension: route scheduled managed geo updates through the
    /// active mode's rules instead of the direct scheduled path. Default direct.
    pub geo_update_follow_mode: bool,
    /// TCP admission override (1..=65536) before platform-specific clamping.
    /// Linux applies descriptor clamping. Android accepts 1..=1024 and maps the
    /// value to the VpnService adapter's live-flow cap.
    pub max_tcp_connections: Option<usize>,
    pub find_process_mode: Option<FindProcessMode>,
    pub keep_alive_idle_secs: Option<u64>,
    pub keep_alive_interval_secs: Option<u64>,
    pub allow_lan: bool,
    pub bind_address: Option<String>,
    pub external_controller_cors: Option<ExternalControllerCors>,
    pub profile: ProfileConfig,
    pub geodata_mode: Option<bool>,
    pub geodata_loader: Option<String>,
    pub geo_auto_update: Option<bool>,
    pub geo_update_interval_hours: Option<u64>,
    pub geox_url: BTreeMap<String, String>,
    /// Explicit Linux outbound interface, independent of TUN auto-detection.
    /// A blank value clears an inherited pin. Android uses VpnService instead.
    pub interface_name: Option<String>,
    pub routing_mark: Option<u32>,
    /// Case-folded group names omitted from cold provider DNS routing.
    #[doc(hidden)]
    pub startup_pending_dns_groups: BTreeSet<String>,
    /// Original validated source used to replay provider updates without network I/O.
    #[doc(hidden)]
    pub provider_source: Option<std::sync::Arc<crate::ProviderConfigSource>>,
}

impl Default for Config {
    fn default() -> Self {
        let mut config = Self {
            mode: Mode::Rule,
            log_level: LogLevel::Info,
            api: None,
            inbounds: Vec::new(),
            inbound_access: BTreeMap::new(),
            outbounds: BTreeMap::new(),
            groups: BTreeMap::new(),
            group_order: Vec::new(),
            rules: Vec::new(),
            routing: RoutingConfig::default(),
            policies: BTreeMap::new(),
            isolated_udp_disabled: BTreeSet::new(),
            dns: DnsConfig::default(),
            dns_rule_sets: BTreeMap::new(),
            geoip_path: None,
            geosite_path: None,
            proxy_providers: BTreeMap::new(),
            rule_providers: BTreeMap::new(),
            rule_provider_caches: BTreeMap::new(),
            tun: None,
            ebpf: EbpfConfig::default(),
            sniffer: SnifferConfig::default(),
            ipv6: false,
            unified_delay: None,
            tcp_concurrent: None,
            adaptive_quic: false,
            geo_update_follow_mode: false,
            max_tcp_connections: None,
            find_process_mode: None,
            keep_alive_idle_secs: None,
            keep_alive_interval_secs: None,
            allow_lan: false,
            bind_address: None,
            external_controller_cors: None,
            profile: ProfileConfig::default(),
            geodata_mode: None,
            geodata_loader: None,
            geo_auto_update: None,
            geo_update_interval_hours: None,
            geox_url: BTreeMap::new(),
            interface_name: None,
            routing_mark: None,
            startup_pending_dns_groups: BTreeSet::new(),
            provider_source: None,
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

    pub fn resolve_policy(&self, name: &str) -> Option<&PathPolicy> {
        self.policies
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, policy)| policy)
    }

    pub fn resolve_outbound(&self, name: &str) -> Option<&Outbound> {
        self.outbounds
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}
