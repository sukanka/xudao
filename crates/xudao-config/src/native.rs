use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use ipnet::IpNet;
use serde::Deserialize;
use xudao_common::vless::VlessUdpMode;
use xudao_rules::{IntRanges, Network, Rule};

use crate::BuildResult;
use crate::dns_conf::{
    HostsValue, NATIVE_DNS_CACHE_DEFAULT, parse_fake_ip_filter_mode, parse_hosts, parse_servers,
    resolve_cache_size,
};
use crate::error::ConfigError;
use crate::hysteria2::{Hysteria2PortHopping, Hysteria2Scalar};
use crate::model::{
    ApiConfig, CacheAlgorithm, Config, DIRECT, DnsConfig, DnsMode, EBPF_MAX_RULES_DEFAULT,
    EbpfConfig, FindProcessMode, GroupKind, HttpOutbound, Hysteria2Outbound, Inbound,
    InboundProtocols, LoadBalanceHashKey, LoadBalanceStrategy, LogLevel, Mode, Outbound,
    PathPolicy, ProfileInput, ProxyGroup, REJECT, RoutingConfig, ShadowsocksOutbound,
    Socks5Outbound, StreamTransport, TrojanOutbound, TunConfig, VlessOutbound, VmessOutbound,
    WsOptions,
};
use crate::provider_files::ProviderFiles;
use crate::providers::{ProviderSet, RuleProviderInput, RuleSetOptions, resolve_dns_rule_sets};
use crate::smux::SmuxInput;
use crate::sniffer::{Frontend, SnifferInput, convert_sniffer};
#[cfg(feature = "ssh")]
use crate::ssh::{SshInput, invalid_ssh};
use crate::stream_transport::{
    GrpcTransportOptions, H2TransportOptions, HttpOptions, StringOrList,
};
use crate::vless;

fn decode<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, ConfigError> {
    toml::from_str(text).map_err(|mut error: toml::de::Error| {
        // Source excerpts can contain an outbound credential on the error line.
        error.set_input(None);
        ConfigError::Toml(error)
    })
}

pub(crate) fn include_error() -> ConfigError {
    ConfigError::Invalid(
        "only a version 1 TOML file can include one local .yaml or .yml file [config-include]"
            .into(),
    )
}

#[derive(Deserialize)]
struct Header {
    version: u32,
    include: Option<toml::Value>,
}

pub(crate) fn include_path(text: &str, outer: &Path) -> Result<Option<PathBuf>, ConfigError> {
    let header: Header = decode(text)?;
    let Some(include) = header.include else {
        return Ok(None);
    };
    let value = include.as_str().ok_or_else(include_error)?;
    let path = Path::new(value);
    if header.version != 1
        || value.contains([':', '*', '?', '[', ']', '{', '}'])
        || value.trim_start().starts_with("//")
        || value.ends_with('/')
        || value.chars().any(char::is_control)
        || crate::ConfigFormat::from_path(path) != Some(crate::ConfigFormat::MihomoYaml)
    {
        return Err(include_error());
    }
    Ok(Some(outer.parent().ok_or_else(include_error)?.join(path)))
}

#[derive(Default, Deserialize)]
pub(crate) struct NativeConfig {
    version: u32,
    include: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    pub(crate) general: NativeGeneral,
    #[serde(default)]
    pub(crate) profile: ProfileInput,
    #[serde(default)]
    pub(crate) api: Option<NativeApi>,
    #[serde(default)]
    pub(crate) inbounds: BTreeMap<String, NativeInbound>,
    #[serde(default)]
    pub(crate) outbounds: BTreeMap<String, toml::Table>,
    #[serde(default, rename = "proxy-groups")]
    pub(crate) proxy_groups: IndexMap<toml::Spanned<String>, NativeGroup>,
    #[serde(default)]
    pub(crate) rules: Option<Vec<NativeRule>>,
    #[serde(default, deserialize_with = "routing_table")]
    pub(crate) routing: Option<RoutingConfig>,
    #[serde(default, rename = "policy", deserialize_with = "policy_table")]
    pub(crate) policies: Option<BTreeMap<String, PathPolicy>>,
    #[serde(default)]
    pub(crate) dns: NativeDns,
    #[serde(default)]
    pub(crate) tun: Option<NativeTun>,
    #[serde(default)]
    pub(crate) ebpf: Option<NativeEbpf>,
    #[serde(default)]
    pub(crate) sniffer: Option<SnifferInput>,
    #[serde(default, rename = "rule-providers")]
    pub(crate) rule_providers: BTreeMap<String, NativeRuleProvider>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

impl NativeConfig {
    pub(crate) fn group_names(&self) -> impl Iterator<Item = &String> {
        // Without `toml/preserve_order`, keys arrive alphabetically. Sort only
        // the names for display, leaving the group validation order untouched.
        let mut names: Vec<_> = self.proxy_groups.keys().collect();
        names.sort_unstable_by_key(|name| name.span().start);
        names.into_iter().map(toml::Spanned::get_ref)
    }
}

fn routing_table<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RoutingConfig>, D::Error> {
    // Deriving Deserialize for a struct also accepts a positional array.
    let fields = toml::Table::deserialize(deserializer)?;
    RoutingConfig::deserialize(toml::Value::Table(fields))
        .map(Some)
        .map_err(serde::de::Error::custom)
}

fn policy_table<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, PathPolicy>>, D::Error> {
    // Serde also accepts positional structs and externally tagged enum tables.
    let entries = BTreeMap::<String, toml::Table>::deserialize(deserializer)?;
    let mut policies = BTreeMap::new();
    for (name, fields) in entries {
        if fields.get("objective").is_some_and(|value| !value.is_str()) {
            return Err(serde::de::Error::custom(
                "policy objective must be a string",
            ));
        }
        let policy = PathPolicy::deserialize(toml::Value::Table(fields))
            .map_err(serde::de::Error::custom)?;
        policies.insert(name, policy);
    }
    Ok(Some(policies))
}

const MAX_POLICIES: usize = 64;
const MAX_ALLOWED_PATHS: usize = 64;
// A single allowed group may expand to many individually labelled leaves.
const MAX_POLICY_LABELS: usize = 1024;
const MAX_POLICY_NAME_BYTES: usize = 4096;

fn validate_policy_names<'a>(
    field: &str,
    names: impl ExactSizeIterator<Item = &'a String>,
    limit: usize,
) -> Result<(), ConfigError> {
    if names.len() > limit {
        return Err(ConfigError::Invalid(format!(
            "{field} allows at most {limit} entries [policy-limit]"
        )));
    }
    let mut seen = BTreeSet::new();
    for name in names {
        if name.trim().is_empty() || name.len() > MAX_POLICY_NAME_BYTES {
            return Err(ConfigError::Invalid(format!(
                "{field} names must be nonblank and at most {MAX_POLICY_NAME_BYTES} bytes [policy-name]"
            )));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(ConfigError::Invalid(format!(
                "{field} names must be unique ignoring ASCII case [policy-name]"
            )));
        }
    }
    Ok(())
}

fn validate_policies(policies: &BTreeMap<String, PathPolicy>) -> Result<(), ConfigError> {
    validate_policy_names("policy", policies.keys(), MAX_POLICIES)?;
    for policy in policies.values() {
        if policy.allow_direct {
            return Err(ConfigError::Invalid(
                "policy allow_direct must be false [policy-direct]".into(),
            ));
        }
        if policy.allowed_paths.is_empty() {
            return Err(ConfigError::Invalid(
                "policy allowed_paths must not be empty [policy-path]".into(),
            ));
        }
        validate_policy_names(
            "allowed_paths",
            policy.allowed_paths.iter(),
            MAX_ALLOWED_PATHS,
        )?;
        validate_policy_names("regions", policy.regions.keys(), MAX_POLICY_LABELS)?;
        validate_policy_names("costs", policy.costs.keys(), MAX_POLICY_LABELS)?;
        for region in policy.required_region.iter().chain(policy.regions.values()) {
            if region.len() != 2 || !region.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err(ConfigError::Invalid(
                    "policy required_region and regions must use two ASCII letters [policy-region]"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct NativeGeneral {
    pub(crate) mode: Option<String>,
    #[serde(alias = "log-level")]
    pub(crate) log_level: Option<String>,
    #[serde(alias = "max-tcp-connections")]
    pub(crate) max_tcp_connections: Option<usize>,
    #[serde(alias = "find-process-mode")]
    pub(crate) find_process_mode: Option<String>,
    #[serde(alias = "interface-name")]
    pub(crate) interface_name: Option<String>,
    #[serde(alias = "adaptive-quic")]
    pub(crate) adaptive_quic: Option<bool>,
    #[serde(alias = "geo-update-follow-mode")]
    pub(crate) geo_update_follow_mode: Option<bool>,
    pub(crate) geoip_path: Option<PathBuf>,
    pub(crate) geosite_path: Option<PathBuf>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct NativeApi {
    pub(crate) listen: Option<String>,
    pub(crate) secret: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct NativeTun {
    pub(crate) enable: Option<bool>,
    pub(crate) device: Option<String>,
    pub(crate) stack: Option<String>,
    pub(crate) auto_route: Option<bool>,
    pub(crate) auto_redirect: Option<bool>,
    pub(crate) auto_detect_interface: Option<bool>,
    pub(crate) strict_route: Option<bool>,
    pub(crate) dns_hijack: Option<Vec<String>>,
    pub(crate) route_exclude_address: Option<Vec<String>>,
    pub(crate) route_address: Option<Vec<String>>,
    pub(crate) include_interface: Option<Vec<String>>,
    pub(crate) exclude_interface: Option<Vec<String>>,
    pub(crate) include_uid: Option<Vec<u32>>,
    pub(crate) include_uid_range: Option<Vec<String>>,
    pub(crate) exclude_uid: Option<Vec<u32>>,
    pub(crate) exclude_uid_range: Option<Vec<String>>,
    pub(crate) include_mac_address: Option<Vec<String>>,
    pub(crate) exclude_mac_address: Option<Vec<String>>,
    pub(crate) mtu: Option<u16>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct NativeEbpf {
    pub(crate) enable: Option<bool>,
    pub(crate) interfaces: Option<Vec<String>>,
    #[serde(alias = "local-tcp")]
    pub(crate) local_tcp: Option<bool>,
    #[serde(alias = "udp-socket")]
    pub(crate) udp_socket: Option<bool>,
    #[serde(alias = "tcp-socket")]
    pub(crate) tcp_socket: Option<bool>,
    pub(crate) require: Option<bool>,
    pub(crate) max_rules: Option<u32>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct NativeInbound {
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
struct NativeWsOptions {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct NativeOutbound {
    smux: Option<SmuxInput>,
    #[serde(flatten)]
    kind: NativeOutboundKind,
}

#[derive(Debug, Deserialize)]
struct NativeStreamTransport {
    ws: Option<NativeWsOptions>,
    http: Option<HttpOptions>,
    h2: Option<H2TransportOptions>,
    grpc: Option<GrpcTransportOptions>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum NativeOutboundKind {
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
        #[serde(default, alias = "server_name")]
        sni: Option<String>,
        #[serde(default, alias = "allow_insecure")]
        skip_cert_verify: bool,
        #[serde(flatten)]
        transport: NativeStreamTransport,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        tls: bool,
        #[serde(
            default,
            alias = "server_name",
            alias = "server-name",
            alias = "servername"
        )]
        sni: Option<String>,
        #[serde(
            default,
            alias = "allow_insecure",
            alias = "allow-insecure",
            alias = "skip-cert-verify"
        )]
        skip_cert_verify: bool,
        #[serde(default, alias = "client-fingerprint")]
        client_fingerprint: Option<String>,
        #[serde(default)]
        udp: Option<bool>,
        #[serde(default, alias = "packet-encoding")]
        packet_encoding: Option<String>,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default, alias = "reality_opts", alias = "reality-opts")]
        reality: Option<toml::Value>,
        #[serde(flatten)]
        transport: NativeStreamTransport,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default, alias = "alterId")]
        alter_id: Option<u32>,
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default, alias = "server_name")]
        sni: Option<String>,
        #[serde(default, alias = "allow_insecure")]
        skip_cert_verify: bool,
        #[serde(flatten)]
        transport: NativeStreamTransport,
    },
    Ssh {
        #[cfg(feature = "ssh")]
        #[serde(flatten)]
        options: toml::Table,
    },
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        server: String,
        #[serde(default)]
        fingerprint: Option<toml::Value>,
        #[serde(default, alias = "name-cert-verify")]
        name_cert_verify: Option<toml::Value>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        ports: Option<Hysteria2Scalar>,
        #[serde(default)]
        mport: Option<Hysteria2Scalar>,
        #[serde(default, alias = "hop-interval")]
        hop_interval: Option<Hysteria2Scalar>,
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
pub(crate) struct NativeGroup {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    proxies: Vec<String>,
    #[serde(default, rename = "default-selected", alias = "default_selected")]
    default_selected: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<IntervalValue>,
    #[serde(default)]
    tolerance: Option<u64>,
    #[serde(default, rename = "max-failed-times", alias = "max_failed_times")]
    max_failed_times: Option<u32>,
    #[serde(default)]
    hidden: bool,
    #[serde(default, rename = "disable-udp", alias = "disable_udp")]
    disable_udp: bool,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default, rename = "hash-key", alias = "hash_key")]
    hash_key: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IntervalValue {
    Seconds(u64),
    Text(String),
}

#[derive(Debug, Deserialize)]
pub(crate) struct NativeRuleProvider {
    #[serde(rename = "type")]
    kind: String,
    behavior: String,
    path: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<IntervalValue>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    header: BTreeMap<String, StringOrList>,
    #[serde(default)]
    proxy: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

/// A single integer or a bounded range string (`80`, `"8000-9000/443"`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum NativeRange {
    Integer(u64),
    Text(String),
}

impl NativeRange {
    fn as_text(&self) -> String {
        match self {
            Self::Integer(value) => value.to_string(),
            Self::Text(value) => value.clone(),
        }
    }
}

fn port_ranges(value: &NativeRange, field: &str) -> Result<IntRanges<u16>, ConfigError> {
    IntRanges::ports(&value.as_text())
        .map_err(|error| ConfigError::Invalid(format!("invalid {field}: {error}")))
}

fn uid_ranges(value: &NativeRange) -> Result<IntRanges<u32>, ConfigError> {
    IntRanges::uids(&value.as_text())
        .map_err(|error| ConfigError::Invalid(format!("invalid UID: {error}")))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub(crate) enum NativeRule {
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
    DomainRegex {
        value: String,
        target: String,
    },
    #[serde(alias = "ip-cidr6")]
    IpCidr {
        value: String,
        target: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    #[serde(alias = "src-ip-cidr6")]
    SrcIpCidr {
        value: String,
        target: String,
    },
    IpAsn {
        value: u32,
        target: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    SrcIpAsn {
        value: u32,
        target: String,
    },
    IpSuffix {
        value: String,
        target: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    SrcIpSuffix {
        value: String,
        target: String,
    },
    InType {
        value: String,
        target: String,
    },
    InUser {
        value: String,
        target: String,
    },
    Dscp {
        value: NativeRange,
        target: String,
    },
    #[serde(alias = "mac", alias = "mac-address", alias = "src-mac-address")]
    SrcMac {
        value: String,
        target: String,
    },
    DstPort {
        value: NativeRange,
        target: String,
    },
    SrcPort {
        value: NativeRange,
        target: String,
    },
    InPort {
        value: NativeRange,
        target: String,
    },
    InName {
        value: String,
        target: String,
    },
    Network {
        value: String,
        target: String,
    },
    ProcessName {
        value: String,
        target: String,
    },
    ProcessPath {
        value: String,
        target: String,
    },
    ProcessNameWildcard {
        value: String,
        target: String,
    },
    ProcessPathWildcard {
        value: String,
        target: String,
    },
    ProcessNameRegex {
        value: String,
        target: String,
    },
    ProcessPathRegex {
        value: String,
        target: String,
    },
    Uid {
        value: NativeRange,
        target: String,
    },
    RuleSet {
        provider: String,
        target: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    And {
        rules: Vec<NativeCondition>,
        target: String,
    },
    Or {
        rules: Vec<NativeCondition>,
        target: String,
    },
    Not {
        rules: Vec<NativeCondition>,
        target: String,
    },
    #[serde(rename = "geoip")]
    GeoIp {
        value: String,
        target: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    #[serde(rename = "src-geoip")]
    SrcGeoIp {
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

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub(crate) enum NativeCondition {
    Domain {
        value: String,
    },
    DomainSuffix {
        value: String,
    },
    DomainKeyword {
        value: String,
    },
    DomainRegex {
        value: String,
    },
    #[serde(alias = "ip-cidr6")]
    IpCidr {
        value: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    #[serde(alias = "src-ip-cidr6")]
    SrcIpCidr {
        value: String,
    },
    IpAsn {
        value: u32,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    SrcIpAsn {
        value: u32,
    },
    IpSuffix {
        value: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    SrcIpSuffix {
        value: String,
    },
    InType {
        value: String,
    },
    InUser {
        value: String,
    },
    Dscp {
        value: NativeRange,
    },
    #[serde(alias = "mac", alias = "mac-address", alias = "src-mac-address")]
    SrcMac {
        value: String,
    },
    DstPort {
        value: NativeRange,
    },
    SrcPort {
        value: NativeRange,
    },
    InPort {
        value: NativeRange,
    },
    InName {
        value: String,
    },
    Network {
        value: String,
    },
    ProcessName {
        value: String,
    },
    ProcessPath {
        value: String,
    },
    ProcessNameWildcard {
        value: String,
    },
    ProcessPathWildcard {
        value: String,
    },
    ProcessNameRegex {
        value: String,
    },
    ProcessPathRegex {
        value: String,
    },
    Uid {
        value: NativeRange,
    },
    #[serde(rename = "geoip")]
    GeoIp {
        value: String,
        #[serde(default)]
        src: bool,
        #[serde(default, alias = "no-resolve")]
        no_resolve: bool,
    },
    #[serde(rename = "src-geoip")]
    SrcGeoIp {
        value: String,
    },
    #[serde(rename = "geosite")]
    GeoSite {
        value: String,
    },
    And {
        rules: Vec<NativeCondition>,
    },
    Or {
        rules: Vec<NativeCondition>,
    },
    Not {
        rules: Vec<NativeCondition>,
    },
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct NativeDns {
    pub(crate) enable: Option<bool>,
    pub(crate) strict: Option<bool>,
    #[serde(alias = "respect-rules")]
    pub(crate) respect_rules: Option<bool>,
    pub(crate) listen: Option<String>,
    pub(crate) mode: Option<String>,
    pub(crate) ipv6: Option<bool>,
    pub(crate) nameservers: Option<Vec<String>>,
    pub(crate) fallback: Option<Vec<String>>,
    #[serde(alias = "fallback-lazy-query")]
    pub(crate) fallback_lazy_query: Option<bool>,
    #[serde(alias = "fallback-filter")]
    pub(crate) fallback_filter: Option<crate::mihomo::MihomoFallbackFilter>,
    #[serde(
        alias = "default-nameservers",
        alias = "default-nameserver",
        alias = "default_nameserver"
    )]
    pub(crate) default_nameservers: Option<Vec<String>>,
    #[serde(
        alias = "proxy-server-nameservers",
        alias = "proxy-server-nameserver",
        alias = "proxy_server_nameserver"
    )]
    pub(crate) proxy_server_nameservers: Option<Vec<String>>,
    #[serde(
        alias = "direct-nameservers",
        alias = "direct-nameserver",
        alias = "direct_nameserver"
    )]
    pub(crate) direct_nameservers: Option<Vec<String>>,
    #[serde(alias = "fake-ip-range")]
    pub(crate) fake_ip_range: Option<String>,
    #[serde(alias = "fake-ip-range6")]
    pub(crate) fake_ip_range6: Option<String>,
    #[serde(alias = "fake-ip-filter")]
    pub(crate) fake_ip_filter: Option<Vec<String>>,
    #[serde(alias = "fake-ip-filter-mode")]
    pub(crate) fake_ip_filter_mode: Option<String>,
    #[serde(alias = "use-hosts")]
    pub(crate) use_hosts: Option<bool>,
    #[serde(alias = "use-system-hosts")]
    pub(crate) use_system_hosts: Option<bool>,
    #[serde(alias = "cache-algorithm")]
    pub(crate) cache_algorithm: Option<String>,
    #[serde(
        default,
        alias = "cache-max-size",
        alias = "cache_size",
        alias = "cache-size"
    )]
    pub(crate) cache_max_size: Option<i64>,
    #[serde(alias = "prefer-h3")]
    pub(crate) prefer_h3: Option<bool>,
    #[serde(default)]
    pub(crate) hosts: BTreeMap<String, HostsValue>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

impl NativeDns {
    pub(crate) fn has_values(&self) -> bool {
        self.enable.is_some()
            || self.strict.is_some()
            || self.respect_rules.is_some()
            || self.listen.is_some()
            || self.mode.is_some()
            || self.ipv6.is_some()
            || self.nameservers.is_some()
            || self.fallback.is_some()
            || self.fallback_lazy_query.is_some()
            || self.fallback_filter.is_some()
            || self.default_nameservers.is_some()
            || self.proxy_server_nameservers.is_some()
            || self.direct_nameservers.is_some()
            || self.fake_ip_range.is_some()
            || self.fake_ip_range6.is_some()
            || self.fake_ip_filter.is_some()
            || self.fake_ip_filter_mode.is_some()
            || self.use_hosts.is_some()
            || self.use_system_hosts.is_some()
            || self.cache_algorithm.is_some()
            || self.cache_max_size.is_some()
            || self.prefer_h3.is_some()
            || !self.hosts.is_empty()
    }
}

#[cfg(test)]
fn parse(text: &str) -> Result<BuildResult, ConfigError> {
    parse_at(text, None)
}

#[cfg(test)]
pub(crate) fn parse_at(text: &str, base: Option<&Path>) -> Result<BuildResult, ConfigError> {
    parse_with_files(text, base, &mut ProviderFiles::load(None))
}

pub(crate) fn parse_input(
    text: &str,
    included: bool,
    files: &ProviderFiles<'_>,
    warnings: &mut Vec<String>,
) -> Result<NativeConfig, ConfigError> {
    let raw: NativeConfig = decode(text)?;
    if raw.include.is_some() != included {
        return Err(include_error());
    }
    if raw.routing.is_some() && (!cfg!(target_os = "linux") || files.embedded()) {
        return Err(ConfigError::Unsupported(
            "[routing] is only supported on Linux outside VPN profiles [routing-unsupported]"
                .into(),
        ));
    }
    if let Some(policies) = &raw.policies {
        if !cfg!(target_os = "linux") || files.embedded() {
            return Err(ConfigError::Unsupported(
                "[policy] is only supported on Linux outside VPN profiles [policy-unsupported]"
                    .into(),
            ));
        }
        validate_policies(policies)?;
    }
    // Native TOML implements rule providers. Its extension map can also contain
    // an imported mihomo proxy-provider section that Linux reports as unknown.
    if let Some(providers) = raw
        .extra
        .get("proxy-providers")
        .and_then(toml::Value::as_table)
    {
        for provider in providers.values() {
            files.check_definition(
                provider
                    .get("type")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(""),
                provider.get("url").is_some(),
            )?;
        }
        if files.embedded() && !providers.is_empty() {
            return Err(ConfigError::Unsupported(
                "proxy providers require the mihomo frontend".into(),
            ));
        }
    }
    if files.embedded()
        && raw.tun.as_ref().is_some_and(|tun| {
            tun.route_exclude_address
                .as_ref()
                .is_some_and(|routes| !routes.is_empty())
                || tun
                    .route_address
                    .as_ref()
                    .is_some_and(|routes| !routes.is_empty())
                || tun
                    .include_interface
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .exclude_interface
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .include_uid
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .include_uid_range
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .exclude_uid
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .exclude_uid_range
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .include_mac_address
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun
                    .exclude_mac_address
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
                || tun.extra.iter().any(|(key, value)| {
                    crate::load::vpn_route_key(key) && !value.as_array().is_some_and(Vec::is_empty)
                })
        })
    {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support configured TUN routes".into(),
        ));
    }
    if files.embedded()
        && ["routing_mark", "routing-mark"]
            .iter()
            .any(|key| raw.general.extra.contains_key(*key) || raw.extra.contains_key(*key))
    {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support routing marks".into(),
        ));
    }
    if raw.version != 1 {
        return Err(ConfigError::Unsupported(format!(
            "config version {} is not supported; expected 1",
            raw.version
        )));
    }

    for key in raw.extra.keys() {
        warnings.push(format!("unknown top-level config key `{key}`"));
    }
    // A misspelled DNS protection setting must not go unnoticed, even without an include.
    crate::warn_extra(warnings, "dns", &raw.dns.extra);
    // Unknown keys never carry values, so standalone and overlay report them alike.
    // In an overlay, typos would silently keep the included YAML value (ADR 0047).
    crate::warn_extra(warnings, "general", &raw.general.extra);
    if let Some(api) = raw.api.as_ref() {
        crate::warn_extra(warnings, "api", &api.extra);
    }

    Ok(raw)
}

pub(crate) fn convert_inbounds(
    entries: BTreeMap<String, NativeInbound>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Inbound>, ConfigError> {
    let mut inbounds = Vec::with_capacity(entries.len());
    for (name, inbound) in entries {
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

    Ok(inbounds)
}

pub(crate) fn convert_outbounds(
    entries: BTreeMap<String, toml::Table>,
    base: Option<&Path>,
    files: &mut ProviderFiles<'_>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, Outbound>, ConfigError> {
    let mut outbounds = BTreeMap::new();
    for (name, outbound) in entries {
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "outbound name `{name}` is reserved"
            )));
        }
        let key_file_base = if files.embedded() { None } else { base };
        let udp = outbound.get("udp").and_then(toml::Value::as_bool);
        let outbound = convert_outbound(outbound, &name, key_file_base, warnings)?;
        files.record_outbound_udp(&name, udp);
        if outbound.skips_certificate_verification() {
            warnings.push(format!(
                "outbound `{name}` enables skip_cert_verify and disables TLS certificate verification"
            ));
        }
        outbounds.insert(name, outbound);
    }
    Ok(outbounds)
}

pub(crate) fn convert_groups(
    entries: IndexMap<toml::Spanned<String>, NativeGroup>,
    ignored_group_defaults: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, ProxyGroup>, ConfigError> {
    let mut groups = BTreeMap::new();
    for (name, group) in entries {
        let name = name.into_inner();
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
        let context = format!("proxy group `{name}`");
        let (strategy, hash_key) = if kind == GroupKind::LoadBalance {
            // Native TOML keeps round-robin unless the strategy is explicit.
            crate::model::load_balance_options(
                &context,
                group.strategy.as_deref(),
                group.hash_key.as_deref(),
                LoadBalanceStrategy::RoundRobin,
            )
            .map_err(ConfigError::Unsupported)?
        } else {
            if group.strategy.is_some() {
                warnings.push(format!(
                    "proxy group `{name}` strategy only applies to load-balance groups; ignored"
                ));
            }
            if group.hash_key.is_some() {
                warnings.push(format!(
                    "proxy group `{name}` hash-key only applies to load-balance groups; ignored"
                ));
            }
            (
                LoadBalanceStrategy::RoundRobin,
                LoadBalanceHashKey::Destination,
            )
        };
        if group.proxies.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` has no members"
            )));
        }
        let interval_secs = group
            .interval
            .as_ref()
            .map(|value| parse_interval(value, &format!("proxy-groups.{name}.interval")))
            .transpose()?;
        let tolerance_ms = group.tolerance;
        if interval_secs == Some(0) {
            return Err(ConfigError::Invalid(format!(
                "proxy-groups.{name}.interval must be greater than zero"
            )));
        }
        let mut parsed_group = ProxyGroup::new(name.clone(), kind, group.proxies);
        if kind == GroupKind::Select {
            parsed_group.default_selected = group.default_selected;
            if parsed_group.default_selected.is_some() && parsed_group.default_member().is_none() {
                // A saved choice can still resolve this selector at isolated launch.
                ignored_group_defaults.insert(name.clone());
                parsed_group.default_selected = None;
                warnings.push(format!(
                    "proxy group `{name}` default-selected is not a member and was ignored"
                ));
            }
        } else if group.default_selected.is_some() {
            warnings.push(format!(
                "proxy group `{name}` default-selected only applies to select groups"
            ));
        }
        parsed_group.url = group.url;
        parsed_group.interval_secs = interval_secs;
        parsed_group.tolerance_ms = tolerance_ms;
        parsed_group.max_failed_times = group.max_failed_times;
        parsed_group.hidden = group.hidden;
        parsed_group.disable_udp = group.disable_udp;
        parsed_group.strategy = strategy;
        parsed_group.hash_key = hash_key;
        groups.insert(name, parsed_group);
    }

    Ok(groups)
}

pub(crate) fn convert_rule_providers(
    entries: BTreeMap<String, NativeRuleProvider>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, RuleProviderInput>, ConfigError> {
    let mut providers = BTreeMap::new();
    for (name, provider) in entries {
        for key in provider.extra.keys() {
            warnings.push(format!("unknown key `{key}` in rule-providers.{name}"));
        }
        validate_nonempty(&provider.path, "rule provider path")?;
        let interval = provider
            .interval
            .as_ref()
            .map(|value| parse_interval(value, &format!("rule-providers.{name}.interval")))
            .transpose()?;
        providers.insert(
            name,
            RuleProviderInput {
                kind: provider.kind,
                behavior: provider.behavior,
                path: Some(provider.path),
                url: provider.url,
                interval,
                format: provider.format,
                header: provider.header,
                proxy: provider.proxy,
                payload: None,
                extra: BTreeMap::new(),
            },
        );
    }
    Ok(providers)
}

pub(crate) fn convert_rules(
    entries: Vec<NativeRule>,
    providers: &mut ProviderSet,
    files: &ProviderFiles<'_>,
) -> Result<Vec<Rule>, ConfigError> {
    let mut rules = Vec::with_capacity(entries.len());
    for rule in entries {
        match rule {
            NativeRule::RuleSet {
                provider,
                target,
                no_resolve,
                src,
            } => {
                validate_nonempty(&provider, "rule-set provider")?;
                validate_nonempty(&target, "rule target")?;
                let options = RuleSetOptions { src, no_resolve };
                let expanded = providers.expand_with_options(files, &provider, &target, options)?;
                files.inputs.borrow_mut().record_guarded_use(
                    &provider,
                    &target,
                    rules.len(),
                    expanded.len(),
                    options,
                    None,
                );
                rules.extend(expanded);
            }
            other => rules.push(convert_rule(other)?),
        }
    }

    Ok(rules)
}

pub(crate) fn parse_with_files(
    text: &str,
    base: Option<&Path>,
    files: &mut ProviderFiles<'_>,
) -> Result<BuildResult, ConfigError> {
    let mut warnings = Vec::new();
    let raw = parse_input(text, false, files, &mut warnings)?;
    let group_order = raw.group_names().cloned().collect();
    crate::load::validate_max_tcp_connections(raw.general.max_tcp_connections)?;
    let interface_name =
        crate::load::outbound_interface_name(raw.general.interface_name, files.embedded())?;
    for provider in raw.rule_providers.values() {
        files.check_definition(&provider.kind, provider.url.is_some())?;
    }
    let profile = raw.profile.finish(&mut warnings);
    files.load_selections(profile.store_selected, &mut warnings);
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
    let find_process_mode = raw
        .general
        .find_process_mode
        .as_deref()
        .map(parse_find_process_mode)
        .transpose()?;

    let api = raw
        .api
        .map(|api| {
            Ok::<_, ConfigError>(ApiConfig {
                listen: parse_socket_addr(
                    api.listen
                        .as_deref()
                        .ok_or_else(|| ConfigError::Invalid("api.listen is required".into()))?,
                    "api.listen",
                )?,
                secret: api.secret.filter(|value| !value.is_empty()),
            })
        })
        .transpose()?;

    let inbounds = convert_inbounds(raw.inbounds, &mut warnings)?;
    let tun = convert_tun(raw.tun, &mut warnings)?;

    let outbounds = convert_outbounds(raw.outbounds, base, files, &mut warnings)?;
    // Routed seeds need group membership and DNS policy before provider I/O.
    let groups = convert_groups(
        raw.proxy_groups,
        &mut files.ignored_group_defaults,
        &mut warnings,
    )?;
    let mut dns = convert_dns(raw.dns, &mut warnings)?;
    dns.validate_strict()?;
    files.set_download_policy(
        tun.as_ref().is_some_and(|tun| tun.enable)
            || inbounds.iter().any(|inbound| inbound.transparent),
        dns.strict,
    );
    if files.needs_routed_bootstrap_config()
        && raw
            .rule_providers
            .values()
            .any(|provider| provider.proxy.is_some() || (dns.strict && provider.url.is_some()))
    {
        let startup_groups = groups
            .iter()
            .filter_map(|(name, group)| {
                let projected = crate::provider_routes::bootstrap_select_group(
                    name,
                    group.kind,
                    &group.members,
                    group.default_selected.as_deref(),
                    false,
                    None,
                    files.selections.as_ref(),
                )?;
                Some((name.clone(), projected))
            })
            .collect();
        files.set_bootstrap_config(
            Config {
                inbounds: inbounds.clone(),
                outbounds: outbounds.clone(),
                groups: startup_groups,
                dns: dns.clone(),
                tun: tun.clone(),
                geosite_path: raw.general.geosite_path.clone(),
                ..Config::default()
            },
            base,
        );
    }

    let entries = convert_rule_providers(raw.rule_providers, &mut warnings)?;
    let mut providers = ProviderSet::load(entries, base, files, &mut warnings)?;
    let rules = convert_rules(raw.rules.unwrap_or_default(), &mut providers, files)?;
    let dns_rule_sets = resolve_dns_rule_sets(&mut dns, &mut providers, files, &mut warnings)?;

    providers.validate_unused(files)?;
    let rule_providers = providers.metadata();
    let rule_provider_caches = providers.refresh_specs();
    let default_ebpf_enable = !files.embedded() && EbpfConfig::DEFAULT_ENABLE;
    let ebpf = convert_ebpf(raw.ebpf, default_ebpf_enable, &mut warnings);
    let mut config = Config {
        mode,
        log_level,
        api,
        inbounds,
        outbounds,
        groups,
        group_order,
        rules,
        routing: raw.routing.unwrap_or_default(),
        policies: raw.policies.unwrap_or_default(),
        isolated_udp_disabled: std::mem::take(&mut files.isolated_udp_disabled),
        dns,
        dns_rule_sets,
        rule_providers,
        rule_provider_caches,
        tun,
        ebpf,
        sniffer: convert_sniffer(raw.sniffer, &mut warnings, Frontend::Native)?,
        profile,
        adaptive_quic: raw.general.adaptive_quic.unwrap_or(false),
        geo_update_follow_mode: raw.general.geo_update_follow_mode.unwrap_or(false),
        max_tcp_connections: raw.general.max_tcp_connections,
        find_process_mode,
        interface_name,
        geoip_path: raw.general.geoip_path,
        geosite_path: raw.general.geosite_path,
        ..Config::default()
    };
    config.ensure_builtins();

    Ok(BuildResult {
        config,
        warnings,
        unsupported_inbound_access: None,
    })
}

fn convert_tun(
    tun: Option<NativeTun>,
    warnings: &mut Vec<String>,
) -> Result<Option<TunConfig>, ConfigError> {
    let Some(tun) = tun else {
        return Ok(None);
    };
    for key in tun.extra.keys() {
        warnings.push(format!("unknown key `{key}` in tun"));
    }
    let routes = tun.route_exclude_address.unwrap_or_default();
    let mut route_exclude_address = Vec::with_capacity(routes.len());
    for value in routes {
        let network = value.parse::<IpNet>().map_err(|error| {
            ConfigError::Invalid(format!(
                "tun.route-exclude-address: invalid CIDR `{value}`: {error}"
            ))
        })?;
        route_exclude_address.push(network);
    }
    let parse = |values: Option<Vec<String>>, key: &str| -> Result<Vec<IpNet>, ConfigError> {
        crate::model::parse_route_addresses(&values.unwrap_or_default())
            .map_err(|error| ConfigError::Invalid(format!("{key}: {error}")))
    };
    let route_address = parse(tun.route_address, "tun.route-address")?;
    let mut include_uid = crate::model::parse_uid_values(&tun.include_uid.unwrap_or_default());
    for range in crate::model::parse_uid_ranges(&tun.include_uid_range.unwrap_or_default())
        .map_err(|error| ConfigError::Invalid(format!("tun.include-uid-range: {error}")))?
    {
        include_uid.push(range);
    }
    let mut exclude_uid = crate::model::parse_uid_values(&tun.exclude_uid.unwrap_or_default());
    for range in crate::model::parse_uid_ranges(&tun.exclude_uid_range.unwrap_or_default())
        .map_err(|error| ConfigError::Invalid(format!("tun.exclude-uid-range: {error}")))?
    {
        exclude_uid.push(range);
    }
    let parse_macs =
        |values: Option<Vec<String>>, key: &str| -> Result<Vec<[u8; 6]>, ConfigError> {
            values
                .unwrap_or_default()
                .iter()
                .map(|value| {
                    crate::model::parse_mac_address(value)
                        .map_err(|error| ConfigError::Invalid(format!("{key}: {error}")))
                })
                .collect()
        };
    Ok(Some(TunConfig {
        enable: tun.enable.unwrap_or_default(),
        device: tun.device.filter(|value| !value.trim().is_empty()),
        stack: tun.stack,
        auto_route: tun.auto_route,
        auto_redirect: tun.auto_redirect,
        auto_detect_interface: tun.auto_detect_interface,
        strict_route: tun.strict_route,
        dns_hijack: tun.dns_hijack.unwrap_or_default(),
        route_exclude_address,
        route_address,
        include_interface: tun.include_interface.unwrap_or_default(),
        exclude_interface: tun.exclude_interface.unwrap_or_default(),
        include_uid,
        exclude_uid,
        include_mac_address: parse_macs(tun.include_mac_address, "tun.include-mac-address")?,
        exclude_mac_address: parse_macs(tun.exclude_mac_address, "tun.exclude-mac-address")?,
        mtu: tun.mtu,
    }))
}

fn convert_ebpf(
    ebpf: Option<NativeEbpf>,
    default_enable: bool,
    warnings: &mut Vec<String>,
) -> EbpfConfig {
    let Some(ebpf) = ebpf else {
        return EbpfConfig {
            enable: default_enable,
            ..EbpfConfig::default()
        };
    };
    for key in ebpf.extra.keys() {
        warnings.push(format!("unknown key `{key}` in ebpf"));
    }
    EbpfConfig {
        enable: ebpf.enable.unwrap_or(default_enable),
        interfaces: ebpf.interfaces.unwrap_or_default(),
        local_tcp: ebpf.local_tcp.unwrap_or_default(),
        udp_socket: ebpf.udp_socket.unwrap_or_default(),
        tcp_socket: ebpf.tcp_socket.unwrap_or_default(),
        require: ebpf.require.unwrap_or_default(),
        max_rules: ebpf.max_rules.unwrap_or(EBPF_MAX_RULES_DEFAULT),
    }
}

fn parse_interval(value: &IntervalValue, field: &str) -> Result<u64, ConfigError> {
    match value {
        IntervalValue::Seconds(value) => Ok(*value),
        IntervalValue::Text(value) => {
            let value = value.trim();
            let (number, multiplier) = if let Some(number) = value.strip_suffix('s') {
                (number, 1)
            } else if let Some(number) = value.strip_suffix('m') {
                (number, 60)
            } else if let Some(number) = value.strip_suffix('h') {
                (number, 3600)
            } else {
                (value, 1)
            };
            let number = number.trim().parse::<u64>().map_err(|error| {
                ConfigError::Invalid(format!("{field}: invalid duration `{value}`: {error}"))
            })?;
            number.checked_mul(multiplier).ok_or_else(|| {
                ConfigError::Invalid(format!("{field}: duration `{value}` is too large"))
            })
        }
    }
}

pub(crate) fn parse_find_process_mode(value: &str) -> Result<FindProcessMode, ConfigError> {
    FindProcessMode::parse(value).ok_or_else(|| {
        ConfigError::Invalid(format!(
            "unknown find-process-mode `{value}`; expected off, strict, or always"
        ))
    })
}

pub(crate) fn parse_socket_addr(value: &str, field: &str) -> Result<SocketAddr, ConfigError> {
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

fn convert_outbound(
    fields: toml::Table,
    name: &str,
    key_file_base: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Outbound, ConfigError> {
    if fields.get("type").and_then(toml::Value::as_str) == Some("tuic") {
        return crate::tuic::convert(name, fields, |key| {
            warnings.push(format!("unknown key `{key}` in outbounds.{name}"));
        })
        .map(Outbound::Tuic);
    }
    let outbound = NativeOutbound::deserialize(toml::Value::Table(fields))?;
    let kind = match &outbound.kind {
        NativeOutboundKind::Trojan { .. } => "trojan",
        NativeOutboundKind::Vless { .. } => "vless",
        NativeOutboundKind::Vmess { .. } => "vmess",
        NativeOutboundKind::Direct => "direct",
        NativeOutboundKind::Reject => "reject",
        NativeOutboundKind::Socks5 { .. } => "socks5",
        NativeOutboundKind::Http { .. } => "http",
        NativeOutboundKind::Shadowsocks { .. } => "shadowsocks",
        NativeOutboundKind::Hysteria2 { .. } => "hysteria2",
        NativeOutboundKind::Ssh { .. } => "ssh",
    };
    #[cfg(not(feature = "ssh"))]
    let _ = key_file_base;
    #[cfg(feature = "ssh")]
    if kind == "ssh" && outbound.smux.is_some() {
        return Err(invalid_ssh(name, "smux is unsupported"));
    }
    let smux = outbound
        .smux
        .unwrap_or_default()
        .validate(kind, |warning| {
            warnings.push(format!("{warning} in outbounds.{name}"));
        })?;
    match outbound.kind {
        NativeOutboundKind::Direct => Ok(Outbound::Direct),
        NativeOutboundKind::Reject => Ok(Outbound::Reject),
        #[cfg(not(feature = "ssh"))]
        NativeOutboundKind::Ssh {} => Err(crate::ssh_feature_required()),
        #[cfg(feature = "ssh")]
        NativeOutboundKind::Ssh { options } => {
            let input: SshInput = toml::Value::Table(options)
                .try_into()
                .map_err(|_| invalid_ssh(name, "missing, invalid, or unsupported SSH fields"))?;
            input
                .convert(name, key_file_base, |warning| warnings.push(warning))
                .map(Outbound::Ssh)
        }
        NativeOutboundKind::Socks5 {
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
        NativeOutboundKind::Http {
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
        NativeOutboundKind::Shadowsocks {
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
        NativeOutboundKind::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            transport,
        } => {
            validate_remote(&server, port, "trojan")?;
            validate_nonempty(&password, "trojan password")?;
            if transport.http.is_some() || transport.h2.is_some() {
                return Err(ConfigError::Unsupported(format!(
                    "Trojan outbound `{name}` does not support http or h2 transport"
                )));
            }
            Ok(Outbound::Trojan(TrojanOutbound {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                transport: transport.convert(name, warnings, smux.is_some())?,
                smux,
            }))
        }
        NativeOutboundKind::Vless {
            server,
            port,
            uuid,
            tls,
            sni,
            skip_cert_verify,
            client_fingerprint,
            udp,
            packet_encoding,
            flow,
            reality,
            transport,
        } => {
            validate_remote(&server, port, "vless")?;
            validate_nonempty(&uuid, "vless uuid")?;
            let has_reality = reality.is_some();
            let has_flow = flow
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"));
            let encoding = packet_encoding.as_deref().unwrap_or_default().trim();
            if !matches!(encoding, "" | "xudp") {
                return Err(ConfigError::Unsupported(vless::unsupported_option(
                    "packet_encoding",
                )));
            }
            let udp = match udp {
                Some(false) => VlessUdpMode::Disabled,
                Some(true) => VlessUdpMode::Xudp,
                None if encoding == "xudp" => VlessUdpMode::Xudp,
                // Vision requires XUDP, so an implicit UDP default stays disabled.
                None if has_reality || has_flow => VlessUdpMode::Disabled,
                None => VlessUdpMode::Plain,
            };
            for (field, value) in &transport.extra {
                let unsupported = match field.as_str() {
                    "fingerprint" => !value.as_str().is_some_and(|value| value.trim().is_empty()),
                    "alpn" => !value.as_array().is_some_and(Vec::is_empty),
                    "encryption" => value.as_str().is_none_or(vless::requires_vless_encryption),
                    "xudp" | "packet_addr" | "packet-addr" => true,
                    "network" | "ws-opts" | "ws-path" | "ws-headers" | "http-opts" | "h2-opts"
                    | "grpc-opts" => true,
                    _ => vless::unsupported_extra(field),
                };
                if unsupported {
                    return Err(ConfigError::Unsupported(vless::unsupported_option(field)));
                }
            }
            let mut outbound = VlessOutbound {
                server,
                port,
                uuid,
                tls,
                tls_profile: Default::default(),
                udp,
                sni,
                skip_cert_verify: skip_cert_verify && !has_reality,
                transport: transport.convert(name, warnings, smux.is_some())?,
                smux,
            };
            outbound.tls_profile = vless::validate_profile(
                &outbound,
                name,
                client_fingerprint.as_deref(),
                flow.as_deref(),
                reality,
            )?;
            if skip_cert_verify && has_reality {
                warnings.push(format!(
                    "outbound `{name}` uses VLESS REALITY with skip_cert_verify = true. Remove this setting. REALITY peer authentication is always required [vless-reality-skip-cert-verify]"
                ));
            }
            Ok(Outbound::Vless(outbound))
        }
        NativeOutboundKind::Vmess {
            server,
            port,
            uuid,
            alter_id,
            cipher,
            tls,
            sni,
            skip_cert_verify,
            transport,
        } => {
            validate_remote(&server, port, "vmess")?;
            validate_nonempty(&uuid, "vmess uuid")?;
            let alter_id = alter_id.unwrap_or(0);
            if alter_id != 0 {
                return Err(ConfigError::Unsupported(
                    "vmess alter_id must be 0; legacy VMess is not supported".to_string(),
                ));
            }
            let cipher = cipher.unwrap_or_else(|| "auto".to_string());
            if !matches!(
                cipher.trim().to_ascii_lowercase().as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305"
            ) {
                return Err(ConfigError::Unsupported(format!(
                    "vmess cipher `{cipher}` is not supported; use auto, aes-128-gcm, or chacha20-poly1305"
                )));
            }
            Ok(Outbound::Vmess(VmessOutbound {
                server,
                port,
                uuid,
                alter_id,
                cipher,
                tls,
                sni,
                skip_cert_verify,
                transport: transport.convert(name, warnings, smux.is_some())?,
                smux,
            }))
        }
        NativeOutboundKind::Hysteria2 {
            server,
            fingerprint,
            name_cert_verify,
            port,
            ports,
            mport,
            hop_interval,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
        } => {
            let hopping = Hysteria2PortHopping::parse(ports, mport, hop_interval)?;
            let port = port
                .or_else(|| hopping.as_ref().and_then(Hysteria2PortHopping::first_port))
                .ok_or_else(|| {
                    ConfigError::Invalid("hysteria2 outbound is missing port".to_string())
                })?;
            validate_remote(&server, port, "hysteria2")?;
            validate_nonempty(&password, "hysteria2 password")?;
            Ok(Outbound::Hysteria2(Hysteria2Outbound {
                fingerprint: fingerprint.as_ref().map_or(Ok(None), |value| {
                    crate::hysteria2::parse_fingerprint(
                        value.as_str(),
                        name_cert_verify
                            .as_ref()
                            .is_some_and(|name| name.as_str() != Some("")),
                    )
                })?,
                server,
                port,
                hopping,
                password,
                sni,
                skip_cert_verify,
                obfs_password,
            }))
        }
    }
}

impl NativeStreamTransport {
    fn convert(
        self,
        name: &str,
        warnings: &mut Vec<String>,
        smux: bool,
    ) -> Result<StreamTransport, ConfigError> {
        if self.extra.contains_key("http2") {
            return Err(ConfigError::Invalid(format!(
                "outbound `{name}` uses `http2`; use `h2` for mihomo HTTP/2"
            )));
        }
        for key in self.extra.keys() {
            warnings.push(format!("unknown key `{key}` in outbounds.{name}"));
        }
        let (outcome, table) = match (self.ws, self.http, self.h2, self.grpc) {
            (None, None, None, None) => return Ok(StreamTransport::Tcp),
            (Some(ws), None, None, None) => {
                return convert_ws_options(ws).map(StreamTransport::WebSocket);
            }
            (None, Some(http), None, None) => {
                for key in http.extra.keys() {
                    warnings.push(format!("unknown key `{key}` in outbounds.{name}.http"));
                }
                (http.convert(), "http")
            }
            (None, None, Some(h2), None) => {
                for key in h2.extra.keys() {
                    warnings.push(format!("unknown key `{key}` in outbounds.{name}.h2"));
                }
                (h2.convert(), "h2")
            }
            (None, None, None, Some(grpc)) => {
                for key in grpc.extra.keys() {
                    warnings.push(format!("unknown key `{key}` in outbounds.{name}.grpc"));
                }
                (grpc.convert(), "grpc")
            }
            _ => {
                return Err(ConfigError::Invalid(format!(
                    "outbound `{name}` may only set one of ws, http, h2, and grpc"
                )));
            }
        };
        if smux {
            return Err(ConfigError::Unsupported(format!(
                "outbound `{name}` enables smux with `{table}` transport. Smux requires TCP or WebSocket"
            )));
        }
        outcome.map_err(|error| ConfigError::Invalid(format!("outbounds.{name}.{table}: {error}")))
    }
}

fn convert_ws_options(ws: NativeWsOptions) -> Result<WsOptions, ConfigError> {
    let path = match ws.path.unwrap_or_default() {
        value if value.is_empty() => "/".to_string(),
        value if value.starts_with('/') => value,
        value => format!("/{value}"),
    };
    let mut host = ws.host;
    let mut headers = BTreeMap::new();
    for (name, value) in ws.headers {
        if name.eq_ignore_ascii_case("host") {
            if host.is_none() {
                host = Some(value);
            }
        } else {
            headers.insert(name, value);
        }
    }
    let options = WsOptions {
        path,
        host,
        headers,
    };
    options
        .validate()
        .map_err(|error| ConfigError::Invalid(format!("WebSocket options are invalid: {error}")))?;
    Ok(options)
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
        NativeRule::DomainRegex { value, target } => {
            validate_nonempty(&value, "domain-regex value")?;
            validate_nonempty(&target, "rule target")?;
            Rule::domain_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::IpCidr {
            value,
            no_resolve,
            src: false,
            target,
        } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::IpCidr {
                value: parse_cidr(&value)?,
                target,
                no_resolve,
            })
        }
        NativeRule::SrcIpCidr { value, target }
        | NativeRule::IpCidr {
            value,
            src: true,
            target,
            ..
        } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::SrcIpCidr {
                value: parse_cidr(&value)?,
                target,
            })
        }
        NativeRule::IpAsn {
            value,
            no_resolve,
            src: false,
            target,
        } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::IpAsn {
                asn: value,
                target,
                no_resolve,
            })
        }
        NativeRule::SrcIpAsn { value, target }
        | NativeRule::IpAsn {
            value,
            src: true,
            target,
            ..
        } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::SrcIpAsn { asn: value, target })
        }
        NativeRule::GeoIp {
            value,
            src: false,
            no_resolve,
            target,
        } => {
            validate_nonempty(&target, "rule target")?;
            validate_nonempty(&value, "geoip code")?;
            Ok(Rule::GeoIp {
                code: value.to_ascii_uppercase(),
                target,
                no_resolve,
            })
        }
        NativeRule::SrcGeoIp { value, target }
        | NativeRule::GeoIp {
            value,
            src: true,
            target,
            ..
        } => {
            validate_nonempty(&target, "rule target")?;
            validate_nonempty(&value, "geoip code")?;
            Ok(Rule::SrcGeoIp {
                code: value.to_ascii_uppercase(),
                target,
            })
        }
        NativeRule::IpSuffix {
            value,
            src,
            no_resolve,
            target,
        } => {
            validate_nonempty(&target, "rule target")?;
            Rule::ip_suffix(&value, target, src, no_resolve)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::SrcIpSuffix { value, target } => {
            validate_nonempty(&target, "rule target")?;
            Rule::ip_suffix(&value, target, true, false)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::InType { value, target } => {
            validate_nonempty(&target, "rule target")?;
            Rule::in_type(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::InUser { value, target } => {
            validate_nonempty(&target, "rule target")?;
            Rule::in_user(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::Dscp { value, target } => {
            validate_nonempty(&target, "rule target")?;
            Rule::dscp(&value.as_text(), target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::SrcMac { value, target } => {
            validate_nonempty(&target, "rule target")?;
            Rule::src_mac(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::DstPort { value, target } => {
            let value = port_ranges(&value, "destination port")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::DstPort { value, target })
        }
        NativeRule::SrcPort { value, target } => {
            let value = port_ranges(&value, "source port")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::SrcPort { value, target })
        }
        NativeRule::InPort { value, target } => {
            let value = port_ranges(&value, "inbound port")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::InPort { value, target })
        }
        NativeRule::InName { value, target } => {
            validate_nonempty(&value, "inbound name")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::InName { value, target })
        }
        NativeRule::Network { value, target } => {
            let value = Network::parse(&value).ok_or_else(|| {
                ConfigError::Invalid(format!("invalid network `{value}`; expected tcp or udp"))
            })?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Network { value, target })
        }
        NativeRule::ProcessName { value, target } => {
            validate_nonempty(&value, "process name")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::ProcessName { value, target })
        }
        NativeRule::ProcessPath { value, target } => {
            validate_nonempty(&value, "process path")?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::ProcessPath { value, target })
        }
        NativeRule::ProcessNameWildcard { value, target } => {
            validate_nonempty(&value, "process name")?;
            validate_nonempty(&target, "rule target")?;
            Rule::process_name_wildcard(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::ProcessPathWildcard { value, target } => {
            validate_nonempty(&value, "process path")?;
            validate_nonempty(&target, "rule target")?;
            Rule::process_path_wildcard(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::ProcessNameRegex { value, target } => {
            validate_nonempty(&value, "process name")?;
            validate_nonempty(&target, "rule target")?;
            Rule::process_name_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::ProcessPathRegex { value, target } => {
            validate_nonempty(&value, "process path")?;
            validate_nonempty(&target, "rule target")?;
            Rule::process_path_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeRule::Uid { value, target } => {
            let value = uid_ranges(&value)?;
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Uid { value, target })
        }
        NativeRule::RuleSet { .. } => Err(ConfigError::Invalid(
            "rule-set entries must be expanded before conversion".to_string(),
        )),
        NativeRule::And { rules, target } => convert_logical_rule(LogicalKind::And, rules, target),
        NativeRule::Or { rules, target } => convert_logical_rule(LogicalKind::Or, rules, target),
        NativeRule::Not { rules, target } => convert_logical_rule(LogicalKind::Not, rules, target),
        NativeRule::Match { target } => {
            validate_nonempty(&target, "rule target")?;
            Ok(Rule::Match { target })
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalKind {
    And,
    Or,
    Not,
}

fn convert_logical_rule(
    kind: LogicalKind,
    conditions: Vec<NativeCondition>,
    target: String,
) -> Result<Rule, ConfigError> {
    validate_nonempty(&target, "rule target")?;
    let rules = convert_conditions(conditions)?;
    if rules.is_empty() {
        return Err(ConfigError::Invalid(
            "logical rule has no conditions".to_string(),
        ));
    }
    if kind == LogicalKind::Not && rules.len() != 1 {
        return Err(ConfigError::Invalid(
            "NOT rule requires exactly one condition".to_string(),
        ));
    }
    Ok(match kind {
        LogicalKind::And => Rule::And { rules, target },
        LogicalKind::Or => Rule::Or { rules, target },
        LogicalKind::Not => Rule::Not { rules, target },
    })
}

fn convert_conditions(conditions: Vec<NativeCondition>) -> Result<Vec<Rule>, ConfigError> {
    conditions.into_iter().map(convert_condition).collect()
}

fn convert_condition(condition: NativeCondition) -> Result<Rule, ConfigError> {
    let target = String::new();
    match condition {
        NativeCondition::Domain { value } => {
            validate_nonempty(&value, "domain value")?;
            Ok(Rule::Domain { value, target })
        }
        NativeCondition::DomainSuffix { value } => {
            validate_nonempty(&value, "domain-suffix value")?;
            Ok(Rule::DomainSuffix { value, target })
        }
        NativeCondition::DomainKeyword { value } => {
            validate_nonempty(&value, "domain-keyword value")?;
            Ok(Rule::DomainKeyword { value, target })
        }
        NativeCondition::DomainRegex { value } => {
            validate_nonempty(&value, "domain-regex value")?;
            Rule::domain_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::IpCidr {
            value,
            no_resolve,
            src: false,
        } => Ok(Rule::IpCidr {
            value: parse_cidr(&value)?,
            target,
            no_resolve,
        }),
        NativeCondition::SrcIpCidr { value }
        | NativeCondition::IpCidr {
            value, src: true, ..
        } => Ok(Rule::SrcIpCidr {
            value: parse_cidr(&value)?,
            target,
        }),
        NativeCondition::IpAsn {
            value,
            no_resolve,
            src: false,
        } => Ok(Rule::IpAsn {
            asn: value,
            target,
            no_resolve,
        }),
        NativeCondition::SrcIpAsn { value }
        | NativeCondition::IpAsn {
            value, src: true, ..
        } => Ok(Rule::SrcIpAsn { asn: value, target }),
        NativeCondition::GeoIp {
            value,
            src: false,
            no_resolve,
        } => {
            validate_nonempty(&value, "geoip code")?;
            Ok(Rule::GeoIp {
                code: value.to_ascii_uppercase(),
                target,
                no_resolve,
            })
        }
        NativeCondition::SrcGeoIp { value }
        | NativeCondition::GeoIp {
            value, src: true, ..
        } => {
            validate_nonempty(&value, "geoip code")?;
            Ok(Rule::SrcGeoIp {
                code: value.to_ascii_uppercase(),
                target,
            })
        }
        NativeCondition::IpSuffix {
            value,
            src,
            no_resolve,
        } => Rule::ip_suffix(&value, target, src, no_resolve)
            .map_err(|error| ConfigError::Invalid(error.to_string())),
        NativeCondition::SrcIpSuffix { value } => Rule::ip_suffix(&value, target, true, false)
            .map_err(|error| ConfigError::Invalid(error.to_string())),
        NativeCondition::InType { value } => {
            Rule::in_type(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::InUser { value } => {
            Rule::in_user(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::Dscp { value } => Rule::dscp(&value.as_text(), target)
            .map_err(|error| ConfigError::Invalid(error.to_string())),
        NativeCondition::SrcMac { value } => {
            Rule::src_mac(&value, target).map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::DstPort { value } => Ok(Rule::DstPort {
            value: port_ranges(&value, "destination port")?,
            target,
        }),
        NativeCondition::SrcPort { value } => Ok(Rule::SrcPort {
            value: port_ranges(&value, "source port")?,
            target,
        }),
        NativeCondition::InPort { value } => Ok(Rule::InPort {
            value: port_ranges(&value, "inbound port")?,
            target,
        }),
        NativeCondition::InName { value } => {
            validate_nonempty(&value, "inbound name")?;
            Ok(Rule::InName { value, target })
        }
        NativeCondition::Network { value } => {
            let value = Network::parse(&value).ok_or_else(|| {
                ConfigError::Invalid(format!("invalid network `{value}`; expected tcp or udp"))
            })?;
            Ok(Rule::Network { value, target })
        }
        NativeCondition::ProcessName { value } => {
            validate_nonempty(&value, "process name")?;
            Ok(Rule::ProcessName { value, target })
        }
        NativeCondition::ProcessPath { value } => {
            validate_nonempty(&value, "process path")?;
            Ok(Rule::ProcessPath { value, target })
        }
        NativeCondition::ProcessNameWildcard { value } => {
            validate_nonempty(&value, "process name")?;
            Rule::process_name_wildcard(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::ProcessPathWildcard { value } => {
            validate_nonempty(&value, "process path")?;
            Rule::process_path_wildcard(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::ProcessNameRegex { value } => {
            validate_nonempty(&value, "process name")?;
            Rule::process_name_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::ProcessPathRegex { value } => {
            validate_nonempty(&value, "process path")?;
            Rule::process_path_regex(value, target)
                .map_err(|error| ConfigError::Invalid(error.to_string()))
        }
        NativeCondition::Uid { value } => Ok(Rule::Uid {
            value: uid_ranges(&value)?,
            target,
        }),
        NativeCondition::GeoSite { value } => Err(ConfigError::Unsupported(format!(
            "GEOSITE condition `{value}` inside logical rules is not supported"
        ))),
        NativeCondition::And { rules } => {
            let kind = LogicalKind::And;
            convert_logical_condition(kind, rules, target)
        }
        NativeCondition::Or { rules } => {
            let kind = LogicalKind::Or;
            convert_logical_condition(kind, rules, target)
        }
        NativeCondition::Not { rules } => {
            let kind = LogicalKind::Not;
            convert_logical_condition(kind, rules, target)
        }
    }
}

fn convert_logical_condition(
    kind: LogicalKind,
    conditions: Vec<NativeCondition>,
    target: String,
) -> Result<Rule, ConfigError> {
    let rules = convert_conditions(conditions)?;
    if rules.is_empty() {
        return Err(ConfigError::Invalid(
            "logical rule has no conditions".to_string(),
        ));
    }
    if kind == LogicalKind::Not && rules.len() != 1 {
        return Err(ConfigError::Invalid(
            "NOT rule requires exactly one condition".to_string(),
        ));
    }
    Ok(match kind {
        LogicalKind::And => Rule::And { rules, target },
        LogicalKind::Or => Rule::Or { rules, target },
        LogicalKind::Not => Rule::Not { rules, target },
    })
}

fn parse_cidr(value: &str) -> Result<IpNet, ConfigError> {
    value
        .parse::<IpNet>()
        .map_err(|error| ConfigError::Invalid(format!("invalid IP CIDR `{value}`: {error}")))
}

/// A missing IPv4 range uses the built-in pool. An explicit empty range is
/// meaningful only alongside an IPv6 pool in Fake-IP mode.
pub(crate) fn fake_ip_ranges(
    v4: Option<&str>,
    v6: Option<&str>,
    mode: DnsMode,
) -> Result<(Option<IpNet>, Option<IpNet>), ConfigError> {
    let ipv4 = v4
        .filter(|value| !value.is_empty())
        .map(|value| {
            let net = value.parse::<IpNet>().map_err(|error| {
                ConfigError::Invalid(format!("invalid fake-IP range `{value}`: {error}"))
            })?;
            if !matches!(net, IpNet::V4(_)) {
                return Err(ConfigError::Invalid(format!(
                    "fake-IP range `{value}` must be IPv4"
                )));
            }
            Ok(net)
        })
        .transpose()?;
    let ipv6 = v6.filter(|value| !value.is_empty()).map(|value| {
        let net = value.parse::<ipnet::Ipv6Net>().map_err(|_| {
            ConfigError::Invalid("dns.fake-ip-range6 must be an IPv6 prefix".into())
        })?;
        let base = net.network();
        if net.prefix_len() > 125 || base.is_unspecified() || base.is_multicast()
            || base.is_unicast_link_local() || base.to_ipv4_mapped().is_some()
            || net.contains(&std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())
            || net.contains(&std::net::Ipv6Addr::from(0xfe80u128 << 112))
            || net.contains(&std::net::Ipv6Addr::from(0xff00u128 << 112))
        {
            return Err(ConfigError::Invalid("dns.fake-ip-range6 must be an unmapped unicast IPv6 pool with a prefix length at most 125".into()));
        }
        Ok(IpNet::V6(net))
    }).transpose()?;
    if mode == DnsMode::FakeIp && v4 == Some("") && ipv6.is_none() {
        return Err(ConfigError::Invalid(
            "fake-IP requires at least one address range".into(),
        ));
    }
    Ok((ipv4, ipv6))
}

fn convert_dns(dns: NativeDns, warnings: &mut Vec<String>) -> Result<DnsConfig, ConfigError> {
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
    let (fake_ip_range, fake_ip_range6) = fake_ip_ranges(
        dns.fake_ip_range.as_deref(),
        dns.fake_ip_range6.as_deref(),
        mode,
    )?;
    let fake_ip_disable_v4 = dns.fake_ip_range.as_deref() == Some("");
    if mode == DnsMode::FakeIp && fake_ip_disable_v4 && dns.ipv6 != Some(true) {
        return Err(ConfigError::Invalid(
            "IPv6-only fake-IP requires dns.ipv6".into(),
        ));
    }

    let hosts = parse_hosts(dns.hosts, "dns.hosts")?;
    let cache_algorithm = match dns.cache_algorithm.as_deref() {
        Some(value) => CacheAlgorithm::parse(value).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "unknown dns.cache_algorithm `{value}`; expected lru or arc"
            ))
        })?,
        None => CacheAlgorithm::default(),
    };
    let cache_max_size = resolve_cache_size(
        dns.cache_max_size,
        NATIVE_DNS_CACHE_DEFAULT,
        "dns.cache_max_size",
    )?;
    Ok(DnsConfig {
        enable: dns.enable.unwrap_or_default(),
        strict: dns.strict.unwrap_or_default(),
        respect_rules: dns.respect_rules.unwrap_or_default(),
        listen,
        mode,
        ipv6: dns.ipv6.unwrap_or(false),
        nameservers: parse_servers(
            dns.nameservers.as_deref().unwrap_or_default(),
            "dns.nameservers",
        )?,
        fallback: parse_servers(dns.fallback.as_deref().unwrap_or_default(), "dns.fallback")?,
        fallback_lazy_query: dns.fallback_lazy_query.unwrap_or(true),
        fallback_filter: dns
            .fallback_filter
            .map(|filter| filter.into_config(warnings))
            .transpose()?,
        default_nameservers: parse_servers(
            dns.default_nameservers.as_deref().unwrap_or_default(),
            "dns.default_nameservers",
        )?,
        proxy_server_nameservers: parse_servers(
            dns.proxy_server_nameservers.as_deref().unwrap_or_default(),
            "dns.proxy_server_nameservers",
        )?,
        direct_nameservers: parse_servers(
            dns.direct_nameservers.as_deref().unwrap_or_default(),
            "dns.direct_nameservers",
        )?,
        fake_ip_range,
        fake_ip_disable_v4,
        fake_ip_range6,
        fake_ip_filter: dns.fake_ip_filter.unwrap_or_default(),
        fake_ip_filter_mode: parse_fake_ip_filter_mode(
            dns.fake_ip_filter_mode.as_deref(),
            "dns.fake_ip_filter_mode",
        )?,
        hosts: hosts.addresses,
        host_aliases: hosts.aliases,
        use_hosts: dns.use_hosts.unwrap_or(true),
        use_system_hosts: dns.use_system_hosts.unwrap_or(true),
        cache_algorithm,
        cache_max_size,
        prefer_h3: dns.prefer_h3,
        ..DnsConfig::default()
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
    use crate::ProxyProviderKind;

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
    fn dns_cache_algorithm_defaults_to_lru() {
        let result = parse(MINIMAL).expect("config should parse");
        assert_eq!(result.config.dns.cache_algorithm, CacheAlgorithm::Lru);
    }

    #[test]
    fn parses_dns_cache_algorithm_with_snake_and_kebab_keys() {
        for key in ["cache_algorithm", "cache-algorithm"] {
            let config = format!(
                r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
{key} = "arc"
[[rules]]
type = "match"
target = "DIRECT"
"#
            );
            let result = parse(&config).expect("config should parse");
            assert_eq!(
                result.config.dns.cache_algorithm,
                CacheAlgorithm::Arc,
                "{key}"
            );
        }
    }

    #[test]
    fn parses_dns_cache_size_defaults_and_aliases() {
        let result = parse(MINIMAL).expect("config should parse");
        assert_eq!(result.config.dns.cache_max_size, 8192);

        for key in [
            "cache_max_size",
            "cache-max-size",
            "cache_size",
            "cache-size",
        ] {
            let config = format!(
                r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
{key} = 0
[[rules]]
type = "match"
target = "DIRECT"
"#
            );
            let result = parse(&config).expect("config should parse");
            assert_eq!(result.config.dns.cache_max_size, 8192, "{key}");
        }

        for key in ["cache_max_size", "cache-size"] {
            let config = format!(
                r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
{key} = 12288
[[rules]]
type = "match"
target = "DIRECT"
"#
            );
            let result = parse(&config).expect("config should parse");
            assert_eq!(result.config.dns.cache_max_size, 12288, "{key}");
        }
    }

    #[test]
    fn rejects_invalid_native_dns_cache_sizes() {
        for value in ["-1", "65537"] {
            let config = format!(
                r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
cache_max_size = {value}
[[rules]]
type = "match"
target = "DIRECT"
"#
            );
            let error = parse(&config).expect_err("invalid cache size");
            assert!(error.to_string().contains("[dns-cache-size]"), "{error}");
        }
    }

    #[test]
    fn rejects_unknown_dns_cache_algorithm() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
cache_algorithm = "clock"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = parse(config).expect_err("unknown algorithm");
        assert!(error.to_string().contains("cache_algorithm"), "{error}");
    }

    #[test]
    fn parses_dns_hosts_map() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns]
enable = true
use_hosts = true
use_system_hosts = false
[dns.hosts]
"Example.COM." = "192.0.2.10"
"dual.example" = ["192.0.2.11", "2001:db8::11"]
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert!(result.config.dns.use_hosts);
        assert!(!result.config.dns.use_system_hosts);
        assert_eq!(
            result.config.dns.hosts["example.com"],
            ["192.0.2.10".parse::<std::net::IpAddr>().expect("ip")]
        );
        assert_eq!(
            result.config.dns.hosts["dual.example"],
            [
                "192.0.2.11".parse::<std::net::IpAddr>().expect("ip"),
                "2001:db8::11".parse::<std::net::IpAddr>().expect("ip")
            ]
        );
    }

    #[test]
    fn rejects_invalid_dns_hosts_entries() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[dns.hosts]
"bad.example" = "not-an-ip"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = parse(config).expect_err("invalid hosts entry");
        assert!(error.to_string().contains("dns.hosts"), "{error}");
        assert!(error.to_string().contains("bad.example"), "{error}");
    }

    #[test]
    fn parses_tun_settings() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[tun]
enable = true
device = "xudao0"
stack = "mips"
auto_route = true
auto_redirect = true
dns_hijack = ["any:53"]
route_exclude_address = ["203.0.113.0/24", "2001:db8::/32"]
mtu = 1500
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        let tun = result.config.tun.as_ref().expect("tun");
        assert!(tun.enable);
        assert_eq!(tun.device.as_deref(), Some("xudao0"));
        assert_eq!(tun.dns_hijack, ["any:53"]);
        assert_eq!(tun.route_exclude_address.len(), 2);
        assert_eq!(tun.mtu, Some(1500));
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
[outbounds.vmess]
type = "vmess"
server = "127.0.0.1"
port = 443
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
cipher = "chacha20-poly1305"
tls = true
sni = "example.com"
skip_cert_verify = true
ws = { path = "/vm", host = "example.com", headers = { "X-Test" = "fixture" } }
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
        match result.config.resolve_outbound("vmess") {
            Some(Outbound::Vmess(settings)) => {
                assert_eq!(settings.cipher, "chacha20-poly1305");
                assert!(settings.tls);
                assert!(settings.skip_cert_verify);
                let StreamTransport::WebSocket(ws) = &settings.transport else {
                    panic!("expected WebSocket options");
                };
                assert_eq!(ws.path, "/vm");
                assert_eq!(ws.host.as_deref(), Some("example.com"));
                assert_eq!(ws.headers["X-Test"], "fixture");
            }
            other => panic!("expected VMess, got {other:?}"),
        }
    }

    #[test]
    fn parses_and_validates_smux() {
        use crate::SmuxProtocol;

        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.remote]
type = "vless"
server = "127.0.0.1"
port = 443
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
smux = { enabled = true, protocol = "smux", max_connections = 4, min_streams = 2, max_streams = 8, padding = true, only_tcp = true }
[[rules]]
type = "match"
target = "remote"
"#;
        let load = |source: &str| {
            let result = parse(source).expect("config should parse");
            match result.config.resolve_outbound("remote") {
                Some(Outbound::Vless(settings)) => settings.smux,
                other => panic!("expected VLESS, got {other:?}"),
            }
        };
        let smux = load(config).expect("smux settings");
        assert_eq!(smux.protocol, SmuxProtocol::Smux);
        assert_eq!(smux.max_connections, 4);
        assert_eq!(smux.min_streams, 2);
        assert_eq!(smux.max_streams, 8);
        assert!(smux.padding);
        assert!(load(&config.replace("enabled = true", "enabled = false")).is_none());
        let minimal = config.replace(
            ", max_connections = 4, min_streams = 2, max_streams = 8, padding = true, only_tcp = true",
            "",
        );
        let defaults = load(&minimal).expect("default smux settings");
        assert_eq!(defaults.max_connections, 16);
        assert_eq!(defaults.min_streams, 1);
        assert_eq!(defaults.max_streams, 64);
        assert!(!defaults.padding);
        for source in [
            minimal.replace(", protocol = \"smux\"", ""),
            minimal.replace("protocol = \"smux\"", "protocol = \"\""),
            minimal.replace("protocol = \"smux\"", "protocol = \"h2mux\""),
        ] {
            assert_eq!(
                load(&source),
                Some(crate::SmuxConfig {
                    protocol: SmuxProtocol::H2mux,
                    ..defaults
                })
            );
        }
        let zero_cap = minimal.replace(
            "protocol = \"smux\"",
            "protocol = \"smux\", max_connections = 0",
        );
        assert_eq!(load(&zero_cap), Some(defaults));

        for (invalid, warning) in [
            (
                minimal.replace("protocol = \"smux\"", "protocol = \"unknown\""),
                "unsupported smux.protocol `unknown`",
            ),
            (
                minimal.replace(
                    "protocol = \"smux\"",
                    "protocol = \"smux\", statistic = true",
                ),
                "unsupported physical transport statistics",
            ),
            (
                minimal.replace(
                    "protocol = \"smux\"",
                    "protocol = \"smux\", brutal_opts = { enabled = true }",
                ),
                "unsupported TCP Brutal",
            ),
        ] {
            let error = parse(&invalid).expect_err("unsupported smux setting");
            assert!(matches!(error, ConfigError::Unsupported(_)));
            assert!(error.to_string().contains(warning), "{error}");
        }
        let invalid_cap = config.replace("max_connections = 4", "max_connections = 17");
        let error = parse(&invalid_cap).expect_err("invalid connection cap");
        assert!(error.to_string().contains("smux.max-connections"));
        let invalid_streams = config.replace(
            "protocol = \"smux\", max_connections = 4, min_streams = 2",
            "protocol = \"h2mux\", max_connections = 4, min_streams = 9",
        );
        let error = parse(&invalid_streams).expect_err("invalid stream limits");
        assert!(error.to_string().contains("smux stream limits"));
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
    fn parses_native_asn_rules() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "ip-asn"
value = 15169
target = "DIRECT"
[[rules]]
type = "src-ip-asn"
value = 1221
target = "DIRECT"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.rules[0],
            Rule::IpAsn { asn: 15169, .. }
        ));
        assert!(matches!(
            result.config.rules[1],
            Rule::SrcIpAsn { asn: 1221, .. }
        ));
    }

    #[test]
    fn native_select_defaults_accept_either_spelling_once() {
        let config = r#"
version = 1
[proxy-groups.pick]
type = "select"
proxies = ["DIRECT", "REJECT"]
"#;
        for field in ["default-selected", "default_selected"] {
            let loaded = parse(&format!("{config}{field} = 'reject'")).unwrap();
            let group = &loaded.config.groups["pick"];
            assert_eq!(group.default_member().map(String::as_str), Some("REJECT"));
            assert!(loaded.warnings.is_empty());
        }
        assert!(
            parse(&format!(
                "{config}default-selected = 'DIRECT'\ndefault_selected = 'REJECT'"
            ))
            .is_err()
        );
    }

    #[test]
    fn parses_proxy_group_health_settings() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.auto]
type = "url-test"
proxies = ["DIRECT"]
url = "https://example.com/generate_204"
interval = "5m"
tolerance = 100
[[rules]]
type = "match"
target = "auto"
"#;
        let result = parse(config).expect("config should parse");
        let group = &result.config.groups["auto"];
        assert_eq!(group.kind, crate::model::GroupKind::UrlTest);
        assert_eq!(
            group.url.as_deref(),
            Some("https://example.com/generate_204")
        );
        assert_eq!(group.interval_secs, Some(300));
        assert_eq!(group.tolerance_ms, Some(100));
    }

    #[test]
    fn native_proxy_groups_accept_max_failed_times_spellings() {
        let config = |setting: &str| {
            format!(
                r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.auto]
type = "url-test"
proxies = ["DIRECT"]
url = "https://example.com/generate_204"
{setting}
[[rules]]
type = "match"
target = "auto"
"#
            )
        };
        for (setting, expected) in [
            ("", None),
            ("max-failed-times = 2", Some(2)),
            ("max_failed_times = 2", Some(2)),
            ("max-failed-times = 0", Some(0)),
        ] {
            let result = parse(&config(setting)).expect("config should parse");
            assert_eq!(
                result.config.groups["auto"].max_failed_times, expected,
                "{setting}"
            );
            assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        }
        for setting in [
            "max-failed-times = 2\nmax_failed_times = 2",
            "max-failed-times = -1",
            "max-failed-times = 1.5",
            "max-failed-times = '2'",
            "max-failed-times = true",
        ] {
            assert!(parse(&config(setting)).is_err(), "{setting}");
        }
    }

    #[test]
    fn expands_file_rule_providers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("ads.yaml");
        std::fs::write(&path, "payload:\n  - '+.example.com'\n  - example.org\n")
            .expect("write provider");
        let config = format!(
            r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.ads]
type = "file"
behavior = "domain"
path = "{}"
[[rules]]
type = "rule-set"
provider = "ads"
target = "REJECT"
[[rules]]
type = "match"
target = "DIRECT"
"#,
            path.display()
        );
        let result = parse(&config).expect("config should parse");
        assert_eq!(result.config.rules.len(), 2);
        assert!(matches!(
            &result.config.rules[0],
            Rule::RuleSet { name, target, .. }
                if name == "ads" && target == "REJECT"
        ));
        assert!(matches!(
            &result.config.rules[1],
            Rule::Match { target } if target == "DIRECT"
        ));
        assert_eq!(result.config.rule_providers["ads"].format, "yaml");
        assert_eq!(result.config.rule_provider_caches["ads"].path, path);
    }

    #[test]
    fn native_rule_set_options_survive_refresh() {
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("networks.txt");
        let path = dir.path().join("config.toml");
        let native = r#"version = 1
inbounds.mixed.listen = '127.0.0.1:7890'
rule-providers.net = { type = 'file', behavior = 'classical', format = 'text', path = 'networks.txt' }
rules = [{ type = 'rule-set', provider = 'net', target = 'DIRECT', no_resolve = true },
         { type = 'match', target = 'REJECT' }]
"#;
        // Check DNS demand before ASN database expansion.
        fs::write(&file, "IP-ASN,64500\n").unwrap();
        let parsed = parse_at(native, Some(dir.path())).unwrap();
        assert!(!xudao_rules::Engine::new(parsed.config.rules).needs_lazy_ip());

        fs::write(dir.path().join("base.yaml"), "rules: ['MATCH,DIRECT']\n").unwrap();
        let overlay = format!(
            "include = 'base.yaml'\n{}",
            native.replace("no_resolve", "no-resolve")
        );
        for input in [native, &overlay] {
            fs::write(&path, input).unwrap();
            fs::write(&file, "IP-CIDR,192.0.2.0/24\n").unwrap();
            let config = crate::load_from_path(&path).unwrap().config;
            fs::write(&file, "IP-CIDR,203.0.113.0/24\n").unwrap();
            let updated = config
                .prepare_provider_update(&config.rules, crate::ProviderSource::Rule, "net", None)
                .unwrap()
                .config
                .unwrap();
            for rules in [&config.rules, &updated.rules] {
                assert!(rules[0].no_resolve());
                assert_eq!(rules[1].target(), "REJECT");
            }
        }
    }

    #[test]
    fn rejects_unknown_rule_provider() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "rule-set"
provider = "missing"
target = "DIRECT"
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn rejects_http_rule_provider_without_url() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("rules.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write cache");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.remote]
type = "http"
behavior = "domain"
path = "rules.yaml"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = parse_at(config, Some(directory.path())).expect_err("missing url");
        assert!(format!("{error}").contains("rule provider `remote` is missing url"));
    }

    #[test]
    fn retains_http_rule_provider_refresh_metadata() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write cache");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.ads]
type = "http"
behavior = "domain"
url = "https://example.invalid/ads.yaml"
path = "cache.yaml"
interval = "5m"
header = { "User-Agent" = ["xudao-test"], X-Single = "value" }
[[rules]]
type = "rule-set"
provider = "ads"
target = "REJECT"
[[rules]]
type = "match"
target = "DIRECT"
"#;

        let result = parse_at(config, Some(directory.path())).expect("config should parse");
        let cache = &result.config.rule_provider_caches["ads"];
        assert_eq!(cache.kind, ProxyProviderKind::Http);
        assert_eq!(
            cache.url.as_deref(),
            Some("https://example.invalid/ads.yaml")
        );
        assert_eq!(cache.path, directory.path().join("cache.yaml"));
        assert_eq!(cache.interval_secs, Some(300));
        assert_eq!(cache.headers["User-Agent"], ["xudao-test"]);
        assert_eq!(cache.headers["X-Single"], ["value"]);
        assert_eq!(result.config.rule_providers["ads"].format, "yaml");
        assert_eq!(result.config.rule_providers["ads"].rule_count, 1);
    }

    #[test]
    fn rejects_invalid_rule_provider_url_even_with_cached_file() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write cache");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.ads]
type = "http"
behavior = "domain"
url = "ftp://example.invalid/ads.yaml"
path = "cache.yaml"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = parse_at(config, Some(directory.path())).expect_err("non-http url");
        assert!(format!("{error}").contains("must use http:// or https://"));
    }

    #[test]
    fn rejects_invalid_rule_provider_header_even_with_cached_file() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write cache");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.ads]
type = "http"
behavior = "domain"
url = "https://example.invalid/ads.yaml"
path = "cache.yaml"
header = { X-Test = "ok\r\nInjected: yes" }
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = parse_at(config, Some(directory.path())).expect_err("unsafe header");
        assert!(format!("{error}").contains("contains a line break"));
    }

    #[test]
    fn honors_file_rule_provider_interval_and_warns_when_url_is_set() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("local.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write provider");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.local]
type = "file"
behavior = "domain"
path = "local.yaml"
url = "https://example.invalid/local.yaml"
interval = 300
header = { X-Test = "value" }
[[rules]]
type = "rule-set"
provider = "local"
target = "DIRECT"
[[rules]]
type = "match"
target = "DIRECT"
"#;

        let result = parse_at(config, Some(directory.path())).expect("config should parse");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("sets url on a file provider; url is ignored"))
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("interval is ignored"))
        );

        let cache = &result.config.rule_provider_caches["local"];
        assert_eq!(cache.kind, ProxyProviderKind::File);
        assert_eq!(cache.url, None);
        assert_eq!(cache.interval_secs, Some(300));
        assert!(cache.headers.is_empty());
        assert_eq!(cache.path, directory.path().join("local.yaml"));
        assert_eq!(result.config.rule_providers["local"].rule_count, 1);
    }

    #[test]
    fn validates_file_rule_provider_intervals() {
        let directory = tempfile::tempdir().expect("temp dir");
        for name in ["zero", "short", "valid"] {
            std::fs::write(
                directory.path().join(format!("{name}.yaml")),
                "payload:\n  - example.com\n",
            )
            .expect("write provider");
        }

        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.disabled]
type = "file"
behavior = "domain"
path = "zero.yaml"
[rule-providers.zero]
type = "file"
behavior = "domain"
path = "zero.yaml"
interval = 0
[rule-providers.short]
type = "file"
behavior = "domain"
path = "short.yaml"
interval = "5s"
[rule-providers.valid]
type = "file"
behavior = "domain"
path = "valid.yaml"
interval = "5m"
[[rules]]
type = "match"
target = "DIRECT"
"#;

        let result = parse_at(config, Some(directory.path())).expect("config should parse");
        assert_eq!(
            result.config.rule_provider_caches["disabled"].interval_secs,
            None
        );
        assert_eq!(
            result.config.rule_provider_caches["zero"].interval_secs,
            Some(0)
        );
        assert_eq!(
            result.config.rule_provider_caches["short"].interval_secs,
            Some(5)
        );
        assert_eq!(
            result.config.rule_provider_caches["valid"].interval_secs,
            Some(300)
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("`zero` interval is zero"))
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| { warning.contains("`short` interval 5s is below the minimum") })
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("interval is ignored"))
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
    fn parses_source_and_logical_rules() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "src-ip-cidr"
value = "10.0.0.0/8"
target = "REJECT"
[[rules]]
type = "and"
target = "DIRECT"
rules = [
  { type = "domain-suffix", value = "example.com" },
  { type = "in-port", value = 7890 },
]
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert_eq!(result.config.rules.len(), 3);
        assert!(matches!(
            &result.config.rules[0],
            Rule::SrcIpCidr { target, .. } if target == "REJECT"
        ));
        assert!(matches!(
            &result.config.rules[1],
            Rule::And { rules, target }
                if target == "DIRECT"
                    && matches!(rules.first(), Some(Rule::DomainSuffix { .. }))
        ));
    }

    #[test]
    fn rejects_invalid_logical_rule() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "not"
target = "DIRECT"
rules = [
  { type = "domain", value = "a.test" },
  { type = "domain", value = "b.test" },
]
"#;
        assert!(parse(config).is_err());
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

    fn flow() -> xudao_rules::Flow<'static> {
        xudao_rules::Flow {
            ingress: Default::default(),
            domain: None,
            dst_ip: None,
            dst_port: 443,
            src_ip: None,
            src_port: 0,
            inbound: None,
            inbound_port: 0,
            network: Network::Tcp,
            process_name: None,
            process_path: None,
            uid: None,
        }
    }

    #[test]
    fn parses_find_process_mode() {
        for (value, expected) in [
            ("off", FindProcessMode::Off),
            ("strict", FindProcessMode::Strict),
            ("always", FindProcessMode::Always),
        ] {
            let config = format!(
                r#"
version = 1
[general]
find-process-mode = "{value}"
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "DIRECT"
"#
            );
            let result = parse(&config).expect("config should parse");
            assert_eq!(result.config.find_process_mode, Some(expected));
        }
    }

    #[test]
    fn rejects_unknown_find_process_mode() {
        let config = r#"
version = 1
[general]
find-process-mode = "sometimes"
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        assert!(matches!(
            parse(config),
            Err(ConfigError::Invalid(message)) if message.contains("find-process-mode")
        ));
    }

    #[test]
    fn parses_and_routes_process_and_uid_rules() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "process-name"
value = "curl"
target = "REJECT"
[[rules]]
type = "process-path"
value = "/usr/bin/curl"
target = "REJECT"
[[rules]]
type = "uid"
value = 1000
target = "REJECT"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert_eq!(result.config.rules.len(), 4);
        assert!(matches!(
            &result.config.rules[0],
            Rule::ProcessName { value, target } if value == "curl" && target == "REJECT"
        ));
        assert!(matches!(
            &result.config.rules[1],
            Rule::ProcessPath { value, target }
                if value == "/usr/bin/curl" && target == "REJECT"
        ));
        assert!(matches!(
            &result.config.rules[2],
            Rule::Uid { value, target } if target == "REJECT" && value.contains(1000)
        ));

        let engine = xudao_rules::Engine::new(result.config.rules);
        let mut candidate = flow();
        candidate.process_name = Some("curl");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow();
        candidate.process_path = Some("/usr/bin/curl");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow();
        candidate.uid = Some(1000);
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        assert_eq!(engine.route(&flow()), Some("DIRECT"));
    }

    #[test]
    fn parses_and_matches_logical_process_conditions() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "and"
target = "REJECT"
rules = [
  { type = "process-name", value = "curl" },
  { type = "uid", value = 1000 },
]
[[rules]]
type = "or"
target = "REJECT"
rules = [
  { type = "process-path", value = "/usr/bin/wget" },
  { type = "uid", value = 0 },
]
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            &result.config.rules[0],
            Rule::And { rules, target } if target == "REJECT" && rules.len() == 2
        ));
        assert!(matches!(
            &result.config.rules[1],
            Rule::Or { rules, target } if target == "REJECT" && rules.len() == 2
        ));

        let engine = xudao_rules::Engine::new(result.config.rules);

        let mut candidate = flow();
        candidate.process_name = Some("curl");
        candidate.uid = Some(1000);
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow();
        candidate.process_name = Some("curl");
        assert_eq!(engine.route(&candidate), Some("DIRECT"));

        let mut candidate = flow();
        candidate.process_path = Some("/usr/bin/wget");
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        let mut candidate = flow();
        candidate.uid = Some(0);
        assert_eq!(engine.route(&candidate), Some("REJECT"));

        assert_eq!(engine.route(&flow()), Some("DIRECT"));
    }

    #[test]
    fn rejects_empty_process_rule_values() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "process-name"
value = "  "
target = "REJECT"
"#;
        assert!(parse(config).is_err());
    }

    #[test]
    fn rejects_uid_values_outside_u32() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "uid"
value = -1
target = "REJECT"
"#;
        assert!(parse(config).is_err());
    }

    fn ebpf_toml(ebpf: &str) -> String {
        format!(
            r#"version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
{ebpf}
[[rules]]
type = "match"
target = "DIRECT"
"#
        )
    }

    fn parse_ebpf_error(ebpf: &str) -> String {
        crate::parse_native(&ebpf_toml(ebpf))
            .expect_err("config should be rejected")
            .to_string()
    }

    #[test]
    fn ebpf_defaults_follow_the_platform() {
        let result = crate::parse_native(MINIMAL).expect("config should load");
        assert_eq!(result.config.ebpf.enable, EbpfConfig::DEFAULT_ENABLE);
        assert!(!result.config.ebpf.require);
        assert!(result.config.ebpf.interfaces.is_empty());
        assert_eq!(result.config.ebpf.max_rules, EBPF_MAX_RULES_DEFAULT);
        assert_eq!(result.config.ebpf, EbpfConfig::default());
        assert!(!result.config.ebpf.attachment_requested());
    }

    #[test]
    fn omitted_enable_with_interfaces_activates() {
        let result = crate::parse_native(&ebpf_toml(
            "[ebpf]\ninterfaces = [\"lan0\"]\nrequire = false",
        ))
        .expect("config should load");
        let ebpf = &result.config.ebpf;
        assert_eq!(ebpf.enable, EbpfConfig::DEFAULT_ENABLE);
        assert_eq!(ebpf.interfaces, ["lan0"]);
        assert!(!ebpf.require);
        assert_eq!(ebpf.attachment_requested(), EbpfConfig::DEFAULT_ENABLE);
        if EbpfConfig::DEFAULT_ENABLE {
            assert!(
                !result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("ebpf")),
                "{:?}",
                result.warnings
            );
        } else {
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("interface list is inert")),
                "{:?}",
                result.warnings
            );
        }
    }

    #[test]
    fn enabled_without_interfaces_stays_optional_and_quiet() {
        let result = crate::parse_native(&ebpf_toml("[ebpf]\nenable = true\nrequire = false"))
            .expect("config should load");
        let ebpf = &result.config.ebpf;
        assert!(ebpf.enable);
        assert!(ebpf.interfaces.is_empty());
        assert!(!ebpf.require);
        assert!(!ebpf.attachment_requested());
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("ebpf")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn parses_ebpf_settings() {
        let config = ebpf_toml(
            r#"[ebpf]
enable = true
interfaces = ["lan0", "eth0.100"]
require = true
max_rules = 4096"#,
        );
        let result = crate::parse_native(&config).expect("config should load");
        let ebpf = &result.config.ebpf;
        assert!(ebpf.enable);
        assert_eq!(ebpf.interfaces, ["lan0", "eth0.100"]);
        assert!(ebpf.require);
        assert_eq!(ebpf.max_rules, 4096);
    }

    #[test]
    fn enabled_without_an_interface_cannot_require_attachment() {
        let error = parse_ebpf_error("[ebpf]\nenable = true\nrequire = true");
        assert!(error.contains("ebpf.require is true"), "{error}");
        assert!(error.contains("ebpf.interfaces is empty"), "{error}");
        assert!(error.contains("ebpf.local_tcp is false"), "{error}");
    }

    #[test]
    fn parses_local_tcp_and_local_only_scope() {
        for key in ["local_tcp", "local-tcp"] {
            let config = ebpf_toml(&format!("[ebpf]\nenable = true\n{key} = true"));
            let result = crate::parse_native(&config).expect("config should load");
            let ebpf = &result.config.ebpf;
            assert!(ebpf.local_tcp, "{key}");
            assert!(ebpf.local_tcp_requested(), "{key}");
            assert!(ebpf.any_attachment_requested(), "{key}");
            assert!(ebpf.interfaces.is_empty(), "{key}");
            assert!(!ebpf.attachment_requested(), "{key}");
        }
    }

    #[test]
    fn local_tcp_satisfies_require_without_interfaces() {
        let config = ebpf_toml("[ebpf]\nenable = true\nlocal_tcp = true\nrequire = true");
        assert!(crate::parse_native(&config).is_ok());
    }

    #[test]
    fn disabled_local_tcp_is_inert_with_a_warning() {
        let result = crate::parse_native(&ebpf_toml("[ebpf]\nenable = false\nlocal_tcp = true"))
            .expect("config should load");
        assert!(!result.config.ebpf.local_tcp_requested());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("local-output admission is inert")),
            "{:?}",
            result.warnings
        );
    }

    fn socket_flags(ebpf: &EbpfConfig, field: &str) -> (bool, bool) {
        match field {
            "udp_socket" => (ebpf.udp_socket, ebpf.udp_socket_requested()),
            "tcp_socket" => (ebpf.tcp_socket, ebpf.tcp_socket_requested()),
            other => panic!("unexpected socket field {other}"),
        }
    }

    #[test]
    fn parses_socket_delivery_and_alias() {
        for field in ["udp_socket", "tcp_socket"] {
            let alias = field.replace('_', "-");
            for key in [field, alias.as_str()] {
                let config = ebpf_toml(&format!(
                    "[tun]\nenable = true\n[ebpf]\nenable = true\n{key} = true"
                ));
                let result = crate::parse_native(&config).expect("config should load");
                let ebpf = &result.config.ebpf;
                let (set, requested) = socket_flags(ebpf, field);
                assert!(set && requested, "{key}");
                let other = if field == "udp_socket" {
                    "tcp_socket"
                } else {
                    "udp_socket"
                };
                assert!(!socket_flags(ebpf, other).1, "{key}");
                assert!(ebpf.any_attachment_requested(), "{key}");
                assert!(ebpf.interfaces.is_empty(), "{key}");
                assert!(!ebpf.local_tcp_requested(), "{key}");
                assert!(!ebpf.attachment_requested(), "{key}");
            }
        }
    }

    #[test]
    fn socket_delivery_satisfies_require_without_interfaces() {
        for field in ["udp_socket", "tcp_socket"] {
            let config = ebpf_toml(&format!(
                "[tun]\nenable = true\n[ebpf]\nenable = true\n{field} = true\nrequire = true"
            ));
            let result = crate::parse_native(&config).expect("config should load");
            assert!(socket_flags(&result.config.ebpf, field).1, "{field}");
        }
    }

    #[test]
    fn disabled_socket_delivery_is_inert_with_a_warning() {
        for (field, warning) in [
            ("udp_socket", "socket-based UDP delivery is inert"),
            ("tcp_socket", "socket-based TCP delivery is inert"),
        ] {
            let config = ebpf_toml(&format!(
                "[tun]\nenable = true\n[ebpf]\nenable = false\n{field} = true"
            ));
            let result = crate::parse_native(&config).expect("config should load");
            assert!(!socket_flags(&result.config.ebpf, field).1, "{field}");
            assert!(
                result.warnings.iter().any(|line| line.contains(warning)),
                "{field}: {:?}",
                result.warnings
            );
        }
    }

    #[test]
    fn socket_delivery_requires_an_enabled_tun_capture_switch() {
        for (field, code) in [
            ("udp_socket", "[ebpf-udp-socket-tun]"),
            ("tcp_socket", "[ebpf-tcp-socket-tun]"),
        ] {
            let missing = ebpf_toml(&format!("[ebpf]\nenable = true\n{field} = true"));
            let error = crate::parse_native(&missing)
                .expect_err("missing tun should be rejected")
                .to_string();
            assert!(
                error.contains(&format!("ebpf.{field} requires tun.enable = true")),
                "{field}: {error}"
            );
            assert!(error.contains(code), "{field}: {error}");

            let disabled = ebpf_toml(&format!(
                "[tun]\nenable = false\n[ebpf]\nenable = true\n{field} = true"
            ));
            let error = crate::parse_native(&disabled)
                .expect_err("disabled tun should be rejected")
                .to_string();
            assert!(error.contains(code), "{field}: {error}");
        }
    }

    #[test]
    fn rejects_non_boolean_socket_delivery() {
        for field in ["udp_socket", "tcp_socket"] {
            let config = ebpf_toml(&format!(
                "[tun]\nenable = true\n[ebpf]\nenable = true\n{field} = \"true\""
            ));
            assert!(crate::parse_native(&config).is_err(), "{field}");
        }
    }

    #[test]
    fn rejects_loopback_ebpf_interface() {
        let error = parse_ebpf_error("[ebpf]\nenable = true\ninterfaces = [\"lo\"]");
        assert!(error.contains("`lo`"), "{error}");
    }

    #[test]
    fn rejects_duplicate_ebpf_interfaces() {
        let error = parse_ebpf_error("[ebpf]\nenable = true\ninterfaces = [\"lan0\", \"lan0\"]");
        assert!(error.contains("duplicate interface"), "{error}");
    }

    #[test]
    fn rejects_tun_device_as_ebpf_interface() {
        let config = r#"version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[tun]
enable = true
device = "xudao0"
[ebpf]
enable = true
interfaces = ["xudao0"]
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let error = crate::parse_native(config)
            .expect_err("config should be rejected")
            .to_string();
        assert!(error.contains("configured TUN device"), "{error}");
    }

    #[test]
    fn rejects_invalid_ebpf_interface_names() {
        for (name, reason) in [("bad name", "space"), ("abcdefghijklmnop", "too long")] {
            let ebpf = format!("[ebpf]\nenable = true\ninterfaces = [\"{name}\"]");
            let error = parse_ebpf_error(&ebpf);
            assert!(
                error.contains("not a valid Linux interface name"),
                "{reason}: {error}"
            );
        }
    }

    #[test]
    fn validates_ebpf_max_rules_bounds() {
        let error = parse_ebpf_error("[ebpf]\nmax_rules = 0");
        assert!(error.contains("greater than zero"), "{error}");

        let error = parse_ebpf_error("[ebpf]\nmax_rules = 65537");
        assert!(error.contains("hard limit of 65536"), "{error}");

        let config = ebpf_toml("[ebpf]\nmax_rules = 65536");
        assert!(crate::parse_native(&config).is_ok());
    }

    #[test]
    fn warns_about_unknown_ebpf_keys() {
        let result = crate::parse_native(&ebpf_toml("[ebpf]\nfrobnicate = true"))
            .expect("config should load");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("unknown key `frobnicate` in ebpf")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn warns_when_disabled_ebpf_has_interfaces_or_require() {
        let result = crate::parse_native(&ebpf_toml(
            "[ebpf]\nenable = false\ninterfaces = [\"lan0\"]\nrequire = true",
        ))
        .expect("config should load");
        assert!(!result.config.ebpf.enable);
        assert_eq!(result.config.ebpf.interfaces, ["lan0"]);
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("interface list is inert")),
            "{:?}",
            result.warnings
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("requirement is inert")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn composed_overlay_warns_about_unknown_section_keys_without_values() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join("profile.yaml"),
            "mixed-port: 7890\nexternal-controller: 127.0.0.1:9090\nrules: ['MATCH,DIRECT']\n",
        )
        .expect("write profile");
        let secret = "dropin-hidden-value";
        std::fs::write(
            dir.path().join("config.toml"),
            format!(
                "version = 1\ninclude = \"profile.yaml\"\n\
                 [general]\nlog_leve = \"debug\"\n\
                 [dns]\nnameserver = [\"{secret}\"]\n\
                 [api]\nlistenn = \"{secret}\"\n"
            ),
        )
        .expect("write config");

        let loaded =
            crate::load_from_path(&dir.path().join("config.toml")).expect("compose config");
        for needle in [
            "general has unsupported keys: log_leve",
            "dns has unsupported keys: nameserver",
            "api has unsupported keys: listenn",
        ] {
            assert!(
                loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(needle)),
                "missing `{needle}` in {:?}",
                loaded.warnings
            );
        }
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains(secret)),
            "warnings leaked a value: {:?}",
            loaded.warnings
        );
    }

    #[test]
    fn standalone_toml_warns_about_unknown_dns_general_and_api_keys() {
        let config = r#"
version = 1
[general]
log_leve = "debug"
[api]
listen = "127.0.0.1:9090"
secrett = "private-value"
[dns]
strcit = true
nameserver = ["private-value"]
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let result = parse(config).expect("config should load");
        assert_eq!(
            result.warnings,
            [
                "dns has unsupported keys: nameserver, strcit",
                "general has unsupported keys: log_leve",
                "api has unsupported keys: secrett",
            ]
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("private-value")),
            "warnings leaked a value: {:?}",
            result.warnings
        );
    }

    #[test]
    fn binds_native_fake_filter_rule_sets() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("names.yaml"),
            "payload:\n  - '+.blocked.test'\n",
        )
        .expect("provider");
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[rule-providers.names]
type = "file"
behavior = "domain"
path = "names.yaml"
[dns]
enable = true
listen = "127.0.0.1:1053"
nameserver = ["1.1.1.1"]
fake_ip_filter = ["rule-set:names"]
[[rules]]
type = "match"
target = "DIRECT"
"#;
        let loaded = parse_at(config, Some(directory.path())).expect("native DNS rule-set");
        assert!(loaded.config.dns_rule_sets["names"].matches("a.blocked.test"));
        assert_eq!(loaded.config.rule_providers["names"].rule_count, 1);
    }
    #[test]
    fn native_groups_parse_disable_udp_and_underscore_alias() {
        let base = r#"
version = 1

[inbounds.mixed]
listen = "127.0.0.1:7890"

[[rules]]
type = "match"
target = "DIRECT"

[proxy-groups.Off]
type = "select"
proxies = ["DIRECT"]
disable-udp = true

[proxy-groups.On]
type = "select"
proxies = ["DIRECT"]
disable-udp = false
"#;
        let parsed = crate::parse_native(base).expect("native kebab group");
        assert!(parsed.config.groups["Off"].disable_udp);
        assert!(!parsed.config.groups["On"].disable_udp);

        let alias =
            crate::parse_native(&base.replace("disable-udp", "disable_udp")).expect("alias group");
        assert!(alias.config.groups["Off"].disable_udp);
        assert!(!alias.config.groups["On"].disable_udp);
    }
}
