use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use indexmap::{IndexMap, IndexSet};
use ipnet::IpNet;
use serde::Deserialize;
use xudao_common::vless::VlessUdpMode;
use xudao_rules::{Rule, RuleParseError};

use crate::dns_conf::{
    HostsValue, MIHOMO_DNS_CACHE_DEFAULT, NATIVE_DNS_CACHE_DEFAULT, expand_nameserver_policy,
    parse_fake_ip_filter_mode, parse_hosts, parse_servers, resolve_cache_size,
};
use crate::error::ConfigError;
use crate::fetch::{HttpCacheKind, http_provider_cache_path, resolve_path};
use crate::filter::CompiledFilter;
use crate::hysteria2::{Hysteria2PortHopping, Hysteria2Scalar};
use crate::model::{
    ApiConfig, CacheAlgorithm, Config, DIRECT, DnsConfig, DnsMode, EBPF_MAX_RULES_DEFAULT,
    EbpfConfig, ExternalControllerCors, FindProcessMode, GroupKind, HealthCheckConfig,
    HttpOutbound, Hysteria2Outbound, Inbound, InboundProtocols, LoadBalanceHashKey,
    LoadBalanceStrategy, LogLevel, Mode, Outbound, ProfileInput, ProxyGroup, ProxyProvider,
    ProxyProviderKind, REJECT, ShadowsocksOutbound, Socks5Outbound, StreamTransport,
    TrojanOutbound, TunConfig, VlessOutbound, VmessOutbound, WsOptions,
};
use crate::native;
use crate::provider_files::ProviderFiles;
use crate::provider_update::AutoMemberUsage;
use crate::providers::{
    ProviderSet, RuleProviderInput, normalize_headers, resolve_dns_rule_sets,
    warn_provider_interval,
};
use crate::smux::SmuxInput;
use crate::sniffer::{Frontend, SnifferInput, convert_sniffer};
#[cfg(feature = "ssh")]
use crate::ssh::{SshInput, invalid_ssh};
use crate::stream_transport::{
    GrpcTransportOptions, H2TransportOptions, HttpOptions, StringOrList,
};
use crate::vless;
use crate::{BuildResult, MAX_CONFIG_BYTES, warn_extra};

mod subscription;

const MAX_PROVIDER_PROXIES: usize = 100_000;
const MAX_PROVIDER_OVERRIDE_BYTES: usize = 1024;

/// Upper bound on rules compiled from `SUB-RULE` blocks. Every guarded entry
/// repeats its parent condition, so the expansion is bounded before it is built.
pub(crate) const MAX_SUB_RULE_RULES: usize = 100_000;
/// Bounds for mapped access policy inputs.
const MAX_ACCESS_USERS: usize = 256;
const MAX_ACCESS_CIDRS: usize = 1024;
const MAX_CUSTOM_LISTENERS: usize = 64;
const MAX_MAPPED_INBOUNDS: usize = 64;
const MAX_ACCESS_TEXT: usize = 4096;

#[derive(Deserialize)]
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
    authentication: serde_yaml_ng::Value,
    #[serde(default)]
    lan_allowed_ips: serde_yaml_ng::Value,
    #[serde(default)]
    lan_disallowed_ips: serde_yaml_ng::Value,
    #[serde(default)]
    skip_auth_prefixes: serde_yaml_ng::Value,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    ipv6: Option<bool>,
    #[serde(default)]
    unified_delay: Option<bool>,
    #[serde(default)]
    tcp_concurrent: Option<bool>,
    #[serde(default, deserialize_with = "crate::present")]
    adaptive_quic: Option<bool>,
    #[serde(default, deserialize_with = "crate::present")]
    geo_update_follow_mode: Option<bool>,
    #[serde(default, deserialize_with = "crate::present")]
    max_tcp_connections: Option<usize>,
    #[serde(default)]
    find_process_mode: Option<String>,
    #[serde(default)]
    keep_alive_idle: Option<u64>,
    #[serde(default)]
    keep_alive_interval: Option<u64>,
    #[serde(default)]
    interface_name: Option<String>,
    #[serde(default)]
    routing_mark: Option<u32>,
    #[serde(default)]
    external_controller: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    external_controller_cors: Option<MihomoCors>,
    #[serde(default)]
    profile: Option<ProfileInput>,
    #[serde(default)]
    geodata_mode: Option<bool>,
    #[serde(default)]
    geodata_loader: Option<String>,
    #[serde(default)]
    geo_auto_update: Option<bool>,
    #[serde(default)]
    geo_update_interval: Option<u64>,
    #[serde(default)]
    geox_url: BTreeMap<String, String>,
    #[serde(default, alias = "global_client_fingerprint")]
    global_client_fingerprint: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    proxies: Vec<MihomoProxy>,
    #[serde(default)]
    proxy_providers: BTreeMap<String, MihomoProxyProvider>,
    #[serde(default)]
    proxy_groups: Vec<MihomoGroup>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    sub_rules: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rule_providers: BTreeMap<String, RuleProviderInput>,
    #[serde(default)]
    dns: Option<MihomoDns>,
    #[serde(default)]
    hosts: BTreeMap<String, HostsValue>,
    #[serde(default)]
    tun: Option<MihomoTun>,
    /// Documented xudao extension; eBPF stays off unless explicitly enabled.
    #[serde(default)]
    ebpf: Option<MihomoEbpf>,
    #[serde(default)]
    sniffer: Option<SnifferInput>,
    #[serde(default)]
    listeners: Vec<serde_yaml_ng::Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoCors {
    #[serde(default)]
    allow_origins: Vec<String>,
    #[serde(default)]
    allow_private_network: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct MihomoGroup {
    pub(crate) name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pub(crate) proxies: Vec<String>,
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
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    exclude_filter: Option<String>,
    #[serde(default)]
    exclude_type: Option<String>,
    #[serde(default)]
    include_all: bool,
    #[serde(default)]
    include_all_proxies: bool,
    #[serde(default)]
    include_all_providers: bool,
    #[serde(default)]
    pub(crate) default_selected: Option<String>,
    #[serde(default)]
    empty_fallback: Option<String>,
    #[serde(default)]
    expected_status: Option<u16>,
    #[serde(default)]
    max_failed_times: Option<u32>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    hidden: bool,
    #[serde(default, alias = "disable_udp")]
    disable_udp: bool,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default)]
    hash_key: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoProxyProvider {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    header: BTreeMap<String, StringOrList>,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    exclude_filter: Option<String>,
    #[serde(default)]
    exclude_type: Option<String>,
    #[serde(default)]
    health_check: Option<MihomoHealthCheck>,
    #[serde(default)]
    proxy: Option<String>,
    // Chains every member through another outbound; distinct from `proxy`,
    // which selects how the subscription itself is downloaded.
    #[serde(default)]
    dialer_proxy: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    payload: Option<Vec<MihomoProxy>>,
    #[serde(default, rename = "override")]
    override_config: Option<MihomoProviderOverride>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoProviderOverride {
    #[serde(default)]
    additional_prefix: Option<String>,
    #[serde(default)]
    additional_suffix: Option<String>,
    #[serde(default)]
    udp: Option<bool>,
    // Kept untyped so a malformed value fails with a stable message that never
    // echoes the configured text. Only the reference spelling is recognized;
    // insecure variants stay warned and never weaken verification.
    #[serde(default)]
    skip_cert_verify: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    dialer_proxy: Option<serde_yaml_ng::Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoHealthCheck {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    lazy: Option<bool>,
    #[serde(default)]
    expected_status: Option<u16>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoWsOpts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, StringOrList>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

// Many mihomo proxy options are accepted for compatibility even when the
// corresponding runtime feature is not implemented yet.
#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoProxy {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_present_yaml_value")]
    ports: Option<serde_yaml_ng::Value>,
    #[serde(default, deserialize_with = "deserialize_present_yaml_value")]
    mport: Option<serde_yaml_ng::Value>,
    #[serde(default, deserialize_with = "deserialize_present_yaml_value")]
    hop_interval: Option<serde_yaml_ng::Value>,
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
    #[serde(default, rename = "alterId")]
    alter_id: Option<u32>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default, alias = "server-name", alias = "server_name")]
    servername: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    http_opts: Option<HttpOptions>,
    #[serde(default)]
    h2_opts: Option<H2TransportOptions>,
    #[serde(default)]
    grpc_opts: Option<GrpcTransportOptions>,
    #[serde(default)]
    ws_opts: Option<MihomoWsOpts>,
    #[serde(default)]
    ws_path: Option<String>,
    #[serde(default)]
    ws_headers: Option<BTreeMap<String, StringOrList>>,
    #[serde(
        default,
        alias = "reality_opts",
        alias = "reality",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    reality_opts: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default, alias = "client_fingerprint")]
    client_fingerprint: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_yaml_value")]
    fingerprint: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    obfs: Option<String>,
    #[serde(default)]
    obfs_password: Option<String>,
    #[serde(
        default,
        alias = "allow-insecure",
        alias = "allow_insecure",
        alias = "skip_cert_verify"
    )]
    skip_cert_verify: Option<bool>,
    #[serde(default)]
    udp: Option<bool>,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    plugin_opts: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    auth_str: Option<String>,
    // Bandwidth hints such as `50 Mbps` are accepted for compatibility.
    #[serde(default)]
    up: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    down: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    protocol_param: Option<String>,
    #[serde(default)]
    alpn: Option<serde_yaml_ng::Value>,
    #[serde(default, alias = "packet_encoding")]
    packet_encoding: Option<String>,
    #[serde(default)]
    global_padding: Option<bool>,
    #[serde(default)]
    authenticated_length: Option<bool>,
    #[serde(default)]
    disable_mtu_discovery: Option<bool>,
    #[serde(default)]
    smux: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    tfo: Option<bool>,
    #[serde(default)]
    mptcp: Option<bool>,
    #[serde(default)]
    ip_version: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoDns {
    #[serde(default, deserialize_with = "crate::present")]
    enable: Option<bool>,
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    ipv6: Option<bool>,
    #[serde(default)]
    enhanced_mode: Option<String>,
    #[serde(default)]
    fake_ip_range: Option<String>,
    #[serde(default, alias = "fake_ip_range6", deserialize_with = "crate::present")]
    fake_ip_range6: Option<String>,
    #[serde(default, deserialize_with = "deserialize_dns_string")]
    fake_ip_filter_mode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    fake_ip_filter: Vec<String>,
    #[serde(default)]
    use_hosts: Option<bool>,
    #[serde(default)]
    use_system_hosts: Option<bool>,
    #[serde(default)]
    respect_rules: bool,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    default_nameserver: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    proxy_server_nameserver: Vec<String>,
    #[serde(default)]
    nameserver: Vec<String>,
    #[serde(default)]
    fallback: Vec<String>,
    #[serde(
        default,
        alias = "fallback_lazy_query",
        deserialize_with = "crate::present"
    )]
    fallback_lazy_query: Option<bool>,
    #[serde(default)]
    nameserver_policy: IndexMap<String, StringOrList>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    direct_nameserver: Vec<String>,
    #[serde(default)]
    direct_nameserver_follow_policy: Option<bool>,
    #[serde(default)]
    prefer_h3: Option<bool>,
    #[serde(default)]
    cache_algorithm: Option<String>,
    #[serde(default, alias = "cache-size")]
    cache_max_size: Option<i64>,
    #[serde(default)]
    fallback_filter: Option<MihomoFallbackFilter>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

/// Raw `dns.fallback-filter` section shared by the YAML, TOML and native
/// overlay frontends.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct MihomoFallbackFilter {
    #[serde(default)]
    geoip: Option<bool>,
    #[serde(default, alias = "geoip_code")]
    geoip_code: Option<String>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    geosite: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    ipcidr: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_dns_list")]
    domain: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

impl MihomoFallbackFilter {
    /// Validate this section into the shared DNS model.
    pub(crate) fn into_config(
        self,
        warnings: &mut Vec<String>,
    ) -> Result<crate::model::FallbackFilterConfig, ConfigError> {
        crate::warn_extra(warnings, "dns.fallback-filter", &self.extra);
        crate::dns_conf::parse_fallback_filter(crate::dns_conf::RawFallbackFilter {
            geoip: self.geoip,
            geoip_code: self.geoip_code,
            geosite: self.geosite,
            ipcidr: self.ipcidr,
            domain: self.domain,
        })
    }
}

// YAML coerces scalars such as `false` into strings when decoding String directly.
// The untagged input preserves their types, including in an overridden YAML field.
fn deserialize_dns_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match StringOrList::deserialize(deserializer)? {
        StringOrList::One(value) => Ok(Some(value)),
        StringOrList::Many(_) => Err(serde::de::Error::custom("expected a string")),
    }
}

fn deserialize_dns_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    match StringOrList::deserialize(deserializer)? {
        StringOrList::Many(values) => Ok(values),
        StringOrList::One(_) => Err(serde::de::Error::custom("expected a list of strings")),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct MihomoTun {
    #[serde(default)]
    enable: bool,
    #[serde(default, alias = "name")]
    device: Option<String>,
    #[serde(default)]
    stack: Option<String>,
    #[serde(default)]
    auto_route: Option<bool>,
    #[serde(default)]
    auto_redirect: Option<bool>,
    #[serde(default)]
    auto_detect_interface: Option<bool>,
    #[serde(default)]
    strict_route: Option<bool>,
    #[serde(default)]
    dns_hijack: Vec<String>,
    #[serde(default)]
    route_exclude_address: Vec<String>,
    #[serde(default)]
    route_address: Vec<String>,
    #[serde(default)]
    include_interface: Vec<String>,
    #[serde(default)]
    exclude_interface: Vec<String>,
    #[serde(default)]
    include_uid: Vec<u32>,
    #[serde(default)]
    include_uid_range: Vec<String>,
    #[serde(default)]
    exclude_uid: Vec<u32>,
    #[serde(default)]
    exclude_uid_range: Vec<String>,
    #[serde(default)]
    include_mac_address: Vec<String>,
    #[serde(default)]
    exclude_mac_address: Vec<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct MihomoEbpf {
    #[serde(default, deserialize_with = "crate::present")]
    enable: Option<bool>,
    #[serde(default)]
    interfaces: Vec<String>,
    #[serde(default, alias = "local-tcp")]
    local_tcp: bool,
    #[serde(default, alias = "udp-socket", deserialize_with = "crate::present")]
    udp_socket: Option<bool>,
    #[serde(default, alias = "tcp-socket", deserialize_with = "crate::present")]
    tcp_socket: Option<bool>,
    #[serde(default)]
    require: bool,
    #[serde(default, alias = "max-rules")]
    max_rules: Option<u32>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Deserialize)]
struct MihomoProviderDocument {
    proxies: Vec<MihomoProxy>,
}

#[derive(Default)]
struct ProxyStats {
    skipped: BTreeMap<String, usize>,
    ignored_fields: BTreeMap<String, usize>,
    skip_cert_verify: usize,
    reality_skip_cert_verify: usize,
    vless_packet_addr: usize,
    http_udp: usize,
    smux_warnings: BTreeMap<String, usize>,
}

impl ProxyStats {
    fn skip(&mut self, kind: impl Into<String>) {
        *self.skipped.entry(kind.into()).or_default() += 1;
    }

    fn ignore(&mut self, field: impl Into<String>) {
        *self.ignored_fields.entry(field.into()).or_default() += 1;
    }

    fn finish(self, warnings: &mut Vec<String>) {
        for (kind, count) in self.skipped {
            warnings.push(format!(
                "skipped {count} proxy node(s) of unsupported kind: {kind}"
            ));
        }
        if !self.ignored_fields.is_empty() {
            let mut fields: Vec<String> = self
                .ignored_fields
                .iter()
                .map(|(field, count)| format!("{field} ({count})"))
                .collect();
            if fields.len() > 20 {
                fields.truncate(20);
                fields.push("...".to_string());
            }
            warnings.push(format!(
                "ignored unsupported proxy fields: {}",
                fields.join(", ")
            ));
        }
        if self.skip_cert_verify > 0 {
            warnings.push(format!(
                "{} proxy node(s) enable skip-cert-verify; TLS certificate verification is disabled for them",
                self.skip_cert_verify
            ));
        }
        if self.reality_skip_cert_verify > 0 {
            warnings.push(format!(
                "{} VLESS REALITY proxy node(s) set skip-cert-verify: true. Remove this setting. REALITY peer authentication is always required [vless-reality-skip-cert-verify]",
                self.reality_skip_cert_verify
            ));
        }
        if self.vless_packet_addr > 0 {
            warnings.push(format!(
                "{} VLESS proxy node(s) select the unsupported packetaddr encoding. Only TCP is available for these nodes [vless-packetaddr-tcp-only]",
                self.vless_packet_addr
            ));
        }
        for (warning, count) in self.smux_warnings {
            warnings.push(format!("{warning} ({count} proxy node(s))"));
        }
        if self.http_udp > 0 {
            warnings.push(format!(
                "{} HTTP proxy node(s) set udp: true. The HTTP outbound uses TCP CONNECT only and rejects UDP flows",
                self.http_udp
            ));
        }
    }
}

impl MihomoConfig {
    /// Merge declarations before conversion so discarded entries cannot open
    /// files, affect bootstrap, or contribute provider dependencies.
    fn overlay(
        &mut self,
        native: &mut native::NativeConfig,
        ignored_group_defaults: &mut BTreeSet<String>,
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        if self.extra.contains_key("include") {
            return Err(native::include_error());
        }
        let general = &mut native.general;
        self.mode = general.mode.take().or(self.mode.take());
        self.log_level = general.log_level.take().or(self.log_level.take());
        self.max_tcp_connections = general.max_tcp_connections.or(self.max_tcp_connections);
        // An explicit native `false` must override an inherited YAML `true` (ADR 0047).
        self.adaptive_quic = general.adaptive_quic.or(self.adaptive_quic);
        self.geo_update_follow_mode = general
            .geo_update_follow_mode
            .or(self.geo_update_follow_mode);
        self.interface_name = general.interface_name.take().or(self.interface_name.take());
        if let Some(value) = general.find_process_mode.take() {
            native::parse_find_process_mode(&value)?;
            self.find_process_mode = Some(value);
        }
        if let Some(api) = native.api.take() {
            if let Some(listen) = api.listen {
                native::parse_socket_addr(&listen, "api.listen")?;
                self.external_controller = Some(listen);
            } else if self.external_controller.is_none() {
                return Err(ConfigError::Invalid("api.listen is required".into()));
            }
            self.secret = api.secret.or(self.secret.take());
        }
        self.profile
            .get_or_insert_default()
            .overlay(std::mem::take(&mut native.profile));
        if let Some(sniffer) = native.sniffer.take() {
            self.sniffer.get_or_insert_default().overlay(sniffer);
        }
        if let Some(tun) = native.tun.take() {
            for key in tun.extra.keys() {
                warnings.push(format!("unknown key `{key}` in tun"));
            }
            let yaml = self.tun.get_or_insert_default();
            yaml.enable = tun.enable.unwrap_or(yaml.enable);
            yaml.device = tun.device.or(yaml.device.take());
            yaml.stack = tun.stack.or(yaml.stack.take());
            yaml.auto_route = tun.auto_route.or(yaml.auto_route);
            yaml.auto_redirect = tun.auto_redirect.or(yaml.auto_redirect);
            yaml.auto_detect_interface = tun.auto_detect_interface.or(yaml.auto_detect_interface);
            yaml.strict_route = tun.strict_route.or(yaml.strict_route);
            yaml.mtu = tun.mtu.or(yaml.mtu);
            if let Some(entries) = tun.dns_hijack {
                yaml.dns_hijack = entries;
            }
            if let Some(entries) = tun.route_exclude_address {
                yaml.route_exclude_address = entries;
            }
            if let Some(entries) = tun.route_address {
                yaml.route_address = entries;
            }
            if let Some(entries) = tun.include_interface {
                yaml.include_interface = entries;
            }
            if let Some(entries) = tun.exclude_interface {
                yaml.exclude_interface = entries;
            }
            if let Some(entries) = tun.include_uid {
                yaml.include_uid = entries;
            }
            if let Some(entries) = tun.include_uid_range {
                yaml.include_uid_range = entries;
            }
            if let Some(entries) = tun.exclude_uid {
                yaml.exclude_uid = entries;
            }
            if let Some(entries) = tun.exclude_uid_range {
                yaml.exclude_uid_range = entries;
            }
            if let Some(entries) = tun.include_mac_address {
                yaml.include_mac_address = entries;
            }
            if let Some(entries) = tun.exclude_mac_address {
                yaml.exclude_mac_address = entries;
            }
        }
        if let Some(ebpf) = native.ebpf.take() {
            for key in ebpf.extra.keys() {
                warnings.push(format!("unknown key `{key}` in ebpf"));
            }
            let yaml = self.ebpf.get_or_insert_default();
            yaml.enable = ebpf.enable.or(yaml.enable);
            yaml.local_tcp = ebpf.local_tcp.unwrap_or(yaml.local_tcp);
            yaml.udp_socket = ebpf.udp_socket.or(yaml.udp_socket);
            yaml.tcp_socket = ebpf.tcp_socket.or(yaml.tcp_socket);
            yaml.require = ebpf.require.unwrap_or(yaml.require);
            yaml.max_rules = ebpf.max_rules.or(yaml.max_rules);
            if let Some(interfaces) = ebpf.interfaces {
                yaml.interfaces = interfaces;
            }
        }
        self.overlay_dns(std::mem::take(&mut native.dns));
        self.overlay_entries(native, ignored_group_defaults, warnings)
    }

    fn overlay_dns(&mut self, dns: native::NativeDns) {
        if self.dns.is_none() && !dns.has_values() {
            return;
        }
        // An existing YAML dns section defaults to enabled. A native section
        // without a YAML counterpart retains the native disabled default.
        let yaml = self.dns.get_or_insert_with(|| MihomoDns {
            enable: Some(false),
            // A section synthesized only for native overlay fields follows the
            // native default unless the overlay sets a size explicitly.
            cache_max_size: Some(NATIVE_DNS_CACHE_DEFAULT as i64),
            ..MihomoDns::default()
        });
        let native_cache_max_size = dns.cache_max_size.map(|value| {
            if value == 0 {
                NATIVE_DNS_CACHE_DEFAULT as i64
            } else {
                value
            }
        });
        yaml.enable = dns.enable.or(yaml.enable);
        yaml.strict = dns.strict.unwrap_or(yaml.strict);
        yaml.respect_rules = dns.respect_rules.unwrap_or(yaml.respect_rules);
        yaml.listen = dns.listen.or(yaml.listen.take());
        yaml.enhanced_mode = dns.mode.or(yaml.enhanced_mode.take());
        yaml.ipv6 = dns.ipv6.or(yaml.ipv6);
        yaml.fake_ip_range = dns.fake_ip_range.or(yaml.fake_ip_range.take());
        yaml.fake_ip_range6 = dns.fake_ip_range6.or(yaml.fake_ip_range6.take());
        yaml.fake_ip_filter_mode = dns.fake_ip_filter_mode.or(yaml.fake_ip_filter_mode.take());
        if let Some(filter) = dns.fake_ip_filter {
            yaml.fake_ip_filter = filter;
        }
        yaml.use_hosts = dns.use_hosts.or(yaml.use_hosts);
        yaml.use_system_hosts = dns.use_system_hosts.or(yaml.use_system_hosts);
        yaml.cache_algorithm = dns.cache_algorithm.or(yaml.cache_algorithm.take());
        yaml.cache_max_size = native_cache_max_size.or(yaml.cache_max_size.take());
        yaml.prefer_h3 = dns.prefer_h3.or(yaml.prefer_h3);
        if let Some(servers) = dns.nameservers {
            yaml.nameserver = servers;
        }
        if let Some(servers) = dns.fallback {
            yaml.fallback = servers;
        }
        yaml.fallback_lazy_query = dns.fallback_lazy_query.or(yaml.fallback_lazy_query);
        yaml.fallback_filter = dns.fallback_filter.or(yaml.fallback_filter.take());
        if let Some(servers) = dns.default_nameservers {
            yaml.default_nameserver = servers;
        }
        if let Some(servers) = dns.proxy_server_nameservers {
            yaml.proxy_server_nameserver = servers;
        }
        if let Some(servers) = dns.direct_nameservers {
            yaml.direct_nameserver = servers;
        }
        if dns.hosts.is_empty() {
            return;
        }
        let hosts: BTreeSet<_> = dns
            .hosts
            .keys()
            .map(|key| crate::dns_conf::host_key(key))
            .collect();
        self.hosts
            .retain(|key, _| !hosts.contains(&crate::dns_conf::host_key(key)));
        self.hosts.extend(dns.hosts);
    }

    fn overlay_entries(
        &mut self,
        native: &mut native::NativeConfig,
        ignored_group_defaults: &mut BTreeSet<String>,
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        for name in native.inbounds.keys() {
            match name.to_ascii_lowercase().as_str() {
                "mixed" => self.mixed_port = None,
                "http" => self.port = None,
                "socks" => self.socks_port = None,
                _ => {}
            }
        }
        if !native.outbounds.is_empty() {
            let names: BTreeSet<_> = native
                .outbounds
                .keys()
                .map(|name| name.to_ascii_lowercase())
                .collect();
            self.proxies
                .retain(|proxy| !names.contains(&proxy.name.to_ascii_lowercase()));
        }
        let groups = native::convert_groups(
            std::mem::take(&mut native.proxy_groups),
            ignored_group_defaults,
            warnings,
        )?;
        let names: BTreeSet<_> = groups
            .keys()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        if !names.is_empty() {
            self.proxy_groups
                .retain(|group| !names.contains(&group.name.to_ascii_lowercase()));
        }
        self.proxy_groups.extend(groups.into_values().map(|group| {
            MihomoGroup {
                name: group.name,
                kind: group.kind.as_str().into(),
                proxies: group.members,
                default_selected: group.default_selected,
                url: group.url,
                interval: group.interval_secs,
                tolerance: group.tolerance_ms,
                max_failed_times: group.max_failed_times,
                hidden: group.hidden,
                disable_udp: group.disable_udp,
                // `convert_groups` already resolved the native defaults and
                // rejected invalid combinations. Carry them only for
                // load-balance groups so re-expansion keeps the native policy
                // without warning about options on other group kinds.
                strategy: (group.kind == GroupKind::LoadBalance)
                    .then(|| group.strategy.as_str().to_owned()),
                hash_key: (group.kind == GroupKind::LoadBalance
                    && group.hash_key != LoadBalanceHashKey::Destination)
                    .then(|| group.hash_key.as_str().to_owned()),
                ..MihomoGroup::default()
            }
        }));
        self.rule_providers.extend(native::convert_rule_providers(
            std::mem::take(&mut native.rule_providers),
            warnings,
        )?);
        Ok(())
    }
}

#[cfg(test)]
fn parse(text: &str) -> Result<BuildResult, ConfigError> {
    parse_at(text, None)
}

#[cfg(test)]
pub(crate) fn parse_at(text: &str, base: Option<&Path>) -> Result<BuildResult, ConfigError> {
    parse_with_files(text, None, base, &mut ProviderFiles::load(None)).map(|(result, _)| result)
}

pub(crate) fn parse_with_files(
    text: &str,
    overlay: Option<&crate::load::NativeOverlay>,
    base: Option<&Path>,
    files: &mut ProviderFiles<'_>,
) -> Result<(BuildResult, Vec<MihomoGroup>), ConfigError> {
    let mut raw: MihomoConfig = crate::yaml::load(text).map_err(|error| match overlay {
        Some(overlay) => ConfigError::Invalid(format!(
            "failed to parse included YAML config {}: {error} [config-parse]",
            overlay.include_path.display()
        )),
        None => error.into_config_error(),
    })?;
    let mut warnings = Vec::new();
    // A DNS section supplied entirely by a TOML overlay keeps native defaults.
    let yaml_dns = raw.dns.is_some();
    let yaml_names = raw.proxy_groups.iter().map(|group| &group.name);
    let (native, group_order, native_group_names) = if let Some(overlay) = overlay {
        let mut native = native::parse_input(&overlay.toml, true, files, &mut warnings)?;
        let native_group_names: BTreeSet<String> = native
            .group_names()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        // Keep the original slot but use the replacement's spelling. Leave expansion
        // and duplicate validation to the effective declarations below.
        let group_order = yaml_names
            .chain(native.group_names())
            .map(|name| (name.to_ascii_lowercase(), name))
            .collect::<IndexMap<_, _>>()
            .into_values()
            .cloned()
            .collect();
        raw.overlay(
            &mut native,
            &mut files.ignored_group_defaults,
            &mut warnings,
        )?;
        for path in [
            &mut native.general.geoip_path,
            &mut native.general.geosite_path,
        ]
        .into_iter()
        .flatten()
        {
            *path = resolve_path(base, path);
        }
        (native, group_order, native_group_names)
    } else {
        (
            native::NativeConfig::default(),
            yaml_names.cloned().collect(),
            BTreeSet::new(),
        )
    };
    files.inputs.get_mut().native_group_names = native_group_names;
    crate::load::validate_max_tcp_connections(raw.max_tcp_connections)?;
    let interface_name =
        crate::load::outbound_interface_name(raw.interface_name, files.embedded())?;
    if files.embedded() && raw.extra.contains_key("routing_mark") {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support routing marks".into(),
        ));
    }
    // Check every effective declaration before opening even the first provider.
    let proxies = raw
        .proxy_providers
        .iter()
        .map(|(name, p)| (HttpCacheKind::Proxy, name, &p.kind, &p.url, &p.path));
    let rules = raw
        .rule_providers
        .iter()
        .map(|(name, p)| (HttpCacheKind::Rule, name, &p.kind, &p.url, &p.path));
    for (cache_kind, name, kind, url, path) in proxies.chain(rules) {
        files.check_definition(kind, url.is_some())?;
        if let Some(overlay) = overlay
            && kind.eq_ignore_ascii_case("http")
        {
            let cache =
                http_provider_cache_path(base, cache_kind, path.as_deref(), url.as_deref(), name)?;
            overlay
                .check_cache_path(&cache)
                .map_err(|error| ConfigError::Invalid(format!("{error} [{}]", error.code())))?;
        }
    }
    if files.embedded()
        && raw.tun.as_ref().is_some_and(|tun| {
            !tun.route_exclude_address.is_empty()
                || !tun.route_address.is_empty()
                || !tun.include_interface.is_empty()
                || !tun.exclude_interface.is_empty()
                || !tun.include_uid.is_empty()
                || !tun.include_uid_range.is_empty()
                || !tun.exclude_uid.is_empty()
                || !tun.exclude_uid_range.is_empty()
                || !tun.include_mac_address.is_empty()
                || !tun.exclude_mac_address.is_empty()
                || tun.extra.iter().any(|(key, value)| {
                    crate::load::vpn_route_key(key)
                        && !value.as_sequence().is_some_and(Vec::is_empty)
                })
        })
    {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support configured TUN routes".into(),
        ));
    }
    warn_extra(&mut warnings, "top-level mihomo config", &raw.extra);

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
    let find_process_mode = match raw.find_process_mode.as_deref() {
        Some(value) => match FindProcessMode::parse(value) {
            Some(mode) => Some(mode),
            None => {
                warnings.push(format!(
                    "unknown find-process-mode `{value}`; process matching mode is ignored"
                ));
                None
            }
        },
        None => None,
    };

    let external_controller_cors = raw.external_controller_cors.map(|cors| {
        warn_extra(&mut warnings, "external-controller-cors", &cors.extra);
        ExternalControllerCors {
            allow_origins: cors.allow_origins,
            allow_private_network: cors.allow_private_network,
        }
    });
    let profile = raw.profile.unwrap_or_default().finish(&mut warnings);
    files.load_selections(profile.store_selected, &mut warnings);
    if raw
        .geox_url
        .keys()
        .any(|key| !matches!(key.as_str(), "geoip" | "geosite" | "mmdb" | "asn"))
    {
        warnings.push("geox-url contains an unknown key".to_owned());
    }

    let allow_lan = raw.allow_lan.unwrap_or(false);
    let bind = choose_bind(raw.bind_address.as_deref(), allow_lan);
    let mut inbounds = Vec::new();
    if let Some(port) = raw.mixed_port.filter(|port| *port != 0) {
        inbounds.push(make_inbound("mixed", bind, port, InboundProtocols::MIXED)?);
    }
    if let Some(port) = raw.port.filter(|port| *port != 0) {
        inbounds.push(make_inbound("http", bind, port, InboundProtocols::HTTP)?);
    }
    if let Some(port) = raw.socks_port.filter(|port| *port != 0) {
        inbounds.push(make_inbound("socks", bind, port, InboundProtocols::SOCKS)?);
    }
    inbounds.extend(native::convert_inbounds(native.inbounds, &mut warnings)?);
    let tun = convert_tun(raw.tun, &mut warnings)?;

    let mut stats = ProxyStats::default();
    let global_client_fingerprint = raw.global_client_fingerprint.as_ref();
    let mut outbounds = native::convert_outbounds(native.outbounds, base, files, &mut warnings)?;
    for proxy in raw.proxies {
        let name = proxy.name.clone();
        require_proxy_name(&name, "proxy")?;
        if is_reserved(&name) {
            return Err(ConfigError::Invalid(format!(
                "proxy name `{name}` is reserved"
            )));
        }
        if outbounds
            .keys()
            .any(|existing| existing.eq_ignore_ascii_case(&name))
        {
            return Err(ConfigError::Invalid(format!(
                "duplicate proxy name `{name}`"
            )));
        }
        let key_file_base = if files.embedded() { None } else { base };
        let udp = proxy.udp;
        if let Some(outbound) = convert_proxy(
            proxy,
            key_file_base,
            global_client_fingerprint,
            &mut stats,
            &mut warnings,
        )? {
            files.record_outbound_udp(&name, udp);
            stats.skip_cert_verify += usize::from(outbound.skips_certificate_verification());
            outbounds.insert(name, outbound);
        } else if name.eq_ignore_ascii_case("GLOBAL") {
            // Dropping the declared leaf would silently reveal the runtime
            // selector, so the unsafe configuration fails closed instead.
            return Err(skipped_global());
        }
    }

    if overlay.is_some() {
        let mut names = crate::load::RouteNames::new(&outbounds)?;
        for group in &raw.proxy_groups {
            names.add_group(&group.name)?;
        }
    }
    // Capture usable top-level nodes before provider conversion so
    // `include-all-proxies` never adopts subscription nodes, and so provider
    // updates can replay the same snapshot from the accepted source.
    let auto_proxies = raw
        .proxy_groups
        .iter()
        .any(|group| group.include_all || group.include_all_proxies);
    let auto_providers = raw
        .proxy_groups
        .iter()
        .any(|group| group.include_all || group.include_all_providers);
    let needs_exclude = raw
        .proxy_groups
        .iter()
        .any(|group| group.exclude_type.is_some());
    let top_level_proxies: Vec<String> = if auto_proxies {
        outbounds
            .keys()
            .filter(|name| !is_reserved(name))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let mut auto_budget = AutoMemberBudget::default();
    let mut outbound_types = BTreeMap::new();
    let mut group_kinds = BTreeMap::new();
    if auto_proxies || auto_providers || needs_exclude {
        if needs_exclude {
            outbound_types = outbound_type_names(&outbounds);
            group_kinds = group_kinds_by_name(&raw.proxy_groups);
        }
        normalize_groups(
            &mut raw.proxy_groups,
            &raw.proxy_providers,
            &top_level_proxies,
            &outbound_types,
            &group_kinds,
            &mut auto_budget,
        )?;
    }
    files.inputs.get_mut().top_level_proxies = top_level_proxies;
    let mut dns = convert_dns(raw.dns, raw.hosts, yaml_dns, &mut warnings)?;
    if dns.mode == DnsMode::FakeIp && dns.fake_ip_range6.is_some() && raw.ipv6 == Some(false) {
        if dns.fake_ip_disable_v4 {
            return Err(ConfigError::Invalid(
                "IPv6-only fake-IP requires global IPv6".into(),
            ));
        }
        dns.ipv6 = false;
    }
    dns.validate_strict()?;
    files.set_download_policy(
        tun.as_ref().is_some_and(|tun| tun.enable)
            || inbounds.iter().any(|inbound| inbound.transparent),
        dns.strict,
    );
    if files.needs_routed_bootstrap_config()
        && (raw
            .proxy_providers
            .values()
            .any(|provider| provider.proxy.is_some() || (dns.strict && provider.url.is_some()))
            || raw
                .rule_providers
                .values()
                .any(|provider| provider.proxy.is_some() || (dns.strict && provider.url.is_some())))
    {
        let (groups, startup_pending_dns_groups) = bootstrap_groups(
            &raw.proxy_groups,
            &raw.proxy_providers,
            &outbounds,
            files.selections.as_ref(),
        );
        files.set_bootstrap_config(
            Config {
                inbounds: inbounds.clone(),
                outbounds: outbounds.clone(),
                groups,
                startup_pending_dns_groups,
                mode,
                log_level,
                find_process_mode,
                profile: profile.clone(),
                geoip_path: native.general.geoip_path.clone(),
                geosite_path: native.general.geosite_path.clone(),
                dns: dns.clone(),
                tun: tun.clone(),
                tcp_concurrent: raw.tcp_concurrent,
                keep_alive_idle_secs: raw.keep_alive_idle,
                keep_alive_interval_secs: raw.keep_alive_interval,
                ..Config::default()
            },
            base,
        );
    }

    let proxy_providers = convert_proxy_providers(
        raw.proxy_providers,
        base,
        files,
        global_client_fingerprint,
        &mut outbounds,
        &mut stats,
        &mut warnings,
    )?;

    let mut groups: BTreeMap<String, ProxyGroup> = BTreeMap::new();
    if needs_exclude {
        // Provider nodes are now typed; extend the top-level map instead of
        // rebuilding every lowercased name.
        for provider in proxy_providers.values() {
            for node in &provider.nodes {
                if let Some(outbound) = outbounds.get(node) {
                    outbound_types.insert(node.to_ascii_lowercase(), outbound_type_name(outbound));
                }
            }
        }
        refilter_explicit_types(&mut raw.proxy_groups, &outbound_types, &group_kinds);
    }
    let outbound_types = needs_exclude.then_some(&outbound_types);
    for group in &raw.proxy_groups {
        let expanded = expand_group(
            group,
            &proxy_providers,
            outbound_types,
            files.inputs.get_mut(),
            &mut warnings,
            &mut auto_budget,
        )?;
        if groups
            .keys()
            .any(|existing| existing.eq_ignore_ascii_case(&expanded.name))
        {
            return Err(ConfigError::Invalid(format!(
                "duplicate proxy group name `{}`",
                expanded.name
            )));
        }
        if group.default_selected.is_some() && expanded.default_selected.is_none() {
            files.ignored_group_defaults.insert(expanded.name.clone());
        }
        groups.insert(expanded.name.clone(), expanded);
    }
    files.inputs.get_mut().auto_usage = auto_budget.finish();

    let mut providers = ProviderSet::load(raw.rule_providers, base, files, &mut warnings)?;
    let rules = match native.rules {
        Some(rules) => native::convert_rules(rules, &mut providers, files)?,
        None => convert_rules(&raw.rules, &mut providers, files, &raw.sub_rules)?,
    };
    let dns_rule_sets = resolve_dns_rule_sets(&mut dns, &mut providers, files, &mut warnings)?;

    providers.validate_unused(files)?;
    let rule_providers = providers.metadata();
    let rule_provider_caches = providers.refresh_specs();
    let default_ebpf_enable = !files.embedded() && EbpfConfig::DEFAULT_ENABLE;
    let ebpf = convert_ebpf(raw.ebpf, default_ebpf_enable, &mut warnings);
    let sniffer = convert_sniffer(raw.sniffer, &mut warnings, Frontend::Mihomo)?;

    let controller = raw
        .external_controller
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let api = match controller {
        Some(value) => Some(ApiConfig {
            listen: parse_controller_addr(value)?,
            secret: raw.secret.filter(|value| !value.is_empty()),
        }),
        None => {
            if raw.secret.is_some() {
                warnings.push("`secret` is set but `external-controller` is missing".to_string());
            }
            None
        }
    };

    stats.finish(&mut warnings);

    let default_listener_ip = bind.parse::<IpAddr>().map_err(|error| {
        ConfigError::Invalid(format!("bind-address is not a literal IP: {error}"))
    })?;
    let mut config = Config {
        mode,
        log_level,
        api,
        inbounds,
        outbounds,
        groups,
        group_order,
        rules,
        routing: native.routing.unwrap_or_default(),
        policies: native.policies.unwrap_or_default(),
        isolated_udp_disabled: std::mem::take(&mut files.isolated_udp_disabled),
        dns,
        dns_rule_sets,
        proxy_providers,
        rule_providers,
        rule_provider_caches,
        tun,
        ebpf,
        sniffer,
        ipv6: raw.ipv6.unwrap_or(false),
        unified_delay: raw.unified_delay,
        tcp_concurrent: raw.tcp_concurrent,
        adaptive_quic: raw.adaptive_quic.unwrap_or(false),
        geo_update_follow_mode: raw.geo_update_follow_mode.unwrap_or(false),
        max_tcp_connections: raw.max_tcp_connections,
        find_process_mode,
        keep_alive_idle_secs: raw.keep_alive_idle,
        keep_alive_interval_secs: raw.keep_alive_interval,
        allow_lan,
        bind_address: raw.bind_address.filter(|value| !value.trim().is_empty()),
        external_controller_cors,
        profile,
        geoip_path: native.general.geoip_path,
        geosite_path: native.general.geosite_path,
        geodata_mode: raw.geodata_mode,
        geodata_loader: raw.geodata_loader,
        geo_auto_update: raw.geo_auto_update,
        geo_update_interval_hours: raw.geo_update_interval,
        geox_url: raw.geox_url,
        interface_name,
        routing_mark: raw.routing_mark,
        ..Config::default()
    };
    let unsupported_inbound_access = apply_inbound_access(
        &mut config,
        &raw.authentication,
        &raw.skip_auth_prefixes,
        &raw.lan_allowed_ips,
        &raw.lan_disallowed_ips,
        &raw.listeners,
        default_listener_ip,
        files.embedded(),
        &mut warnings,
    )?;
    if config.inbounds.is_empty() && !files.embedded() {
        return Err(ConfigError::Invalid(
            "mihomo config enables no inbound listener".to_string(),
        ));
    }
    config.ensure_builtins();

    Ok((
        BuildResult {
            config,
            warnings,
            unsupported_inbound_access,
        },
        raw.proxy_groups,
    ))
}

fn rule_set_hint(error: &RuleParseError) -> Option<String> {
    matches!(error, RuleParseError::UnsupportedType(kind) if kind.eq_ignore_ascii_case("RULE-SET"))
        .then(|| {
            "RULE-SET inside a logical condition is not supported; use a top-level \
             RULE-SET or a SUB-RULE entry [rule-set-condition]"
                .to_string()
        })
}

fn convert_rules(
    entries: &[String],
    providers: &mut ProviderSet,
    files: &ProviderFiles<'_>,
    sub_rules: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<Rule>, ConfigError> {
    let mut rules = Vec::with_capacity(entries.len());
    let mut sub_rule_bytes = 0usize;
    let mut guarded_rules = 0usize;
    for (index, rule) in entries.iter().enumerate() {
        let fields: Vec<&str> = rule.split(',').map(str::trim).collect();
        if fields
            .first()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("SUB-RULE"))
        {
            convert_sub_rule(
                index,
                rule,
                sub_rules,
                providers,
                files,
                &mut rules,
                &mut sub_rule_bytes,
                &mut guarded_rules,
            )?;
            continue;
        }
        if fields
            .first()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("RULE-SET"))
        {
            if fields.len() != 3 && fields.len() != 4 {
                return Err(ConfigError::Invalid(format!(
                    "rule {} (`{rule}`): RULE-SET expects 3 or 4 fields",
                    index + 1
                )));
            }
            if fields[1].is_empty() || fields[2].is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "rule {} (`{rule}`): RULE-SET provider and target must not be empty",
                    index + 1
                )));
            }
            let no_resolve = match fields.get(3) {
                None => false,
                Some(value) if value.eq_ignore_ascii_case("no-resolve") => true,
                Some(_) => {
                    return Err(ConfigError::Invalid(format!(
                        "rule {} (`{rule}`): RULE-SET fourth field must be no-resolve",
                        index + 1
                    )));
                }
            };
            let expanded = providers
                .expand_with_files_no_resolve(files, fields[1], fields[2], no_resolve)
                .map_err(|error| {
                    ConfigError::Invalid(format!("rule {} (`{rule}`): {error}", index + 1))
                })?;
            files.inputs.borrow_mut().record_guarded_use(
                fields[1],
                fields[2],
                rules.len(),
                expanded.len(),
                no_resolve,
                None,
            );
            rules.extend(expanded);
            continue;
        }
        let parsed = Rule::parse_mihomo(rule).map_err(|error| {
            ConfigError::Invalid(
                rule_set_hint(&error)
                    .unwrap_or_else(|| format!("rule {} (`{rule}`): {error}", index + 1)),
            )
        })?;
        rules.push(parsed);
    }

    Ok(rules)
}

/// Compile `SUB-RULE,(condition),name` into ordered guarded rules.
///
/// Every entry of the referenced `sub-rules` block becomes one `Rule::And`
/// whose first condition is the shared parent guard. This evaluates the parent
/// first, preserves the configured entry order, lets a guarded `MATCH` select a
/// target, and falls through to the next top-level rule when the block has no
/// matching entry.
#[allow(clippy::too_many_arguments)]
fn convert_sub_rule(
    index: usize,
    rule: &str,
    sub_rules: &BTreeMap<String, Vec<String>>,
    providers: &mut ProviderSet,
    files: &ProviderFiles<'_>,
    out: &mut Vec<Rule>,
    expanded_bytes: &mut usize,
    guarded_rules: &mut usize,
) -> Result<(), ConfigError> {
    let invalid =
        |detail: String| ConfigError::Invalid(format!("rule {} (`{rule}`): {detail}", index + 1));
    // The name is the last field, so the condition keeps its parentheses and
    // the logical-rule parser validates the whole guard.
    let (head, name) = rule
        .rsplit_once(',')
        .ok_or_else(|| invalid("SUB-RULE expects `SUB-RULE,(condition),name`".to_string()))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(invalid("SUB-RULE name is empty".to_string()));
    }
    let condition = head
        .split_once(',')
        .map_or("", |(_, condition)| condition.trim());
    if condition.is_empty() {
        return Err(invalid("SUB-RULE condition is empty".to_string()));
    }
    // Reuse the logical parser: it parses a target-less condition, handles
    // `no-resolve`, rejects `MATCH` inside conditions, and rejects unsupported
    // types such as `RULE-SET` and nested `SUB-RULE`.
    let guard = match Rule::parse_mihomo(&format!("AND,({condition}),{name}")).map_err(|error| {
        invalid(
            rule_set_hint(&error)
                .unwrap_or_else(|| format!("invalid SUB-RULE condition `{condition}`: {error}")),
        )
    })? {
        Rule::And { mut rules, .. } if rules.len() == 1 => rules.remove(0),
        _ => {
            return Err(invalid(
                "SUB-RULE condition must be a single rule".to_string(),
            ));
        }
    };
    let entries = sub_rules
        .get(name)
        .ok_or_else(|| invalid(format!("unknown sub-rule `{name}`")))?;
    if entries.is_empty() {
        return Err(invalid(format!("sub-rule `{name}` has no rules")));
    }
    let guard_bytes = condition.len().saturating_add(name.len());
    for (position, entry) in entries.iter().enumerate() {
        let entry = entry.trim();
        let fields: Vec<&str> = entry.split(',').map(str::trim).collect();
        if fields
            .first()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("RULE-SET"))
        {
            if fields.len() != 3 && fields.len() != 4 {
                return Err(invalid(format!(
                    "sub-rule `{name}` entry {} (`{entry}`): RULE-SET expects 3 or 4 fields",
                    position + 1
                )));
            }
            if fields[1].is_empty() || fields[2].is_empty() {
                return Err(invalid(format!(
                    "sub-rule `{name}` entry {} (`{entry}`): RULE-SET provider \
                     and target must not be empty",
                    position + 1
                )));
            }
            let no_resolve = match fields.get(3) {
                None => false,
                Some(value) if value.eq_ignore_ascii_case("no-resolve") => true,
                Some(_) => {
                    return Err(invalid(format!(
                        "sub-rule `{name}` entry {} (`{entry}`): RULE-SET fourth \
                         field must be no-resolve",
                        position + 1
                    )));
                }
            };
            let emitted = providers.emitted_len(files, fields[1]).map_err(|error| {
                invalid(format!(
                    "sub-rule `{name}` entry {} (`{entry}`): {error}",
                    position + 1
                ))
            })?;
            let budget_units = emitted.max(1);
            if guarded_rules.saturating_add(budget_units) > MAX_SUB_RULE_RULES {
                return Err(invalid(format!(
                    "sub-rules expand beyond the {MAX_SUB_RULE_RULES}-rule limit"
                )));
            }
            let expanded_guard_bytes = guard_bytes.saturating_add(entry.len());
            *expanded_bytes =
                (*expanded_bytes).saturating_add(expanded_guard_bytes.saturating_mul(budget_units));
            if *expanded_bytes as u64 > MAX_CONFIG_BYTES {
                return Err(invalid(format!(
                    "sub-rules expand beyond the {MAX_CONFIG_BYTES}-byte guard budget"
                )));
            }
            let expanded = providers
                .expand_with_files_no_resolve(files, fields[1], fields[2], no_resolve)
                .map_err(|error| {
                    invalid(format!(
                        "sub-rule `{name}` entry {} (`{entry}`): {error}",
                        position + 1
                    ))
                })?;
            let start = out.len();
            for rule in expanded {
                out.push(Rule::And {
                    rules: vec![guard.clone(), rule],
                    target: fields[2].to_string(),
                });
            }
            let use_index = files.inputs.borrow_mut().record_guarded_use(
                fields[1],
                fields[2],
                start,
                out.len() - start,
                no_resolve,
                Some(guard.clone()),
            );
            let mut inputs = files.inputs.borrow_mut();
            inputs.record_guarded_budget(use_index, guard_bytes, entry.len(), budget_units);
            *guarded_rules = guarded_rules.saturating_add(budget_units);
            inputs.account_sub_rules(
                budget_units,
                expanded_guard_bytes.saturating_mul(budget_units),
            );
            continue;
        }
        let parsed = Rule::parse_mihomo(entry).map_err(|error| {
            invalid(rule_set_hint(&error).unwrap_or_else(|| {
                format!(
                    "sub-rule `{name}` entry {} (`{entry}`): {error}",
                    position + 1
                )
            }))
        })?;
        let target = parsed.target().to_owned();
        let charge = guard_bytes.saturating_add(entry.len());
        if guarded_rules.saturating_add(1) > MAX_SUB_RULE_RULES {
            return Err(invalid(format!(
                "sub-rules expand beyond the {MAX_SUB_RULE_RULES}-rule limit"
            )));
        }
        *expanded_bytes = (*expanded_bytes).saturating_add(charge);
        if *expanded_bytes as u64 > MAX_CONFIG_BYTES {
            return Err(invalid(format!(
                "sub-rules expand beyond the {MAX_CONFIG_BYTES}-byte guard budget"
            )));
        }
        *guarded_rules = guarded_rules.saturating_add(1);
        let rules = match parsed {
            Rule::Match { .. } => vec![guard.clone()],
            other => vec![guard.clone(), other],
        };
        files.inputs.borrow_mut().account_sub_rules(1, charge);
        out.push(Rule::And { rules, target });
    }
    Ok(())
}

fn is_reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT)
}

fn skipped_global() -> ConfigError {
    ConfigError::Unsupported(
        "declared GLOBAL proxy cannot be filtered or skipped; it would resolve to \
         the implicit runtime selector [implicit-global-conflict]"
            .to_string(),
    )
}

/// Only a six-byte decorated name can possibly spell GLOBAL.
fn decorated_is_global(source: &str, prefix: &str, suffix: &str) -> bool {
    prefix.len() + suffix.len() + source.len() == "GLOBAL".len()
        && format!("{prefix}{source}{suffix}").eq_ignore_ascii_case("GLOBAL")
}

fn bootstrap_groups(
    groups: &[MihomoGroup],
    providers: &BTreeMap<String, MihomoProxyProvider>,
    outbounds: &BTreeMap<String, Outbound>,
    selections: Option<&BTreeMap<String, String>>,
) -> (BTreeMap<String, ProxyGroup>, BTreeSet<String>) {
    let outbounds: BTreeMap<_, _> = outbounds
        .iter()
        .map(|(name, outbound)| (name.to_ascii_lowercase(), outbound))
        .collect();
    let outbound = |name: &str| outbounds.get(&name.to_ascii_lowercase()).copied();
    let rejects = |name: &str| {
        name.eq_ignore_ascii_case(REJECT) || matches!(outbound(name), Some(Outbound::Reject))
    };
    let mut projected = BTreeMap::new();
    let mut parents = BTreeMap::<_, Vec<_>>::new();
    let mut pending = Vec::new();
    for group in groups {
        let Some(kind) = GroupKind::parse(&group.kind) else {
            continue;
        };
        let projection = crate::provider_routes::bootstrap_select_group(
            &group.name,
            kind,
            &group.proxies,
            group.default_selected.as_deref(),
            !group.providers.is_empty(),
            group.empty_fallback.as_deref(),
            selections,
        );
        let name = group.name.to_ascii_lowercase();
        if !group.name.trim().is_empty()
            && !is_reserved(&group.name)
            && !outbounds.contains_key(&name)
            && group
                .empty_fallback
                .as_deref()
                .is_none_or(|fallback| is_reserved(fallback) || outbound(fallback).is_some())
            && group
                .providers
                .iter()
                .all(|name| providers.contains_key(name))
        {
            let members = match &projection {
                Some(group) => group.members.as_slice(),
                None if kind != GroupKind::Select => group.proxies.as_slice(),
                None => &[],
            };
            for member in members {
                parents
                    .entry(member.to_ascii_lowercase())
                    .or_default()
                    .push(name.clone());
            }
            let can_wait = kind != GroupKind::Select
                || group.proxies.is_empty()
                    && selections.is_some_and(|choices| {
                        !group.default_selected.as_deref().is_some_and(rejects)
                            && !choices.get(&name).map(String::as_str).is_some_and(rejects)
                    });
            if projection.is_none()
                && can_wait
                && group.providers.iter().any(|name| {
                    providers
                        .get(name)
                        .is_some_and(|provider| provider.kind.eq_ignore_ascii_case("http"))
                })
            {
                pending.push(name);
            }
        }
        if let Some(group) = projection {
            projected.insert(group.name.clone(), group);
        }
    }

    // Follow each dependency edge at most once, even if the source has a cycle.
    // Projected selects pass through only their chosen branch. Empty fallbacks
    // are applied by live expansion, so they contribute no cold dependency.
    let mut reachable = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if let Some(groups) = parents.remove(&name) {
            pending.extend(groups);
        }
        reachable.insert(name);
    }
    for name in projected.keys() {
        reachable.remove(&name.to_ascii_lowercase());
    }
    (projected, reachable)
}

fn require_proxy_name(name: &str, context: &str) -> Result<(), ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{context} name must not be empty"
        )));
    }
    Ok(())
}

fn access_error(field: &str, detail: &str) -> ConfigError {
    ConfigError::Unsupported(format!(
        "mihomo {field} {detail}; refusing to apply it [mihomo-inbound-access]"
    ))
}

fn is_control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

fn access_strings(
    value: &serde_yaml_ng::Value,
    field: &str,
    limit: usize,
) -> Result<Option<Vec<String>>, ConfigError> {
    match value {
        serde_yaml_ng::Value::Null => Ok(None),
        serde_yaml_ng::Value::Sequence(items) => {
            if items.len() > limit {
                return Err(access_error(field, "has too many entries"));
            }
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(access_error(field, "must contain only strings"));
                };
                if text.len() > MAX_ACCESS_TEXT {
                    return Err(access_error(field, "contains an oversized entry"));
                }
                values.push(text.to_string());
            }
            Ok(Some(values))
        }
        _ => Err(access_error(field, "must be a list of strings")),
    }
}

fn access_users(
    value: &serde_yaml_ng::Value,
    field: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let serde_yaml_ng::Value::Sequence(items) = value else {
        return Err(access_error(field, "must be a users list"));
    };
    if items.len() > MAX_ACCESS_USERS {
        return Err(access_error(field, "has too many users"));
    }
    let mut users: Vec<(String, String)> = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for item in items {
        let serde_yaml_ng::Value::Mapping(map) = item else {
            return Err(access_error(field, "entries must be mappings"));
        };
        let mut username = None;
        let mut password = None;
        for (key, value) in map {
            let Some(key) = key.as_str() else {
                return Err(access_error(field, "entry keys must be strings"));
            };
            match key {
                "username" => username = value.as_str().map(str::to_string),
                "password" => password = value.as_str().map(str::to_string),
                _ => return Err(access_error(field, "entry has an unsupported field")),
            }
        }
        let (Some(username), Some(password)) = (username, password) else {
            return Err(access_error(field, "entry needs username/password"));
        };
        if !seen.insert(username.clone()) {
            return Err(access_error(field, "entry duplicates a username"));
        }
        users.push((username, password));
    }
    Ok(users)
}

struct CustomListener {
    inbound: Inbound,
    users: Option<Vec<(String, String)>>,
    udp: bool,
}

fn listener_string(value: &serde_yaml_ng::Value, field: &str) -> Result<String, ConfigError> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| access_error(field, "has a wrong field type"))
}

fn listener_port(value: &serde_yaml_ng::Value, field: &str) -> Result<u16, ConfigError> {
    let Some(port) = value.as_u64() else {
        return Err(access_error(field, "port must be an integer"));
    };
    if port == 0 || port > u16::MAX as u64 {
        return Err(access_error(field, "port must be between 1 and 65535"));
    }
    Ok(port as u16)
}

fn listener_bool(value: &serde_yaml_ng::Value, field: &str) -> Result<bool, ConfigError> {
    value
        .as_bool()
        .ok_or_else(|| access_error(field, "udp must be a boolean"))
}

fn access_listener(
    value: &serde_yaml_ng::Value,
    index: usize,
    default_ip: IpAddr,
    config: &Config,
    seen: &[(String, SocketAddr)],
) -> Result<CustomListener, ConfigError> {
    let field = format!("custom listener entry {index}");
    let serde_yaml_ng::Value::Mapping(map) = value else {
        return Err(access_error(&field, "must be a mapping"));
    };
    let mut name = None;
    let mut kind = None;
    let mut port = None;
    let mut listen = None;
    let mut udp = None;
    let mut users = None;
    let mut keys = BTreeSet::new();
    for (key, value) in map {
        let Some(key) = key.as_str() else {
            return Err(access_error(&field, "keys must be strings"));
        };
        if !keys.insert(key.to_string()) {
            return Err(access_error(&field, "has a duplicate field"));
        }
        match key {
            "name" => name = Some(listener_string(value, &field)?),
            "type" => kind = Some(listener_string(value, &field)?),
            "port" => port = Some(listener_port(value, &field)?),
            "listen" => listen = Some(listener_string(value, &field)?),
            "udp" => udp = Some(listener_bool(value, &field)?),
            "users" => users = Some(access_users(value, &field)?),
            "certificate" | "private-key" | "client-auth-type" | "client-auth-cert" | "ech-key"
            | "reality-config" | "proxy" | "rule" | "routing-mark" => {
                return Err(access_error(
                    &field,
                    "uses an unsupported TLS, proxy or routing option",
                ));
            }
            _ => return Err(access_error(&field, "has an unsupported field")),
        }
    }
    let (Some(name), Some(kind), Some(port)) = (name, kind, port) else {
        return Err(access_error(&field, "needs name, type and an integer port"));
    };
    if name.is_empty()
        || name.len() > 128
        || name.bytes().any(is_control)
        || config
            .inbounds
            .iter()
            .any(|inbound| inbound.name.eq_ignore_ascii_case(&name))
        || seen
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(&name))
    {
        return Err(access_error(&field, "reuses a listener name"));
    }
    let protocols = match kind.as_str() {
        "socks" => InboundProtocols::SOCKS,
        "http" => InboundProtocols::HTTP,
        "mixed" => InboundProtocols::MIXED,
        _ => return Err(access_error(&field, "uses an unsupported listener type")),
    };
    if kind == "http" && udp.is_some() {
        return Err(access_error(&field, "http listeners do not support udp"));
    }
    let ip = match listen {
        Some(listen) => listen
            .parse::<IpAddr>()
            .map_err(|_| access_error(&field, "listen must be a literal IP"))?,
        None => default_ip,
    };
    let address = SocketAddr::new(ip, port);
    if config
        .inbounds
        .iter()
        .any(|inbound| inbound.listen == address)
        || seen.iter().any(|(_, existing)| *existing == address)
    {
        return Err(access_error(&field, "reuses a listen address"));
    }
    Ok(CustomListener {
        inbound: Inbound {
            name,
            listen: address,
            protocols,
            transparent: false,
            block_quic: false,
        },
        users,
        udp: udp.unwrap_or(true),
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_inbound_access(
    config: &mut Config,
    authentication: &serde_yaml_ng::Value,
    skip_auth: &serde_yaml_ng::Value,
    lan_allowed: &serde_yaml_ng::Value,
    lan_disallowed: &serde_yaml_ng::Value,
    listeners: &[serde_yaml_ng::Value],
    default_ip: IpAddr,
    embedded: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<&'static str>, ConfigError> {
    if listeners.len() > MAX_CUSTOM_LISTENERS {
        return Err(access_error("custom listeners", "has too many entries"));
    }
    let authentication = access_strings(authentication, "authentication", MAX_ACCESS_USERS)?;
    let skip_auth = access_strings(skip_auth, "skip-auth-prefixes", MAX_ACCESS_CIDRS)?;
    let lan_allowed = access_strings(lan_allowed, "lan-allowed-ips", MAX_ACCESS_CIDRS)?;
    let lan_disallowed = access_strings(lan_disallowed, "lan-disallowed-ips", MAX_ACCESS_CIDRS)?;
    let access_present = authentication.is_some()
        || skip_auth.is_some()
        || lan_allowed.is_some()
        || lan_disallowed.is_some();
    let protection_key = if authentication.is_some() {
        "authentication"
    } else if lan_allowed.is_some() {
        "lan-allowed-ips"
    } else if lan_disallowed.is_some() {
        "lan-disallowed-ips"
    } else {
        "skip-auth-prefixes"
    };
    if embedded {
        if access_present || !listeners.is_empty() {
            warnings.push("Android ignores desktop access policy and custom listeners".into());
        }
        // Defer the decision to the private loader: it strips desktop listeners
        // before checking, and a retained effective listener must still fail.
        return Ok(access_present.then_some(protection_key));
    }
    let mut global_users = Vec::new();
    if let Some(lines) = &authentication {
        let mut seen = BTreeSet::new();
        for (index, line) in lines.iter().enumerate() {
            let Some((user, password)) = line.split_once(':') else {
                return Err(access_error(
                    &format!("authentication entry {index}"),
                    "must be user:password",
                ));
            };
            if !seen.insert(user.to_string()) {
                return Err(access_error(
                    &format!("authentication entry {index}"),
                    "duplicates a username",
                ));
            }
            global_users.push((user.to_string(), password.to_string()));
        }
    }
    for (index, (user, password)) in global_users.iter().enumerate() {
        if user.is_empty()
            || password.is_empty()
            || user.len() > 255
            || password.len() > 255
            || user.contains(':')
            || user.bytes().any(is_control)
            || password.bytes().any(is_control)
        {
            return Err(access_error(
                &format!("authentication entry {index}"),
                "must be a 1-255 byte credential",
            ));
        }
    }
    let mut custom = Vec::with_capacity(listeners.len());
    let mut seen: Vec<(String, SocketAddr)> = Vec::new();
    for (index, value) in listeners.iter().enumerate() {
        let listener = access_listener(value, index, default_ip, config, &seen)?;
        seen.push((listener.inbound.name.clone(), listener.inbound.listen));
        custom.push(listener);
    }
    config
        .inbounds
        .extend(custom.iter().map(|listener| listener.inbound.clone()));
    let listener_users = custom.iter().any(|listener| {
        listener
            .users
            .as_ref()
            .is_some_and(|users| !users.is_empty())
    });
    let udp_disabled = custom.iter().any(|listener| !listener.udp);
    let restricted = !global_users.is_empty()
        || skip_auth.as_ref().is_some_and(|values| !values.is_empty())
        || lan_allowed.is_some()
        || lan_disallowed
            .as_ref()
            .is_some_and(|values| !values.is_empty())
        || listener_users
        || udp_disabled;
    if !restricted {
        return Ok(None);
    }
    let effective = config
        .inbounds
        .iter()
        .filter(|inbound| !inbound.transparent)
        .count();
    if effective > MAX_MAPPED_INBOUNDS {
        return Err(access_error(
            "inbound access policy",
            "has too many effective listeners",
        ));
    }
    type MappedTarget<'a> = (String, Option<&'a [(String, String)]>, bool);
    let targets: Vec<MappedTarget<'_>> = config
        .inbounds
        .iter()
        .filter(|inbound| !inbound.transparent)
        .map(|inbound| {
            let override_listener = custom
                .iter()
                .find(|listener| listener.inbound.name == inbound.name);
            let users = override_listener.and_then(|listener| listener.users.as_deref());
            let udp = override_listener.is_none_or(|listener| listener.udp);
            (inbound.name.clone(), users, udp)
        })
        .collect();
    if targets.is_empty() {
        return Ok(Some(protection_key));
    }
    let mut allowed = lan_allowed
        .clone()
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
    let mut disallowed = lan_disallowed.clone().unwrap_or_default();
    if lan_allowed.as_ref().is_some_and(|values| values.is_empty()) {
        disallowed.extend(["0.0.0.0/0".to_string(), "::/0".to_string()]);
        allowed = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }
    let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
    let disallowed: Vec<&str> = disallowed.iter().map(String::as_str).collect();
    let skip: Vec<&str> = skip_auth
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    for (name, override_users, udp) in targets {
        let users = override_users.unwrap_or(&global_users);
        let user_refs: Vec<(&str, &str)> = users
            .iter()
            .map(|(user, password)| (user.as_str(), password.as_str()))
            .collect();
        config
            .set_inbound_access(&name, &allowed, &disallowed, &skip, &user_refs, udp)
            .map_err(|_| {
                access_error(
                    "inbound access policy",
                    "contains an invalid CIDR or credential",
                )
            })?;
    }
    Ok(None)
}

fn choose_bind(bind_address: Option<&str>, allow_lan: bool) -> &str {
    if !allow_lan {
        return "127.0.0.1";
    }
    match bind_address {
        Some(value) if !value.trim().is_empty() && value != "*" => value,
        _ => "0.0.0.0",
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

fn parse_controller_addr(value: &str) -> Result<SocketAddr, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ConfigError::Invalid(
            "external-controller must not be empty".to_string(),
        ));
    }
    let fixed_port = |port: u16| {
        if port == 0 {
            Err(ConfigError::Invalid(format!(
                "external-controller: port must not be zero in `{value}`"
            )))
        } else {
            Ok(port)
        }
    };
    if let Some(port) = value.strip_prefix(':') {
        let port = port.parse::<u16>().map_err(|error| {
            ConfigError::Invalid(format!(
                "external-controller: invalid port in `{value}`: {error}"
            ))
        })?;
        return Ok(SocketAddr::from(([0, 0, 0, 0], fixed_port(port)?)));
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port = port.parse::<u16>().map_err(|error| {
            ConfigError::Invalid(format!(
                "external-controller: invalid port in `{value}`: {error}"
            ))
        })?;
        // Resolve only the literal loopback name, without runtime DNS.
        return Ok(SocketAddr::from(([127, 0, 0, 1], fixed_port(port)?)));
    }
    let address: SocketAddr = value.parse().map_err(|error| {
        ConfigError::Invalid(format!(
            "external-controller: invalid socket address `{value}`: {error}"
        ))
    })?;
    fixed_port(address.port())?;
    Ok(address)
}

/// Explicit false, empty text, or numeric zero leave behaviour unchanged.
fn option_is_active(value: &serde_yaml_ng::Value) -> bool {
    match value {
        serde_yaml_ng::Value::Null => false,
        serde_yaml_ng::Value::Bool(flag) => *flag,
        serde_yaml_ng::Value::String(text) => !text.trim().is_empty(),
        serde_yaml_ng::Value::Number(number) => {
            number.as_i64().is_some_and(|n| n != 0) || number.as_f64().is_some_and(|n| n != 0.0)
        }
        serde_yaml_ng::Value::Sequence(items) => !items.is_empty(),
        serde_yaml_ng::Value::Mapping(map) => !map.is_empty(),
        _ => true,
    }
}

/// Provider `dialer-proxy` chains every member through another outbound before
/// the override runs. xudao cannot honor that chain, so it is refused before
/// any file, cache or network read. An explicit empty override clears it, which
/// the reference applies after the chain and is safe to honor.
fn reject_provider_dialer_chain(provider: &MihomoProxyProvider) -> Result<(), ConfigError> {
    let chain_error = || {
        ConfigError::Unsupported(
            "proxy provider dialer-proxy chain is unsupported [provider-dialer-proxy]".to_string(),
        )
    };
    // The underscore spellings are not recognized by the reference, so they are
    // never accepted as a neutral form. A nonempty value at either level is an
    // explicit chain requirement and must not be reduced to a warning, and it
    // must never clear or mask a canonical chain.
    let underscore_chain = |extra: &BTreeMap<String, serde_yaml_ng::Value>| {
        extra.get("dialer_proxy").is_some_and(|value| {
            !matches!(value, serde_yaml_ng::Value::Null)
                && !matches!(value, serde_yaml_ng::Value::String(text) if text.is_empty())
        })
    };
    if underscore_chain(&provider.extra)
        || provider
            .override_config
            .as_ref()
            .is_some_and(|config| underscore_chain(&config.extra))
    {
        return Err(chain_error());
    }
    // Validate the base declaration before any clear can be honored. Only an
    // absent value, null, an empty string, or a valid non-empty string is a real
    // declaration; a boolean, number, list or map must be refused even when an
    // override would otherwise ask to clear the chain.
    let base_chain = match provider.dialer_proxy.as_ref() {
        None | Some(serde_yaml_ng::Value::Null) => false,
        // An explicitly empty string is neutral; whitespace is not a usable
        // chain name and is refused before any clear can be honored.
        Some(serde_yaml_ng::Value::String(text)) if text.is_empty() => false,
        Some(serde_yaml_ng::Value::String(text)) if text.trim().is_empty() => {
            return Err(chain_error());
        }
        Some(serde_yaml_ng::Value::String(_)) => true,
        Some(_) => return Err(chain_error()),
    };
    // Only the canonical override spelling with an explicitly empty string may
    // clear a validated chain; the reference applies that override after the
    // chain. Any other value is a chain requirement or an invalid type.
    match provider
        .override_config
        .as_ref()
        .and_then(|config| config.dialer_proxy.as_ref())
    {
        None | Some(serde_yaml_ng::Value::Null) => {}
        Some(serde_yaml_ng::Value::String(text)) if text.is_empty() => return Ok(()),
        Some(_) => return Err(chain_error()),
    }
    if base_chain {
        Err(chain_error())
    } else {
        Ok(())
    }
}

/// Why a node with an unenforceable security option must be skipped.
///
/// The node is dropped like any other unsupported node, so it can never route;
/// its references stay unknown and are rejected only when used. Diagnostics name
/// the option only, never node names or configured values.
fn unsupported_security_option(proxy: &MihomoProxy, kind: &str) -> Option<ConfigError> {
    let present = |names: &[&str]| {
        names
            .iter()
            .any(|field| proxy.extra.get(*field).is_some_and(option_is_active))
    };
    for (names, label) in [
        (&["dialer-proxy", "dialer_proxy"][..], "dialer-proxy"),
        (&["interface-name", "interface_name"][..], "interface-name"),
        (&["routing-mark", "routing_mark"][..], "routing-mark"),
    ] {
        if present(names) {
            return Some(ConfigError::Unsupported(format!(
                "proxy option `{label}` is unsupported [proxy-unsupported-option]"
            )));
        }
    }
    for (names, label) in [
        (
            &["pinned-peer-cert-sha256", "pinned_peer_cert_sha256"][..],
            "pinned-peer-cert-sha256",
        ),
        (
            &["certificate-fingerprint", "certificate_fingerprint"][..],
            "certificate-fingerprint",
        ),
        (&["ca", "ca-str", "ca_str"][..], "ca"),
        (&["certificate"][..], "certificate"),
        (&["client-cert", "client_cert"][..], "client-cert"),
        (&["client-key", "client_key"][..], "client-key"),
        (&["private-key", "private_key"][..], "private-key"),
        (&["public-key", "public_key"][..], "public-key"),
    ] {
        if present(names) {
            return Some(ConfigError::Unsupported(format!(
                "proxy option `{label}` is unsupported [proxy-unsupported-option]"
            )));
        }
    }
    if let Some(preference) = proxy.ip_version.as_deref() {
        match preference.trim().to_ascii_lowercase().as_str() {
            "" | "dual" | "ipv4-prefer" | "ipv6-prefer" => {}
            _ => {
                return Some(ConfigError::Unsupported(
                    "proxy option `ip-version` is unsupported [proxy-unsupported-option]"
                        .to_string(),
                ));
            }
        }
    }
    let name_cert_verify = present(&["name-cert-verify", "name_cert_verify"]);
    if name_cert_verify {
        // Hysteria2 reports a pin conflict itself with its own stable error.
        let pinned = proxy
            .fingerprint
            .as_ref()
            .and_then(|value| value.as_str())
            .is_some_and(|text| !text.trim().is_empty());
        if !(kind == "hysteria2" && pinned) {
            return Some(ConfigError::Unsupported(
                "proxy option `name-cert-verify` is unsupported [proxy-unsupported-option]"
                    .to_string(),
            ));
        }
    }
    let pinned = proxy
        .fingerprint
        .as_ref()
        .and_then(|value| value.as_str())
        .is_some_and(|text| !text.trim().is_empty());
    // VLESS keeps its own stable pin rejection and warning.
    if kind != "hysteria2" && kind != "vless" && pinned {
        return Some(ConfigError::Unsupported(
            "proxy option `fingerprint` certificate pin is unsupported for this proxy type [proxy-unsupported-option]"
                .to_string(),
        ));
    }
    if kind != "vless" {
        let encryption_active = proxy
            .extra
            .get("encryption")
            .is_some_and(|value| match value {
                serde_yaml_ng::Value::String(text) => {
                    let text = text.trim();
                    !text.is_empty() && !text.eq_ignore_ascii_case("none")
                }
                other => option_is_active(other),
            });
        if encryption_active {
            return Some(ConfigError::Unsupported(
                "proxy option `encryption` is unsupported for this proxy type [proxy-unsupported-option]"
                    .to_string(),
            ));
        }
    }
    None
}

fn convert_proxy(
    mut proxy: MihomoProxy,
    key_file_base: Option<&Path>,
    global_client_fingerprint: Option<&serde_yaml_ng::Value>,
    stats: &mut ProxyStats,
    warnings: &mut Vec<String>,
) -> Result<Option<Outbound>, ConfigError> {
    let fingerprint = if proxy.kind.eq_ignore_ascii_case("hysteria2") {
        proxy.fingerprint.take().map_or(Ok(None), |value| {
            crate::hysteria2::parse_fingerprint(
                value.as_str(),
                ["name-cert-verify", "name_cert_verify"]
                    .iter()
                    .any(|field| {
                        proxy
                            .extra
                            .get(*field)
                            .is_some_and(|name| name.as_str() != Some(""))
                    }),
            )
        })?
    } else {
        // Other adapters retain their optional string field and its existing validation.
        if let Some(value) = proxy.fingerprint.take() {
            proxy.fingerprint = Option::<String>::deserialize(value)
                .map_err(|_| {
                    ConfigError::Invalid(
                        "proxy fingerprint must be a string [proxy-fingerprint]".into(),
                    )
                })?
                .map(serde_yaml_ng::Value::String);
        }
        None
    };
    if proxy.kind.eq_ignore_ascii_case("tuic") {
        return convert_tuic(proxy, stats).map(|node| Some(Outbound::Tuic(node)));
    }
    if proxy.kind.eq_ignore_ascii_case("ssh") {
        #[cfg(feature = "ssh")]
        return convert_ssh(proxy, key_file_base, warnings)
            .map(|settings| Some(Outbound::Ssh(settings)));
        #[cfg(not(feature = "ssh"))]
        {
            let _ = (key_file_base, warnings);
            return Err(crate::ssh_feature_required());
        }
    }
    let kind = proxy.kind.to_ascii_lowercase();
    let legacy_packet_addr = if kind == "vless" {
        let mut flag = |name: &str| match proxy.extra.remove(name) {
            None => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| {
                vless::invalid(&proxy.name, &format!("requires a boolean `{name}`"))
            }),
        };
        let packet_addr = flag("packet-addr")?;
        let xudp = flag("xudp")?;
        packet_addr && !xudp
    } else {
        false
    };
    if kind == "vless"
        && let Some((field, _)) = proxy.extra.iter().find(|(field, value)| {
            if field.as_str() == "encryption" {
                return value.as_str().is_none_or(vless::requires_vless_encryption);
            }
            matches!(field.as_str(), "ws" | "http" | "h2" | "grpc")
                || vless::unsupported_extra(field)
        })
    {
        stats.skip(vless::unsupported_option(field));
        return Ok(None);
    }
    if let Some(reason) = unsupported_security_option(&proxy, &kind) {
        stats.skip(reason.to_string());
        return Ok(None);
    }
    for key in proxy.extra.keys() {
        stats.ignore(key.clone());
    }
    let name = proxy.name.clone();
    let conflicting_sni = proxy
        .sni
        .as_ref()
        .zip(proxy.servername.as_ref())
        .is_some_and(|(sni, servername)| !sni.eq_ignore_ascii_case(servername));
    let sni = proxy.sni.take().or_else(|| proxy.servername.take());
    let skip_cert_verify = proxy.skip_cert_verify.unwrap_or(false);
    let uses_websocket =
        proxy.ws_opts.is_some() || proxy.ws_path.is_some() || proxy.ws_headers.is_some();
    let network = proxy
        .network
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase);
    let network = match (kind.as_str(), network.as_deref()) {
        ("vless", Some("raw")) => Some("tcp"),
        (_, network) => network,
    };
    let unsupported_transport =
        network.filter(|value| !matches!(*value, "tcp" | "ws" | "http" | "h2" | "grpc"));
    if matches!(kind.as_str(), "trojan" | "vless" | "vmess") {
        for (present, matches_network, option) in [
            (
                uses_websocket,
                network.is_none() || network == Some("ws"),
                "WebSocket options",
            ),
            (
                proxy.http_opts.is_some(),
                network == Some("http"),
                "http-opts",
            ),
            (proxy.h2_opts.is_some(), network == Some("h2"), "h2-opts"),
            (
                proxy.grpc_opts.is_some(),
                network == Some("grpc"),
                "grpc-opts",
            ),
        ] {
            if present && !matches_network {
                return Err(ConfigError::Invalid(format!(
                    "proxy `{name}` has {option} that conflict with network `{}`",
                    network.unwrap_or("tcp")
                )));
            }
        }
    } else {
        for (present, option) in [
            (proxy.http_opts.is_some(), "http-opts"),
            (proxy.h2_opts.is_some(), "h2-opts"),
            (proxy.grpc_opts.is_some(), "grpc-opts"),
        ] {
            if present {
                stats.ignore(option);
            }
        }
    }
    if kind != "vless" && proxy.client_fingerprint.is_some() {
        stats.ignore("client-fingerprint");
    }
    if kind != "vless" && proxy.fingerprint.is_some() {
        stats.ignore("fingerprint");
    }
    let smux = match proxy
        .smux
        .take()
        .map(SmuxInput::deserialize)
        .transpose()?
        .unwrap_or_default()
        .validate(&kind, |warning| {
            *stats.smux_warnings.entry(warning).or_default() += 1;
        }) {
        Ok(smux) => smux,
        Err(ConfigError::Unsupported(reason)) => {
            stats.skip(reason);
            return Ok(None);
        }
        Err(error) => return Err(error),
    };

    if let Some(network) = network.filter(|value| smux.is_some() && !matches!(*value, "tcp" | "ws"))
    {
        stats.skip(format!(
            "smux with `{network}` transport requires TCP or WebSocket"
        ));
        return Ok(None);
    }

    match kind.as_str() {
        "socks5" => {
            if proxy.tls == Some(true) {
                stats.skip("`socks5` over TLS");
                return Ok(None);
            }
            if uses_websocket {
                stats.skip("`socks5` with WebSocket");
                return Ok(None);
            }
            if !ensure_tcp(proxy.network.as_deref(), stats, "socks5") {
                return Ok(None);
            }
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("socks5 proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("socks5 proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "socks5")?;
            validate_credentials(&name, &proxy.username, &proxy.password, "socks5")?;
            Ok(Some(Outbound::Socks5(Socks5Outbound {
                server,
                port,
                username: proxy.username,
                password: proxy.password,
            })))
        }
        "http" => {
            if proxy.tls == Some(true) {
                stats.skip("`http` over TLS");
                return Ok(None);
            }
            if uses_websocket {
                stats.skip("`http` with WebSocket");
                return Ok(None);
            }
            if !ensure_tcp(proxy.network.as_deref(), stats, "http") {
                return Ok(None);
            }
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("http proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("http proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "http")?;
            validate_credentials(&name, &proxy.username, &proxy.password, "http")?;
            if proxy.udp == Some(true) {
                stats.http_udp += 1;
            }
            Ok(Some(Outbound::Http(HttpOutbound {
                server,
                port,
                username: proxy.username,
                password: proxy.password,
            })))
        }
        "ss" | "shadowsocks" => {
            if proxy
                .plugin
                .as_deref()
                .is_some_and(|plugin| !plugin.trim().is_empty())
            {
                stats.skip("`shadowsocks` with plugin");
                return Ok(None);
            }
            if uses_websocket {
                stats.skip("`shadowsocks` with WebSocket");
                return Ok(None);
            }
            if !ensure_tcp(proxy.network.as_deref(), stats, "shadowsocks") {
                return Ok(None);
            }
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
            Ok(Some(Outbound::Shadowsocks(ShadowsocksOutbound {
                server,
                port,
                method,
                password,
            })))
        }
        "trojan" => {
            if proxy.reality_opts.is_some() {
                stats.skip("`trojan` with Reality");
                return Ok(None);
            }
            if let Some(transport) =
                network.filter(|value| !matches!(*value, "tcp" | "ws" | "grpc"))
            {
                stats.skip(format!("`trojan` with `{transport}` transport"));
                return Ok(None);
            }
            let transport = take_stream_transport(&mut proxy, network, uses_websocket, stats)?;
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "trojan")?;
            let password = proxy.password.ok_or_else(|| {
                ConfigError::Invalid(format!("trojan proxy `{name}` is missing password"))
            })?;
            require_nonempty(&name, &password, "password")?;
            Ok(Some(Outbound::Trojan(TrojanOutbound {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                transport,
                smux,
            })))
        }
        "vless" => {
            if unsupported_transport.is_some() {
                stats.skip(vless::unsupported_option("network"));
                return Ok(None);
            }
            let tls = proxy.tls.unwrap_or(false);
            let has_reality = proxy.reality_opts.is_some();
            let packet_encoding = proxy
                .packet_encoding
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let packet_addr =
                legacy_packet_addr || matches!(packet_encoding, Some("packet" | "packetaddr"));
            let unsupported = [
                (
                    proxy
                        .fingerprint
                        .as_ref()
                        .and_then(serde_yaml_ng::Value::as_str)
                        .is_some_and(|value| !value.trim().is_empty()),
                    "fingerprint",
                ),
                (
                    proxy
                        .alpn
                        .as_ref()
                        .is_some_and(|value| !value.as_sequence().is_some_and(Vec::is_empty)),
                    "alpn",
                ),
                (
                    !matches!(
                        packet_encoding,
                        None | Some("xudp" | "packet" | "packetaddr")
                    ),
                    "packet-encoding",
                ),
            ];
            if let Some((_, field)) = unsupported.into_iter().find(|(present, _)| *present) {
                stats.skip(vless::unsupported_option(field));
                return Ok(None);
            }
            let transport = take_stream_transport(&mut proxy, network, uses_websocket, stats)?;
            let mut client_fingerprint = proxy
                .client_fingerprint
                .as_deref()
                .filter(|value| !value.trim().is_empty());
            if tls
                && client_fingerprint.is_none()
                && let Some(global) = global_client_fingerprint
            {
                let Some(value) = global.as_str() else {
                    stats.skip(vless::unsupported_option("global-client-fingerprint"));
                    return Ok(None);
                };
                client_fingerprint = Some(value);
            }
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "vless")?;
            let uuid = proxy.uuid.ok_or_else(|| {
                ConfigError::Invalid(format!("vless proxy `{name}` is missing uuid"))
            })?;
            require_nonempty(&name, &uuid, "uuid")?;
            let mut outbound = VlessOutbound {
                server,
                port,
                uuid,
                tls,
                tls_profile: Default::default(),
                udp: if proxy.udp == Some(true) && !packet_addr {
                    VlessUdpMode::Xudp
                } else {
                    VlessUdpMode::Disabled
                },
                sni,
                skip_cert_verify: skip_cert_verify && !has_reality,
                transport,
                smux,
            };
            outbound.tls_profile = match vless::validate_profile(
                &outbound,
                &name,
                client_fingerprint,
                proxy.flow.as_deref(),
                proxy.reality_opts,
            ) {
                Ok(profile) => profile,
                Err(ConfigError::Unsupported(reason)) => {
                    stats.skip(reason);
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
            if conflicting_sni && outbound.tls_profile != Default::default() {
                return Err(vless::invalid(
                    &name,
                    "has conflicting sni and servername options",
                ));
            }
            stats.vless_packet_addr += usize::from(packet_addr);
            if has_reality {
                stats.reality_skip_cert_verify += usize::from(skip_cert_verify);
            }
            Ok(Some(Outbound::Vless(outbound)))
        }
        "vmess" => {
            if proxy.reality_opts.is_some() {
                stats.skip("`vmess` with Reality");
                return Ok(None);
            }
            if let Some(transport) = unsupported_transport {
                stats.skip(format!("`vmess` with `{transport}` transport"));
                return Ok(None);
            }
            let alter_id = proxy.alter_id.unwrap_or(0);
            if alter_id != 0 {
                stats.skip("`vmess` with nonzero alterId");
                return Ok(None);
            }
            if proxy.global_padding.is_some() {
                stats.ignore("global-padding");
            }
            if proxy.authenticated_length.is_some() {
                stats.ignore("authenticated-length");
            }
            if proxy.packet_encoding.is_some() {
                stats.ignore("packet-encoding");
            }
            let cipher = proxy.cipher.take().unwrap_or_else(|| "auto".to_string());
            if !is_supported_vmess_cipher(&cipher) {
                stats.skip(format!("`vmess` with cipher `{cipher}`"));
                return Ok(None);
            }
            let transport = take_stream_transport(&mut proxy, network, uses_websocket, stats)?;
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("vmess proxy `{name}` is missing server"))
            })?;
            let port = proxy.port.ok_or_else(|| {
                ConfigError::Invalid(format!("vmess proxy `{name}` is missing port"))
            })?;
            validate_remote(&name, &server, port, "vmess")?;
            let uuid = proxy.uuid.ok_or_else(|| {
                ConfigError::Invalid(format!("vmess proxy `{name}` is missing uuid"))
            })?;
            require_nonempty(&name, &uuid, "uuid")?;
            Ok(Some(Outbound::Vmess(VmessOutbound {
                server,
                port,
                uuid,
                alter_id,
                cipher,
                tls: proxy.tls.unwrap_or(false),
                sni,
                skip_cert_verify,
                transport,
                smux,
            })))
        }
        "hysteria2" => {
            let hopping = Hysteria2PortHopping::parse(
                hysteria2_scalar(proxy.ports, &name, "ports")?,
                hysteria2_scalar(proxy.mport, &name, "mport")?,
                hysteria2_scalar(proxy.hop_interval, &name, "hop-interval")?,
            )?;
            let server = proxy.server.ok_or_else(|| {
                ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing server"))
            })?;
            let port = proxy
                .port
                .or_else(|| hopping.as_ref().and_then(Hysteria2PortHopping::first_port))
                .ok_or_else(|| {
                    ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing port"))
                })?;
            validate_remote(&name, &server, port, "hysteria2")?;
            let password = proxy.password.ok_or_else(|| {
                ConfigError::Invalid(format!("hysteria2 proxy `{name}` is missing password"))
            })?;
            require_nonempty(&name, &password, "password")?;
            if let Some(obfs) = proxy.obfs.as_deref()
                && !obfs.eq_ignore_ascii_case("salamander")
            {
                stats.skip(format!("`hysteria2` with obfs `{obfs}`"));
                return Ok(None);
            }
            if proxy.obfs_password.is_some() && proxy.obfs.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "hysteria2 proxy `{name}` sets obfs-password without obfs"
                )));
            }
            Ok(Some(Outbound::Hysteria2(Hysteria2Outbound {
                fingerprint,
                server,
                port,
                hopping,
                password,
                sni,
                skip_cert_verify,
                obfs_password: proxy.obfs_password,
            })))
        }
        "direct" => Ok(Some(Outbound::Direct)),
        "reject" => Ok(Some(Outbound::Reject)),
        other => {
            stats.skip(format!("`{other}`"));
            Ok(None)
        }
    }
}

// The general proxy schema has already consumed these keys. Include them in
// TUIC validation before the compatibility layer can ignore transport options.
fn convert_tuic(
    proxy: MihomoProxy,
    stats: &mut ProxyStats,
) -> Result<crate::TuicOutbound, ConfigError> {
    use serde_yaml_ng::Value;

    let mut fields = proxy.extra;
    for (key, value) in [
        ("server", proxy.server),
        ("uuid", proxy.uuid),
        ("password", proxy.password),
        ("sni", proxy.sni),
        ("servername", proxy.servername),
        ("network", proxy.network),
        ("client-fingerprint", proxy.client_fingerprint),
        ("ip-version", proxy.ip_version),
        ("obfs", proxy.obfs),
        ("obfs-password", proxy.obfs_password),
        ("plugin", proxy.plugin),
        ("ws-path", proxy.ws_path),
        ("auth", proxy.auth),
        ("auth-str", proxy.auth_str),
        ("flow", proxy.flow),
        ("username", proxy.username),
        ("packet-encoding", proxy.packet_encoding),
        ("protocol", proxy.protocol),
        ("protocol-param", proxy.protocol_param),
        ("cipher", proxy.cipher),
        ("method", proxy.method),
    ] {
        if let Some(value) = value {
            fields.insert(key.into(), Value::String(value));
        }
    }
    for (key, value) in [
        ("tls", proxy.tls),
        ("udp", proxy.udp),
        ("skip-cert-verify", proxy.skip_cert_verify),
        ("disable-mtu-discovery", proxy.disable_mtu_discovery),
        ("tfo", proxy.tfo),
        ("mptcp", proxy.mptcp),
        ("global-padding", proxy.global_padding),
        ("authenticated-length", proxy.authenticated_length),
    ] {
        if let Some(value) = value {
            fields.insert(key.into(), Value::Bool(value));
        }
    }
    for (key, value) in [
        ("port", proxy.port.map(Value::from)),
        ("fingerprint", proxy.fingerprint),
        ("alpn", proxy.alpn),
        ("smux", proxy.smux),
        ("ports", proxy.ports),
        ("mport", proxy.mport),
        ("hop-interval", proxy.hop_interval),
        ("up", proxy.up),
        ("down", proxy.down),
        ("reality-opts", proxy.reality_opts),
        ("plugin-opts", proxy.plugin_opts),
        ("alterId", proxy.alter_id.map(Value::from)),
    ] {
        if let Some(value) = value {
            fields.insert(key.into(), value);
        }
    }
    for (key, present) in [
        ("ws-opts", proxy.ws_opts.is_some()),
        ("ws-headers", proxy.ws_headers.is_some()),
        ("h2-opts", proxy.h2_opts.is_some()),
        ("http-opts", proxy.http_opts.is_some()),
        ("grpc-opts", proxy.grpc_opts.is_some()),
    ] {
        if present {
            fields.insert(key.into(), Value::Null);
        }
    }
    crate::tuic::convert(&proxy.name, fields, |field| stats.ignore(field))
}

#[cfg(feature = "ssh")]
fn convert_ssh(
    proxy: MihomoProxy,
    key_file_base: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<crate::SshOutbound, ConfigError> {
    use serde_yaml_ng::Value;

    let invalid = |message| invalid_ssh(&proxy.name, message);
    // Every legacy field needs an explicit SSH policy. The remaining SSH
    // options go through the same strict schema used by the native frontend.
    let MihomoProxy {
        name: _,
        kind: _,
        server,
        port,
        username,
        password,
        udp,
        extra,
        ports: None,
        mport: None,
        hop_interval: None,
        method: None,
        cipher: None,
        uuid: None,
        alter_id: None,
        tls: None,
        sni: None,
        servername: None,
        network: None,
        http_opts: None,
        h2_opts: None,
        grpc_opts: None,
        ws_opts: None,
        ws_path: None,
        ws_headers: None,
        reality_opts: None,
        flow: None,
        client_fingerprint: None,
        fingerprint: None,
        obfs: None,
        obfs_password: None,
        skip_cert_verify: None,
        plugin: None,
        plugin_opts: None,
        auth: None,
        auth_str: None,
        up: None,
        down: None,
        protocol: None,
        protocol_param: None,
        alpn: None,
        packet_encoding: None,
        global_padding: None,
        authenticated_length: None,
        disable_mtu_discovery: None,
        smux: None,
        tfo: None,
        mptcp: None,
        ip_version: None,
    } = proxy
    else {
        return Err(invalid("unsupported SSH options"));
    };

    let mut fields: serde_yaml_ng::Mapping = extra
        .into_iter()
        .map(|(key, value)| (Value::String(key), value))
        .collect();
    let server = server.ok_or_else(|| invalid("server is required"))?;
    let port = port.ok_or_else(|| invalid("port is required"))?;
    let username = username.ok_or_else(|| invalid("username is required"))?;
    fields.insert(Value::from("server"), Value::String(server));
    fields.insert(Value::from("port"), Value::from(port));
    fields.insert(Value::from("username"), Value::String(username));
    if let Some(password) = password {
        fields.insert(Value::from("password"), Value::String(password));
    }
    if let Some(udp) = udp {
        fields.insert(Value::from("udp"), Value::Bool(udp));
    }
    let input: SshInput = serde_yaml_ng::from_value(Value::Mapping(fields))
        .map_err(|_| invalid("missing, invalid, or unsupported SSH fields"))?;
    input.convert(&proxy.name, key_file_base, |warning| warnings.push(warning))
}

// Security-sensitive options distinguish explicit null from an omitted field.
fn deserialize_present_yaml_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_yaml_ng::Value>, D::Error> {
    serde_yaml_ng::Value::deserialize(deserializer).map(Some)
}

fn hysteria2_scalar(
    value: Option<serde_yaml_ng::Value>,
    name: &str,
    field: &str,
) -> Result<Option<Hysteria2Scalar>, ConfigError> {
    value
        .map(|value| {
            serde_yaml_ng::from_value(value).map_err(|_| {
                ConfigError::Invalid(format!(
                    "hysteria2 proxy `{name}` {field} must be a non-negative integer or string"
                ))
            })
        })
        .transpose()
}

fn take_stream_transport(
    proxy: &mut MihomoProxy,
    network: Option<&str>,
    uses_websocket: bool,
    stats: &mut ProxyStats,
) -> Result<StreamTransport, ConfigError> {
    let options = match network {
        Some("http") => {
            let options = proxy.http_opts.take().unwrap_or_default();
            for key in options.extra.keys() {
                stats.ignore(format!("http-opts.{key}"));
            }
            options.convert()
        }
        Some("h2") => {
            let options = proxy.h2_opts.take().unwrap_or_default();
            for key in options.extra.keys() {
                stats.ignore(format!("h2-opts.{key}"));
            }
            options.convert()
        }
        Some("grpc") => {
            let options = proxy.grpc_opts.take().unwrap_or_default();
            for key in options.extra.keys() {
                stats.ignore(format!("grpc-opts.{key}"));
            }
            options.convert()
        }
        Some("ws") => return take_ws_options(proxy, stats).map(StreamTransport::WebSocket),
        _ if uses_websocket => {
            return take_ws_options(proxy, stats).map(StreamTransport::WebSocket);
        }
        _ => return Ok(StreamTransport::Tcp),
    };
    options.map_err(|error| {
        ConfigError::Invalid(format!(
            "proxy `{}` transport options are invalid: {error}",
            proxy.name
        ))
    })
}

fn take_ws_options(
    proxy: &mut MihomoProxy,
    stats: &mut ProxyStats,
) -> Result<WsOptions, ConfigError> {
    let mut path = None;
    let mut headers = BTreeMap::new();
    if let Some(ws) = proxy.ws_opts.take() {
        for key in ws.extra.keys() {
            stats.ignore(format!("ws-opts.{key}"));
        }
        path = ws.path;
        merge_ws_headers(&mut headers, ws.headers);
    }
    if path.is_none() {
        path = proxy.ws_path.take();
    }
    if let Some(legacy) = proxy.ws_headers.take() {
        merge_ws_headers(&mut headers, legacy);
    }

    let mut host = None;
    let mut custom = BTreeMap::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            match &host {
                Some(existing) if existing != &value => {
                    return Err(ConfigError::Invalid(format!(
                        "proxy `{}` sets conflicting WebSocket Host headers",
                        proxy.name
                    )));
                }
                Some(_) => {}
                None => host = Some(value),
            }
        } else {
            custom.insert(name, value);
        }
    }

    let path = match path.unwrap_or_default() {
        value if value.is_empty() => "/".to_string(),
        value if value.starts_with('/') => value,
        value => format!("/{value}"),
    };
    let options = WsOptions {
        path,
        host,
        headers: custom,
    };
    options.validate().map_err(|error| {
        ConfigError::Invalid(format!(
            "proxy `{}` WebSocket options are invalid: {error}",
            proxy.name
        ))
    })?;
    Ok(options)
}

fn merge_ws_headers(
    target: &mut BTreeMap<String, String>,
    headers: BTreeMap<String, StringOrList>,
) {
    for (name, values) in headers {
        target
            .entry(name)
            .or_insert_with(|| values.into_vec().join(", "));
    }
}

fn is_supported_vmess_cipher(cipher: &str) -> bool {
    matches!(
        cipher.trim().to_ascii_lowercase().as_str(),
        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305"
    )
}

fn ensure_tcp(network: Option<&str>, stats: &mut ProxyStats, kind: &str) -> bool {
    match network {
        Some(value) if !value.eq_ignore_ascii_case("tcp") => {
            stats.skip(format!("`{kind}` with `{value}` transport"));
            false
        }
        _ => true,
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

fn convert_proxy_providers(
    raw: BTreeMap<String, MihomoProxyProvider>,
    base: Option<&Path>,
    files: &mut ProviderFiles<'_>,
    global_client_fingerprint: Option<&serde_yaml_ng::Value>,
    outbounds: &mut BTreeMap<String, Outbound>,
    stats: &mut ProxyStats,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, ProxyProvider>, ConfigError> {
    let mut providers = BTreeMap::new();

    // Preflight every declaration before any provider is read or fetched, so a
    // later blocked declaration can never allow an earlier fetch.
    for provider in raw.values() {
        reject_provider_dialer_chain(provider)?;
    }

    for (name, provider) in raw {
        require_proxy_name(&name, "proxy provider")?;
        warn_extra(
            warnings,
            &format!("proxy provider `{name}`"),
            &provider.extra,
        );

        let kind = if provider.kind.eq_ignore_ascii_case("http") {
            ProxyProviderKind::Http
        } else if provider.kind.eq_ignore_ascii_case("file") {
            ProxyProviderKind::File
        } else if provider.kind.eq_ignore_ascii_case("inline") {
            ProxyProviderKind::Inline
        } else {
            return Err(ConfigError::Unsupported(format!(
                "proxy provider `{name}` uses unsupported type `{}`; expected http, file or inline",
                provider.kind
            )));
        };
        if kind == ProxyProviderKind::Inline {
            if provider.url.is_some() || provider.path.is_some() {
                warnings.push(format!(
                    "proxy provider `{name}` is inline; url and path are ignored"
                ));
            }
            if provider.proxy.is_some() {
                warnings.push(format!(
                    "proxy provider `{name}` is inline; proxy download selection is ignored"
                ));
            }
        } else {
            if provider.payload.is_some() {
                warnings.push(format!(
                    "proxy provider `{name}` is not inline; payload is ignored"
                ));
            }
            crate::provider_routes::validate_selector(
                "proxy provider",
                &name,
                kind,
                provider.proxy.as_deref(),
            )?;
        }
        let resolved = match kind {
            ProxyProviderKind::Http => http_provider_cache_path(
                base,
                HttpCacheKind::Proxy,
                provider.path.as_deref(),
                provider.url.as_deref(),
                &name,
            )?,
            ProxyProviderKind::File => {
                let path = provider.path.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!("proxy provider `{name}` is missing path"))
                })?;
                if path.trim().is_empty() {
                    return Err(ConfigError::Invalid(format!(
                        "proxy provider `{name}` path must not be empty"
                    )));
                }
                resolve_path(base, Path::new(path))
            }
            // Payload providers never resolve or read a filesystem origin.
            ProxyProviderKind::Inline => PathBuf::new(),
        };
        let headers = normalize_headers(provider.header);

        let context = format!("proxy provider `{name}`");
        let include = provider
            .filter
            .as_deref()
            .map(|pattern| CompiledFilter::new(pattern, &context))
            .transpose()?;
        let exclude = provider
            .exclude_filter
            .as_deref()
            .map(|pattern| CompiledFilter::new(pattern, &context))
            .transpose()?;
        let exclude_types = compile_exclude_types(provider.exclude_type.as_deref());

        let health_check = match provider.health_check {
            Some(health) => {
                warn_extra(
                    warnings,
                    &format!("proxy provider `{name}` health-check"),
                    &health.extra,
                );
                HealthCheckConfig {
                    enabled: health.enable.unwrap_or(true),
                    url: health.url,
                    interval_secs: health.interval,
                    timeout_ms: health.timeout,
                    lazy: health.lazy,
                    expected_status: health.expected_status,
                }
            }
            None => HealthCheckConfig::default(),
        };

        let (
            additional_prefix,
            additional_suffix,
            override_udp,
            override_skip_cert_verify,
            override_hints,
            override_warnings,
            override_error,
        ) = match provider.override_config {
            Some(override_config) => {
                // Boolean TLS verification goes through the typed converter.
                // Only explicitly recognized active security-sensitive fields
                // fail closed; harmless hints and unknown keys keep the legacy
                // warning so existing profiles behave as before.
                let mut nested = Vec::new();
                let override_skip_cert_verify = match override_config.skip_cert_verify {
                    None | Some(serde_yaml_ng::Value::Null) => None,
                    Some(serde_yaml_ng::Value::Bool(flag)) => Some(flag),
                    Some(_) => {
                        return Err(ConfigError::Invalid(
                                "proxy provider override skip-cert-verify must be a boolean [provider-override-invalid]"
                                    .to_string(),
                            ));
                    }
                };
                let mut hints = Vec::new();
                let mut security = Vec::new();
                let mut unknown = BTreeMap::new();
                for (field, value) in &override_config.extra {
                    let normalized = field.replace('_', "-").to_ascii_lowercase();
                    let active = option_is_active(value);
                    match normalized.as_str() {
                        "tfo" | "mptcp" | "udp-over-tcp" | "up" | "down" => {
                            if active {
                                hints.push(normalized);
                            }
                        }
                        "ip-version" => match value
                            .as_str()
                            .map(str::trim)
                            .map(str::to_ascii_lowercase)
                            .as_deref()
                        {
                            Some("ipv4-prefer" | "ipv6-prefer" | "dual") => {
                                warnings.push(
                                    "proxy provider override ip-version preference is ignored"
                                        .to_string(),
                                );
                            }
                            _ if active => security.push(normalized),
                            _ => {
                                unknown.insert(field.clone(), value.clone());
                            }
                        },
                        "name-cert-verify"
                        | "interface-name"
                        | "routing-mark"
                        | "proxy-name"
                        | "override-expr"
                        | "fingerprint"
                        | "pinned-peer-cert-sha256"
                        | "certificate-fingerprint"
                        | "ca"
                        | "ca-str"
                        | "certificate"
                        | "client-cert"
                        | "client-key"
                        | "private-key"
                        | "public-key" => {
                            if active {
                                security.push(normalized);
                            } else {
                                // Neutral value: treat as an ordinary ignored key.
                                unknown.insert(field.clone(), value.clone());
                            }
                        }
                        _ => {
                            unknown.insert(field.clone(), value.clone());
                        }
                    }
                }
                warn_extra(
                    &mut nested,
                    &format!("proxy provider `{name}` override"),
                    &unknown,
                );
                let error = (!security.is_empty()).then(|| {
                    ConfigError::Unsupported(format!(
                        "proxy provider override uses unsupported security fields: {} [provider-override-unsupported]",
                        security.join(", ")
                    ))
                });
                (
                    override_config.additional_prefix,
                    override_config.additional_suffix,
                    override_config.udp,
                    override_skip_cert_verify,
                    hints,
                    nested,
                    error,
                )
            }
            None => (None, None, None, None, Vec::new(), Vec::new(), None),
        };
        if let Some(error) = override_error {
            return Err(error);
        }
        for hint in override_hints {
            warnings.push(format!("proxy provider override hint `{hint}` is ignored"));
        }
        warnings.extend(override_warnings);
        let override_bytes = additional_prefix.as_deref().map_or(0, str::len)
            + additional_suffix.as_deref().map_or(0, str::len);
        if override_bytes > MAX_PROVIDER_OVERRIDE_BYTES {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` override prefix and suffix exceed \
                 {MAX_PROVIDER_OVERRIDE_BYTES} bytes"
            )));
        }

        let text = match kind {
            ProxyProviderKind::Http => {
                let url = provider.url.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!("proxy provider `{name}` is missing url"))
                })?;
                files.open_http(
                    "proxy provider",
                    &name,
                    provider.proxy.as_deref(),
                    url,
                    &resolved,
                    &headers,
                )?;
                files.read_text("proxy provider", &name, &resolved)?
            }
            ProxyProviderKind::File => {
                if provider.url.is_some() {
                    warnings.push(format!(
                        "proxy provider `{name}` sets url on a file provider; url is ignored"
                    ));
                }
                files.read_text("proxy provider", &name, &resolved)?
            }
            ProxyProviderKind::Inline => String::new(),
        };

        // A URI or Base64 subscription states nodes the operator expects to use,
        // so a carrier that yields no usable node is rejected rather than
        // published as an empty provider. Literal YAML documents and inline
        // payloads keep their own semantics, including a deliberate empty list.
        let mut wrapped_body = false;
        let mut rejected_lines = false;
        let document: MihomoProviderDocument = if kind == ProxyProviderKind::Inline {
            MihomoProviderDocument {
                proxies: provider.payload.ok_or_else(|| {
                    ConfigError::Invalid(format!("proxy provider `{name}` is missing payload"))
                })?,
            }
        } else {
            match subscription::convert_provider_body(&name, &text)? {
                Some(subscription::ProviderBody::Subscription {
                    proxies,
                    skipped,
                    ignored,
                }) => {
                    wrapped_body = true;
                    rejected_lines = !skipped.is_empty();
                    for (reason, count) in skipped {
                        warnings.push(format!(
                            "proxy provider `{name}` skipped {count} subscription line(s): {reason}"
                        ));
                    }
                    for (option, count) in ignored {
                        warnings.push(format!(
                            "proxy provider `{name}` ignored {count} unsupported subscription \
                             option(s): {option}"
                        ));
                    }
                    MihomoProviderDocument { proxies }
                }
                Some(subscription::ProviderBody::WrappedDocument(proxies)) => {
                    wrapped_body = true;
                    MihomoProviderDocument { proxies }
                }
                None => crate::yaml::load(&text).map_err(|error| {
                    ConfigError::Invalid(format!(
                        "proxy provider `{name}` failed to parse provider document: {error}"
                    ))
                })?,
            }
        };
        if document.proxies.len() > MAX_PROVIDER_PROXIES {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` has {} proxies, limit is {MAX_PROVIDER_PROXIES}",
                document.proxies.len()
            )));
        }

        if kind == ProxyProviderKind::Inline {
            if provider.interval.is_some() {
                warnings.push(format!(
                    "proxy provider `{name}` is inline; interval is ignored"
                ));
            }
        } else {
            warn_provider_interval("proxy provider", &name, provider.interval, warnings);
        }

        let prefix = additional_prefix
            .as_deref()
            .filter(|prefix| !prefix.is_empty())
            .unwrap_or_default();
        let suffix = additional_suffix
            .as_deref()
            .filter(|suffix| !suffix.is_empty())
            .unwrap_or_default();
        let mut nodes = Vec::new();
        let mut name_bytes = 0usize;
        // An empty subscription is intentional only when the operator's filters
        // excluded every entry. URI parse failures never reached those filters.
        let mut all_filtered = !rejected_lines && !document.proxies.is_empty();
        for mut proxy in document.proxies {
            // Provider `exclude-type` matches the declared type token, and it
            // applies before name validation so excluded nodes stay inert.
            if provider_type_excluded(&proxy.kind, &exclude_types) {
                if decorated_is_global(&proxy.name, prefix, suffix) {
                    return Err(skipped_global());
                }
                continue;
            }
            let source_name = proxy.name.clone();
            require_proxy_name(&source_name, &format!("proxy provider `{name}` proxy"))?;
            if let Some(filter) = &include
                && !filter.is_match(&source_name, &context)?
            {
                if decorated_is_global(&source_name, prefix, suffix) {
                    return Err(skipped_global());
                }
                continue;
            }
            if let Some(filter) = &exclude
                && filter.is_match(&source_name, &context)?
            {
                if decorated_is_global(&source_name, prefix, suffix) {
                    return Err(skipped_global());
                }
                continue;
            }
            all_filtered = false;
            let final_name = if prefix.is_empty() && suffix.is_empty() {
                source_name
            } else {
                format!("{prefix}{source_name}{suffix}")
            };
            name_bytes += final_name.len();
            if name_bytes as u64 > crate::MAX_PROVIDER_BYTES {
                return Err(ConfigError::Invalid(format!(
                    "proxy provider `{name}` emitted proxy names exceed {} bytes",
                    crate::MAX_PROVIDER_BYTES
                )));
            }
            if is_reserved(&final_name) {
                return Err(ConfigError::Invalid(format!(
                    "proxy provider `{name}` produces reserved proxy name `{final_name}`"
                )));
            }
            if outbounds
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(&final_name))
            {
                return Err(ConfigError::Invalid(format!(
                    "proxy provider `{name}` produces duplicate proxy name `{final_name}`"
                )));
            }

            proxy.name = final_name.clone();
            if let Some(skip) = override_skip_cert_verify {
                // Explicit true or false replaces the node value; pins and
                // REALITY are still enforced by the typed converter.
                proxy.skip_cert_verify = Some(skip);
            }
            if let Some(udp) = override_udp {
                proxy.udp = Some(udp);
            }
            let udp = proxy.udp;
            let outbound = if wrapped_body && subscription::unsupported_constraint(&proxy) {
                stats.skip("unsupported subscription transport, trust or routing option [proxy-unsupported-option]");
                None
            } else {
                if wrapped_body {
                    // Compatibility hints have no effect on this adapter. Report
                    // only fixed field names, never the subscription values.
                    for (key, active) in [
                        ("up", proxy.up.as_ref().is_some_and(option_is_active)),
                        ("down", proxy.down.as_ref().is_some_and(option_is_active)),
                        ("tfo", proxy.tfo == Some(true)),
                        ("mptcp", proxy.mptcp == Some(true)),
                        (
                            "ip-version",
                            proxy.ip_version.as_deref().is_some_and(|v| {
                                v.eq_ignore_ascii_case("ipv4-prefer")
                                    || v.eq_ignore_ascii_case("ipv6-prefer")
                            }),
                        ),
                    ] {
                        if active {
                            stats.ignore(key);
                        }
                    }
                }
                convert_proxy(proxy, None, global_client_fingerprint, stats, warnings)?
            };
            if let Some(outbound) = outbound {
                files.record_outbound_udp(&final_name, udp);
                stats.skip_cert_verify += usize::from(outbound.skips_certificate_verification());
                outbounds.insert(final_name.clone(), outbound);
                nodes.push(final_name);
            } else if final_name.eq_ignore_ascii_case("GLOBAL") {
                return Err(skipped_global());
            }
        }
        if wrapped_body && nodes.is_empty() && !all_filtered {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` subscription body contains no usable proxy node \
                 [provider-subscription-unusable]"
            )));
        }

        let (url, interval_secs, headers, proxy) = match kind {
            ProxyProviderKind::Inline => (None, None, BTreeMap::new(), None),
            _ => (provider.url, provider.interval, headers, provider.proxy),
        };
        providers.insert(
            name.clone(),
            ProxyProvider {
                kind,
                url,
                path: resolved,
                interval_secs,
                headers,
                filter: provider.filter,
                exclude_filter: provider.exclude_filter,
                additional_prefix,
                additional_suffix,
                health_check,
                proxy,
                nodes,
            },
        );
    }

    Ok(providers)
}

/// Re-expand only the selected subscription and the groups that consume it.
pub(crate) fn replace_proxy_provider(
    source: &crate::ProviderConfigSource,
    files: &mut ProviderFiles<'_>,
    name: &str,
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Result<(Vec<MihomoGroup>, BTreeMap<String, AutoMemberUsage>), ConfigError> {
    let mut raw: MihomoConfig = crate::yaml::load(&source.text)?;
    let definition = raw.proxy_providers.remove(name).ok_or_else(|| {
        ConfigError::Invalid(format!(
            "proxy provider `{name}` is absent from the loaded source"
        ))
    })?;
    let needs_exclude = raw
        .proxy_groups
        .iter()
        .any(|group| group.exclude_type.is_some());
    let previous_nodes: BTreeSet<String> = if needs_exclude {
        config
            .proxy_providers
            .get(name)
            .map(|provider| {
                provider
                    .nodes
                    .iter()
                    .map(|node| node.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    if let Some(previous) = config.proxy_providers.get(name) {
        for node in &previous.nodes {
            config.outbounds.remove(node);
            config.isolated_udp_disabled.remove(node);
        }
    }
    let mut stats = ProxyStats::default();
    let updated = convert_proxy_providers(
        BTreeMap::from([(name.to_string(), definition)]),
        source.base.as_deref(),
        files,
        raw.global_client_fingerprint.as_ref(),
        &mut config.outbounds,
        &mut stats,
        warnings,
    )?;
    config.proxy_providers.extend(updated);
    // Replace every flag owned by this provider. Old membership is dropped even
    // when a refreshed node is no longer present; new explicit false values are
    // merged from this parse only, leaving unrelated entries untouched.
    if let Some(provider) = config.proxy_providers.get(name) {
        for node in &provider.nodes {
            if files.isolated_udp_disabled.contains(node) {
                config.isolated_udp_disabled.insert(node.clone());
            } else {
                config.isolated_udp_disabled.remove(node);
            }
        }
    }
    stats.finish(warnings);
    // Re-expand groups that consume this provider or whose explicit members are
    // typed by its changed nodes. Native TOML overrides keep their own expansion.
    let outbound_types = if needs_exclude {
        outbound_type_names(&config.outbounds)
    } else {
        BTreeMap::new()
    };
    let group_kinds = if needs_exclude {
        group_kinds_from_config(config)
    } else {
        BTreeMap::new()
    };
    let mut type_dependencies = BTreeSet::new();
    if needs_exclude {
        let mut changed_nodes = previous_nodes;
        changed_nodes.extend(
            config
                .proxy_providers
                .get(name)
                .into_iter()
                .flat_map(|provider| provider.nodes.iter().map(|node| node.to_ascii_lowercase())),
        );
        for group in &raw.proxy_groups {
            if group.exclude_type.is_none()
                || source
                    .inputs
                    .native_group_names
                    .contains(&group.name.to_ascii_lowercase())
            {
                continue;
            }
            if group
                .proxies
                .iter()
                .any(|member| changed_nodes.contains(&member.to_ascii_lowercase()))
            {
                type_dependencies.insert(group.name.to_ascii_lowercase());
            }
        }
    }
    let mut to_rebuild = BTreeSet::new();
    for group in &raw.proxy_groups {
        let key = group.name.to_ascii_lowercase();
        if source.inputs.native_group_names.contains(&key) {
            continue;
        }
        let provider_dependency = config
            .groups
            .get(&group.name)
            .is_some_and(|active| active.providers.iter().any(|provider| provider == name));
        if provider_dependency || type_dependencies.contains(&key) {
            to_rebuild.insert(key);
        }
    }
    let mut budget = AutoMemberBudget::default();
    for (group, usage) in &source.inputs.auto_usage {
        if !to_rebuild.contains(group) {
            budget.carry(group, *usage);
        }
    }
    for group in &mut raw.proxy_groups {
        let key = group.name.to_ascii_lowercase();
        if !to_rebuild.contains(&key) {
            continue;
        }
        normalize_group(
            group,
            &config.proxy_providers,
            &source.inputs.top_level_proxies,
            &outbound_types,
            &group_kinds,
            &mut budget,
        )?;
        let expanded = expand_group(
            group,
            &config.proxy_providers,
            needs_exclude.then_some(&outbound_types),
            &source.inputs,
            warnings,
            &mut budget,
        )?;
        config.groups.insert(expanded.name.clone(), expanded);
    }
    raw.proxy_groups
        .retain(|group| to_rebuild.contains(&group.name.to_ascii_lowercase()));
    Ok((raw.proxy_groups, budget.finish()))
}

/// Bounds members copied by automatic inclusion. These apply only when an
/// `include-all*` group expands, so ordinary configurations are unaffected.
const MAX_AUTO_GROUP_MEMBERS: usize = 1_000_000;
const MAX_AUTO_GROUP_BYTES: usize = 64 * 1024 * 1024;

struct AutoMemberBudget {
    members: usize,
    bytes: usize,
    member_limit: usize,
    byte_limit: usize,
    usage: BTreeMap<String, AutoMemberUsage>,
    active: Option<String>,
}

impl Default for AutoMemberBudget {
    fn default() -> Self {
        Self {
            members: 0,
            bytes: 0,
            member_limit: MAX_AUTO_GROUP_MEMBERS,
            byte_limit: MAX_AUTO_GROUP_BYTES,
            usage: BTreeMap::new(),
            active: None,
        }
    }
}

impl AutoMemberBudget {
    #[cfg(test)]
    fn with_limits(member_limit: usize, byte_limit: usize) -> Self {
        Self {
            members: 0,
            bytes: 0,
            member_limit,
            byte_limit,
            usage: BTreeMap::new(),
            active: None,
        }
    }

    fn begin_group(&mut self, group: &str) {
        let key = group.to_ascii_lowercase();
        self.usage.entry(key.clone()).or_default();
        self.active = Some(key);
    }

    fn carry(&mut self, group: &str, usage: AutoMemberUsage) {
        self.members = self.members.saturating_add(usage.members);
        self.bytes = self.bytes.saturating_add(usage.bytes);
        self.usage.insert(group.to_ascii_lowercase(), usage);
    }

    fn finish(self) -> BTreeMap<String, AutoMemberUsage> {
        self.usage
            .into_iter()
            .filter(|(_, usage)| usage.members > 0 || usage.bytes > 0)
            .collect()
    }

    fn add(&mut self, name: &str, context: &str) -> Result<(), ConfigError> {
        self.members = self.members.saturating_add(1);
        self.bytes = self.bytes.saturating_add(name.len());
        if let Some(group) = &self.active
            && let Some(usage) = self.usage.get_mut(group)
        {
            usage.members = usage.members.saturating_add(1);
            usage.bytes = usage.bytes.saturating_add(name.len());
        }
        if self.members > self.member_limit || self.bytes > self.byte_limit {
            return Err(ConfigError::Invalid(format!(
                "{context} automatic expansion exceeds {} members or {} bytes [mihomo-auto-group-limit]",
                self.member_limit, self.byte_limit
            )));
        }
        Ok(())
    }
}

fn outbound_type_name(outbound: &Outbound) -> &'static str {
    match outbound {
        Outbound::Direct => "Direct",
        Outbound::Reject => "Reject",
        Outbound::Socks5(_) => "Socks5",
        Outbound::Http(_) => "Http",
        Outbound::Shadowsocks(_) => "Shadowsocks",
        Outbound::Trojan(_) => "Trojan",
        Outbound::Vless(_) => "Vless",
        Outbound::Vmess(_) => "Vmess",
        Outbound::Hysteria2(_) => "Hysteria2",
        Outbound::Tuic(_) => "Tuic",
        Outbound::Ssh(_) => "Ssh",
    }
}

fn outbound_type_names(outbounds: &BTreeMap<String, Outbound>) -> BTreeMap<String, &'static str> {
    outbounds
        .iter()
        .map(|(name, outbound)| (name.to_ascii_lowercase(), outbound_type_name(outbound)))
        .collect()
}

fn group_kinds_by_name(groups: &[MihomoGroup]) -> BTreeMap<String, GroupKind> {
    groups
        .iter()
        .filter_map(|group| {
            GroupKind::parse(&group.kind).map(|kind| (group.name.to_ascii_lowercase(), kind))
        })
        .collect()
}

fn group_kinds_from_config(config: &Config) -> BTreeMap<String, GroupKind> {
    config
        .groups
        .iter()
        .map(|(name, group)| (name.to_ascii_lowercase(), group.kind))
        .collect()
}

fn member_type_name(
    name: &str,
    outbounds: &BTreeMap<String, &'static str>,
    groups: Option<&BTreeMap<String, GroupKind>>,
) -> Option<&'static str> {
    if name.eq_ignore_ascii_case(DIRECT) {
        return Some("Direct");
    }
    if name.eq_ignore_ascii_case(REJECT) {
        return Some("Reject");
    }
    let key = name.to_ascii_lowercase();
    outbounds.get(&key).copied().or_else(|| {
        groups
            .and_then(|groups| groups.get(&key))
            .map(|kind| kind.clash_type())
    })
}

/// `exclude-type` uses full upstream type names; whitespace is significant.
fn compile_exclude_types(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut types: Vec<String> = value
        .split('|')
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    types.sort_unstable();
    types.dedup();
    types
}

fn ascii_ignore_case_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
}

fn type_list_contains(excluded: &[String], kind: &str) -> bool {
    !excluded.is_empty()
        && excluded
            .binary_search_by(|probe| ascii_ignore_case_cmp(probe, kind))
            .is_ok()
}

/// Provider `exclude-type` matches the declared proxy type token, unlike the
/// group form, which matches the resolved outbound type name.
fn provider_type_excluded(kind: &str, excluded: &[String]) -> bool {
    type_list_contains(excluded, kind)
}

fn type_excluded(
    name: &str,
    excluded: &[String],
    outbounds: &BTreeMap<String, &'static str>,
    groups: Option<&BTreeMap<String, GroupKind>>,
) -> bool {
    member_type_name(name, outbounds, groups).is_some_and(|kind| type_list_contains(excluded, kind))
}

/// `filter`, `exclude-filter`, and `exclude-type` over one group declaration.
struct GroupFilters {
    include: Option<CompiledFilter>,
    exclude: Option<CompiledFilter>,
    exclude_types: Vec<String>,
}

impl GroupFilters {
    fn new(group: &MihomoGroup, context: &str) -> Result<Self, ConfigError> {
        let include = group
            .filter
            .as_deref()
            .map(|pattern| CompiledFilter::new(pattern, context))
            .transpose()?;
        let exclude = group
            .exclude_filter
            .as_deref()
            .map(|pattern| CompiledFilter::new(pattern, context))
            .transpose()?;
        Ok(Self {
            include,
            exclude,
            exclude_types: compile_exclude_types(group.exclude_type.as_deref()),
        })
    }

    /// Name filters apply only to automatically derived members.
    fn allows_name(&self, name: &str, context: &str) -> Result<bool, ConfigError> {
        if let Some(filter) = &self.include
            && !filter.is_match(name, context)?
        {
            return Ok(false);
        }
        if let Some(filter) = &self.exclude
            && filter.is_match(name, context)?
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Type exclusion applies to explicit and automatic members alike.
    fn excludes_member(
        &self,
        name: &str,
        outbounds: &BTreeMap<String, &'static str>,
        groups: Option<&BTreeMap<String, GroupKind>>,
    ) -> bool {
        type_excluded(name, &self.exclude_types, outbounds, groups)
    }

    /// Provider nodes are proxies, so only outbound types can match.
    fn excludes_provider_member(
        &self,
        name: &str,
        outbounds: Option<&BTreeMap<String, &'static str>>,
    ) -> bool {
        let Some(outbounds) = outbounds else {
            return false;
        };
        type_excluded(name, &self.exclude_types, outbounds, None)
    }
}

/// Add `include-all-proxies` nodes to `members` in sorted top-level order.
fn add_auto_top_level_members(
    filters: &GroupFilters,
    top_level: &[String],
    outbounds: &BTreeMap<String, &'static str>,
    groups: &BTreeMap<String, GroupKind>,
    context: &str,
    members: &mut IndexSet<String>,
    budget: &mut AutoMemberBudget,
) -> Result<(), ConfigError> {
    for name in top_level {
        if is_reserved(name)
            || !filters.allows_name(name, context)?
            || filters.excludes_member(name, outbounds, Some(groups))
            || members.contains(name)
        {
            continue;
        }
        budget.add(name, context)?;
        members.insert(name.clone());
    }
    Ok(())
}

/// Replace the declaration's explicit and automatic top-level members with the
/// effective static list, and its provider set with the effective provider set.
/// Expansion and cold bootstrap then see only filtered, deduplicated results.
fn normalize_group<V>(
    group: &mut MihomoGroup,
    providers: &BTreeMap<String, V>,
    top_level: &[String],
    outbounds: &BTreeMap<String, &'static str>,
    group_kinds: &BTreeMap<String, GroupKind>,
    budget: &mut AutoMemberBudget,
) -> Result<(), ConfigError> {
    let auto_proxies = group.include_all || group.include_all_proxies;
    let auto_providers = group.include_all || group.include_all_providers;
    if !auto_proxies && !auto_providers && group.exclude_type.is_none() {
        return Ok(());
    }
    let context = format!("proxy group `{}`", group.name);
    budget.begin_group(&group.name);
    let filters = GroupFilters::new(group, &context)?;
    let mut members = IndexSet::new();
    for member in std::mem::take(&mut group.proxies) {
        if member.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{context} has an empty member"
            )));
        }
        if filters.excludes_member(&member, outbounds, Some(group_kinds)) {
            continue;
        }
        members.insert(member);
    }
    if auto_proxies {
        add_auto_top_level_members(
            &filters,
            top_level,
            outbounds,
            group_kinds,
            &context,
            &mut members,
            budget,
        )?;
    }
    group.proxies = members.into_iter().collect();
    if auto_providers {
        let mut names = Vec::with_capacity(providers.len());
        for name in providers.keys() {
            budget.add(name, &context)?;
            names.push(name.clone());
        }
        group.providers = names;
    }
    Ok(())
}

fn normalize_groups<V>(
    groups: &mut [MihomoGroup],
    providers: &BTreeMap<String, V>,
    top_level: &[String],
    outbounds: &BTreeMap<String, &'static str>,
    group_kinds: &BTreeMap<String, GroupKind>,
    budget: &mut AutoMemberBudget,
) -> Result<(), ConfigError> {
    for group in groups {
        normalize_group(group, providers, top_level, outbounds, group_kinds, budget)?;
    }
    Ok(())
}

/// Re-apply `exclude-type` once provider node types are known. This pass only
/// removes static members and cannot add new ones.
fn refilter_explicit_types(
    groups: &mut [MihomoGroup],
    outbounds: &BTreeMap<String, &'static str>,
    group_kinds: &BTreeMap<String, GroupKind>,
) {
    for group in groups {
        let excluded = compile_exclude_types(group.exclude_type.as_deref());
        if excluded.is_empty() {
            continue;
        }
        group
            .proxies
            .retain(|member| !type_excluded(member, &excluded, outbounds, Some(group_kinds)));
    }
}

fn provider_group_members<'a>(
    group: &MihomoGroup,
    providers: &'a BTreeMap<String, ProxyProvider>,
    filters: &GroupFilters,
    outbounds: Option<&BTreeMap<String, &'static str>>,
    context: &str,
    budget: &mut AutoMemberBudget,
    members: &mut IndexSet<&'a str>,
) -> Result<(), ConfigError> {
    let automatic = group.include_all || group.include_all_providers;
    let mut seen = IndexSet::new();
    // Deduplicate `use` before filtering so a repeated name scans its provider once.
    for provider_name in group
        .providers
        .iter()
        .filter(|name| seen.insert(name.as_str()))
    {
        let provider = providers.get(provider_name).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{context} references unknown proxy provider `{provider_name}`"
            ))
        })?;
        for node in &provider.nodes {
            if !filters.allows_name(node, context)?
                || filters.excludes_provider_member(node, outbounds)
                || members.contains(node.as_str())
            {
                continue;
            }
            if automatic {
                budget.add(node, context)?;
            }
            members.insert(node.as_str());
        }
    }
    Ok(())
}

fn expand_group(
    group: &MihomoGroup,
    providers: &BTreeMap<String, ProxyProvider>,
    outbounds: Option<&BTreeMap<String, &'static str>>,
    inputs: &crate::provider_update::ProviderInputs,
    warnings: &mut Vec<String>,
    budget: &mut AutoMemberBudget,
) -> Result<ProxyGroup, ConfigError> {
    let name = group.name.clone();
    require_proxy_name(&name, "proxy group")?;
    if is_reserved(&name) {
        return Err(ConfigError::Invalid(format!(
            "proxy group name `{name}` is reserved"
        )));
    }
    warn_extra(warnings, &format!("proxy group `{name}`"), &group.extra);
    if group.interval == Some(0) {
        return Err(ConfigError::Invalid(format!(
            "proxy group `{name}` interval must be greater than zero"
        )));
    }
    if group.timeout == Some(0) {
        return Err(ConfigError::Invalid(format!(
            "proxy group `{name}` timeout must be greater than zero"
        )));
    }

    let kind = GroupKind::parse(&group.kind).ok_or_else(|| {
        ConfigError::Unsupported(format!(
            "proxy group `{name}` uses unsupported type `{}`",
            group.kind
        ))
    })?;
    let context = format!("proxy group `{name}`");
    let (strategy, hash_key) = if kind == GroupKind::LoadBalance {
        // mihomo defaults an unspecified strategy to consistent hashing.
        crate::model::load_balance_options(
            &context,
            group.strategy.as_deref(),
            group.hash_key.as_deref(),
            LoadBalanceStrategy::ConsistentHashing,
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
    let filters = GroupFilters::new(group, &context)?;
    if group.include_all || group.include_all_providers {
        budget.begin_group(&name);
    }

    let mut members: IndexSet<&str> = IndexSet::new();
    for member in &group.proxies {
        if member.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{context} has an empty member"
            )));
        }
        members.insert(member.as_str());
    }
    provider_group_members(
        group,
        providers,
        &filters,
        outbounds,
        &context,
        budget,
        &mut members,
    )?;
    let provider_names = group.providers.clone();
    let mut members: Vec<String> = members.into_iter().map(str::to_owned).collect();

    let mut fallback = group.empty_fallback.clone();
    if members.is_empty() {
        // Only an unavailable subscription can supply a temporary fallback.
        // Keep its declaration unchanged so recovery restores normal expansion.
        if fallback.is_none()
            && provider_names
                .iter()
                .any(|provider| inputs.is_deferred(crate::ProviderSource::Proxy, provider))
        {
            fallback = Some(REJECT.to_owned());
        }
        match fallback.as_deref() {
            Some(fallback) if !fallback.trim().is_empty() => members.push(fallback.to_string()),
            _ => {
                return Err(ConfigError::Invalid(format!(
                    "proxy group `{name}` has no members after provider expansion and filtering"
                )));
            }
        }
    }

    let mut url = group.url.clone();
    let mut interval_secs = group.interval;
    let mut timeout_ms = group.timeout;
    let mut lazy = group.lazy;
    let mut expected_status = group.expected_status;
    if matches!(
        kind,
        GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance
    ) && url.is_none()
        && let Some((provider_name, health)) = provider_names.iter().find_map(|provider_name| {
            providers
                .get(provider_name)
                .filter(|provider| provider.health_check.enabled)
                .map(|provider| (provider_name, provider.health_check.clone()))
        })
    {
        warnings.push(format!(
                "proxy group `{name}` has no health-check URL; adopting settings from proxy provider `{provider_name}`"
            ));
        url = health.url;
        interval_secs = interval_secs.or(health.interval_secs);
        timeout_ms = timeout_ms.or(health.timeout_ms);
        lazy = lazy.or(health.lazy);
        expected_status = expected_status.or(health.expected_status);
    }

    let mut default_selected = group.default_selected.clone();
    if let Some(selected) = default_selected.as_deref()
        && !members
            .iter()
            .any(|member| member.eq_ignore_ascii_case(selected))
    {
        warnings.push(format!(
            "proxy group `{name}` default-selected `{selected}` is not a member; ignored"
        ));
        default_selected = None;
    }

    let mut parsed = ProxyGroup::new(name, kind, members);
    parsed.url = url;
    parsed.interval_secs = interval_secs;
    parsed.tolerance_ms = group.tolerance;
    parsed.providers = provider_names;
    parsed.filter = group.filter.clone();
    parsed.exclude_filter = group.exclude_filter.clone();
    parsed.default_selected = default_selected;
    parsed.empty_fallback = fallback;
    parsed.expected_status = expected_status;
    parsed.max_failed_times = group.max_failed_times;
    parsed.timeout_ms = timeout_ms;
    parsed.lazy = lazy;
    parsed.icon = group.icon.clone();
    parsed.hidden = group.hidden;
    parsed.disable_udp = group.disable_udp;
    parsed.strategy = strategy;
    parsed.hash_key = hash_key;
    Ok(parsed)
}

fn convert_dns(
    dns: Option<MihomoDns>,
    raw_hosts: BTreeMap<String, HostsValue>,
    yaml_dns: bool,
    warnings: &mut Vec<String>,
) -> Result<DnsConfig, ConfigError> {
    let hosts = parse_hosts(raw_hosts, "hosts")?;
    let Some(dns) = dns else {
        return Ok(DnsConfig {
            cache_max_size: MIHOMO_DNS_CACHE_DEFAULT,
            hosts: hosts.addresses,
            host_aliases: hosts.aliases,
            ..DnsConfig::default()
        });
    };
    warn_extra(warnings, "dns", &dns.extra);
    let listen = dns
        .listen
        .as_deref()
        .map(|value| {
            value.parse::<SocketAddr>().map_err(|error| {
                ConfigError::Invalid(format!(
                    "dns.listen: invalid socket address `{value}`: {error}"
                ))
            })
        })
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
    let (fake_ip_range, fake_ip_range6) = native::fake_ip_ranges(
        dns.fake_ip_range.as_deref(),
        dns.fake_ip_range6.as_deref(),
        mode,
    )?;
    let fake_ip_filter_mode = parse_fake_ip_filter_mode(
        dns.fake_ip_filter_mode.as_deref(),
        "dns.fake-ip-filter-mode",
    )?;

    let mut nameserver_policy = IndexMap::new();
    for (key, values) in dns.nameserver_policy {
        if key.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "dns.nameserver-policy key must not be empty".to_string(),
            ));
        }
        let servers = parse_servers(&values.into_vec(), &format!("dns.nameserver-policy.{key}"))?;
        nameserver_policy.insert(key, servers);
    }
    let nameserver_policy = expand_nameserver_policy(nameserver_policy, warnings)?;

    let cache_algorithm = match dns.cache_algorithm.as_deref() {
        Some(value) => CacheAlgorithm::parse(value).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "unknown dns.cache-algorithm `{value}`; expected lru or arc"
            ))
        })?,
        None => CacheAlgorithm::default(),
    };
    let cache_max_size = resolve_cache_size(
        dns.cache_max_size,
        MIHOMO_DNS_CACHE_DEFAULT,
        "dns.cache-max-size",
    )?;
    let fallback = parse_servers(&dns.fallback, "dns.fallback")?;
    let fallback_filter = dns
        .fallback_filter
        .map(|filter| filter.into_config(warnings))
        .transpose()?
        .or_else(|| (yaml_dns && !fallback.is_empty()).then(Default::default));

    Ok(DnsConfig {
        enable: dns.enable.unwrap_or(true),
        strict: dns.strict,
        listen,
        mode,
        ipv6: dns.ipv6.unwrap_or(false),
        nameservers: parse_servers(&dns.nameserver, "dns.nameserver")?,
        fallback_lazy_query: dns
            .fallback_lazy_query
            .unwrap_or(!yaml_dns || fallback.is_empty()),
        fallback,
        fallback_filter,
        fake_ip_range,
        fake_ip_disable_v4: dns.fake_ip_range.as_deref() == Some(""),
        fake_ip_range6,
        fake_ip_check_ipv6: yaml_dns && fake_ip_range6.is_some(),
        fake_ip_filter_mode,
        fake_ip_filter: dns.fake_ip_filter,
        hosts: hosts.addresses,
        host_aliases: hosts.aliases,
        use_hosts: dns.use_hosts.unwrap_or(true),
        use_system_hosts: dns.use_system_hosts.unwrap_or(true),
        respect_rules: dns.respect_rules,
        default_nameservers: parse_servers(&dns.default_nameserver, "dns.default-nameserver")?,
        proxy_server_nameservers: parse_servers(
            &dns.proxy_server_nameserver,
            "dns.proxy-server-nameserver",
        )?,
        nameserver_policy_terminal: yaml_dns && !nameserver_policy.is_empty(),
        nameserver_policy,
        direct_nameservers: parse_servers(&dns.direct_nameserver, "dns.direct-nameserver")?,
        direct_nameserver_follow_policy: dns.direct_nameserver_follow_policy.unwrap_or(false),
        prefer_h3: dns.prefer_h3,
        cache_algorithm,
        cache_max_size,
    })
}

fn convert_tun(
    tun: Option<MihomoTun>,
    warnings: &mut Vec<String>,
) -> Result<Option<TunConfig>, ConfigError> {
    let Some(tun) = tun else {
        return Ok(None);
    };
    warn_extra(warnings, "tun", &tun.extra);
    let mut route_exclude_address = Vec::with_capacity(tun.route_exclude_address.len());
    for value in tun.route_exclude_address {
        let network = value.parse::<IpNet>().map_err(|error| {
            ConfigError::Invalid(format!(
                "tun.route-exclude-address: invalid CIDR `{value}`: {error}"
            ))
        })?;
        route_exclude_address.push(network);
    }
    let route_address = crate::model::parse_route_addresses(&tun.route_address)
        .map_err(|error| ConfigError::Invalid(format!("tun.route-address: {error}")))?;
    let mut include_uid = crate::model::parse_uid_values(&tun.include_uid);
    include_uid.extend(
        crate::model::parse_uid_ranges(&tun.include_uid_range)
            .map_err(|error| ConfigError::Invalid(format!("tun.include-uid-range: {error}")))?,
    );
    let mut exclude_uid = crate::model::parse_uid_values(&tun.exclude_uid);
    exclude_uid.extend(
        crate::model::parse_uid_ranges(&tun.exclude_uid_range)
            .map_err(|error| ConfigError::Invalid(format!("tun.exclude-uid-range: {error}")))?,
    );
    let parse_macs = |values: &[String], key: &str| -> Result<Vec<[u8; 6]>, ConfigError> {
        values
            .iter()
            .map(|value| {
                crate::model::parse_mac_address(value)
                    .map_err(|error| ConfigError::Invalid(format!("{key}: {error}")))
            })
            .collect()
    };
    Ok(Some(TunConfig {
        enable: tun.enable,
        device: tun.device.filter(|value| !value.trim().is_empty()),
        stack: tun.stack,
        auto_route: tun.auto_route,
        auto_redirect: tun.auto_redirect,
        auto_detect_interface: tun.auto_detect_interface,
        strict_route: tun.strict_route,
        dns_hijack: tun.dns_hijack,
        route_exclude_address,
        route_address,
        include_interface: tun.include_interface,
        exclude_interface: tun.exclude_interface,
        include_uid,
        exclude_uid,
        include_mac_address: parse_macs(&tun.include_mac_address, "tun.include-mac-address")?,
        exclude_mac_address: parse_macs(&tun.exclude_mac_address, "tun.exclude-mac-address")?,
        mtu: tun.mtu,
    }))
}

fn convert_ebpf(
    ebpf: Option<MihomoEbpf>,
    default_enable: bool,
    warnings: &mut Vec<String>,
) -> EbpfConfig {
    let Some(ebpf) = ebpf else {
        return EbpfConfig {
            enable: default_enable,
            ..EbpfConfig::default()
        };
    };
    warn_extra(warnings, "ebpf", &ebpf.extra);
    EbpfConfig {
        enable: ebpf.enable.unwrap_or(default_enable),
        interfaces: ebpf.interfaces,
        local_tcp: ebpf.local_tcp,
        udp_socket: ebpf.udp_socket.unwrap_or(false),
        tcp_socket: ebpf.tcp_socket.unwrap_or(false),
        require: ebpf.require,
        max_rules: ebpf.max_rules.unwrap_or(EBPF_MAX_RULES_DEFAULT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_with_base(config: &str, base: &Path) -> BuildResult {
        parse_at(config, Some(base)).expect("config should parse")
    }

    #[test]
    fn controller_shorthand_warns_for_blank_secrets_even_with_lan_disabled() {
        let yaml = r#"
mixed-port: 7890
allow-lan: false
external-controller: ':9090'
rules: ['MATCH,DIRECT']
"#;
        for (setting, secret, warn) in [
            ("", None, true),
            ("secret: null", None, true),
            ("secret: ''", None, true),
            ("secret: '   '", Some("   "), true),
            ("secret: fixture-secret", Some("fixture-secret"), false),
        ] {
            let loaded = crate::parse_mihomo(&format!("{yaml}{setting}")).expect("wildcard API");
            let api = loaded.config.api.expect("api");
            assert_eq!(api.listen, "0.0.0.0:9090".parse().expect("address"));
            assert_eq!(api.secret.as_deref(), secret);
            assert_eq!(
                loaded.config.inbounds[0].listen,
                "127.0.0.1:7890".parse().expect("address")
            );
            if warn {
                assert_eq!(loaded.warnings.len(), 1);
                assert!(loaded.warnings[0].contains("[api-secret-blank]"));
                assert!(loaded.warnings[0].contains("0.0.0.0:9090"));
            } else {
                assert!(loaded.warnings.is_empty());
            }
        }
    }

    #[test]
    fn proxy_binds_require_explicit_lan_access() {
        let ports = "mixed-port: 7890\nport: 7891\nsocks-port: 7892\nrules: ['MATCH,DIRECT']\n";
        for (address, lan_ip) in [
            ("*", "0.0.0.0"),
            ("0.0.0.0", "0.0.0.0"),
            ("192.0.2.1", "192.0.2.1"),
            ("::", "::"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            for (allow, expected) in [
                ("", "127.0.0.1"),
                ("allow-lan: false", "127.0.0.1"),
                ("allow-lan: true", lan_ip),
            ] {
                let loaded =
                    crate::parse_mihomo(&format!("{ports}bind-address: '{address}'\n{allow}"))
                        .expect("proxy listeners");
                let config = loaded.config;
                let expected: IpAddr = expected.parse().expect("IP");
                assert_eq!(config.bind_address.as_deref(), Some(address));
                assert_eq!(config.inbounds.len(), 3);
                for inbound in config.inbounds {
                    assert_eq!(inbound.listen.ip(), expected, "{address} {allow}");
                }
            }
        }
    }

    #[test]
    fn zero_listener_ports_disable_only_their_listener() {
        let loaded =
            crate::parse_mihomo("mixed-port: 0\nsocks-port: 7892\nrules: ['MATCH,DIRECT']\n")
                .expect("one enabled listener");
        assert_eq!(loaded.config.inbounds.len(), 1);
        assert_eq!(loaded.config.inbounds[0].name, "socks");

        let error =
            crate::parse_mihomo("mixed-port: 0\nport: 0\nsocks-port: 0\nrules: ['MATCH,DIRECT']\n")
                .expect_err("no enabled listener");
        assert!(error.to_string().contains("enables no inbound listener"));
    }

    #[test]
    fn blank_controller_disables_api_and_localhost_stays_loopback() {
        let loaded = crate::parse_mihomo(
            "mixed-port: 7890\nexternal-controller: ''\nrules: ['MATCH,DIRECT']\n",
        )
        .expect("blank controller");
        assert!(loaded.config.api.is_none());
        assert!(loaded.warnings.is_empty());

        let loaded = crate::parse_mihomo(
            "mixed-port: 7890\nexternal-controller: 'LOCALHOST:9090'\nrules: ['MATCH,DIRECT']\n",
        )
        .expect("loopback controller");
        let api = loaded.config.api.expect("api");
        assert_eq!(api.listen, "127.0.0.1:9090".parse().expect("address"));
        assert!(loaded.warnings.is_empty());

        for controller in [":0", "localhost:0", "127.0.0.1:0"] {
            let error = crate::parse_mihomo(&format!(
                "mixed-port: 7890\nexternal-controller: '{controller}'\nrules: ['MATCH,DIRECT']\n"
            ))
            .expect_err("ephemeral controller");
            assert!(error.to_string().contains("must not be zero"));
        }
    }

    #[test]
    fn maps_proxy_access_controls_and_rejects_malformed_shapes() {
        for port in ["mixed-port", "port", "socks-port"] {
            for allow in [false, true] {
                let yaml = format!(
                    r#"
{port}: 7890
allow-lan: {allow}
authentication: ['fixture-user:fixture-pass']
lan-allowed-ips: ['192.0.2.0/24']
lan-disallowed-ips: ['192.0.2.66/32']
skip-auth-prefixes: ['192.0.2.0/28']
external-controller: ':9090'
secret: fixture-secret
rules: ['MATCH,DIRECT']
"#
                );
                let loaded = crate::parse_mihomo(&yaml).expect("protected proxy");
                let name = port.trim_end_matches("-port");
                let name = if port == "port" { "http" } else { name };
                assert!(loaded.config.inbound_access.contains_key(name));
                assert!(matches!(
                    loaded
                        .config
                        .resolve_inbound_access(name, "192.0.2.20".parse().expect("ip")),
                    xudao_common::inbound::InboundAccess::Authenticate(_)
                ));
                assert!(matches!(
                    loaded
                        .config
                        .resolve_inbound_access(name, "192.0.2.66".parse().expect("ip")),
                    xudao_common::inbound::InboundAccess::Deny
                ));
                let debug = format!("{:?}", loaded.config.inbound_access);
                assert!(!debug.contains("fixture-user"));
                assert!(!debug.contains("192.0.2."));
            }
        }
        for value in ["'fixture-user:fixture-pass'", "{user: pass}"] {
            let yaml =
                format!("mixed-port: 7890\nauthentication: {value}\nrules: ['MATCH,DIRECT']\n");
            let error = crate::parse_mihomo(&yaml).expect_err("malformed authentication");
            assert!(matches!(error, ConfigError::Unsupported(_)));
            let message = error.to_string();
            assert!(message.contains("[mihomo-inbound-access]"));
            assert!(!message.contains("fixture-"));
        }
        let yaml = "mixed-port: 7890\nlisteners:\n  - name: tls\n    type: http\n    port: 1080\n    certificate: /private/cert.pem\nrules: ['MATCH,DIRECT']\n";
        let error = crate::parse_mihomo(yaml).expect_err("TLS listener stays closed");
        assert!(error.to_string().contains("[mihomo-inbound-access]"));
        assert!(!error.to_string().contains("/private/cert.pem"));
    }

    #[test]
    fn null_and_empty_proxy_access_lists_are_inactive() {
        for empty in ["null", "[]"] {
            let yaml = format!(
                r#"
mixed-port: 7890
allow-lan: true
authentication: {empty}
lan-allowed-ips: {empty}
lan-disallowed-ips: {empty}
rules: ['MATCH,DIRECT']
"#
            );
            let loaded = crate::parse_mihomo(&yaml).expect("inactive lists");
            assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        }
    }

    #[test]
    fn parses_top_level_hosts_map() {
        let loaded = crate::parse_mihomo(
            r#"
mixed-port: 7890
hosts:
  'Example.COM.': 192.0.2.20
  dual.example:
    - 192.0.2.21
    - '2001:db8::21'
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("config should parse");
        assert_eq!(
            loaded.config.dns.hosts["example.com"],
            ["192.0.2.20".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(
            loaded.config.dns.hosts["dual.example"],
            [
                "192.0.2.21".parse::<IpAddr>().expect("ip"),
                "2001:db8::21".parse::<IpAddr>().expect("ip")
            ]
        );
    }

    #[test]
    fn parses_dns_cache_algorithm_and_defaults_to_lru() {
        let loaded = crate::parse_mihomo(
            r#"
mixed-port: 7890
dns:
  enable: true
  cache-algorithm: arc
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("config should parse");
        assert_eq!(loaded.config.dns.cache_algorithm, CacheAlgorithm::Arc);
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("cache-algorithm"))
        );

        let loaded = crate::parse_mihomo("mixed-port: 7890\nrules: ['MATCH,DIRECT']\n")
            .expect("config should parse");
        assert_eq!(loaded.config.dns.cache_algorithm, CacheAlgorithm::Lru);
    }

    #[test]
    fn parses_dns_cache_size_defaults_and_aliases() {
        for yaml in [
            "mixed-port: 7890\nrules: ['MATCH,DIRECT']\n",
            "mixed-port: 7890\ndns: {}\nrules: ['MATCH,DIRECT']\n",
        ] {
            let loaded = crate::parse_mihomo(yaml).expect("config should parse");
            assert_eq!(loaded.config.dns.cache_max_size, 4096, "{yaml}");
        }

        for (settings, expected) in [
            ("", 4096),
            ("cache-size: 0", 4096),
            ("cache-size: 8192", 8192),
            ("cache-max-size: 8192", 8192),
            ("cache-max-size: 12288", 12288),
        ] {
            let loaded = crate::parse_mihomo(&format!(
                "mixed-port: 7890\ndns: {{enable: true, {settings}}}\nrules: ['MATCH,DIRECT']\n"
            ))
            .expect("config should parse");
            assert_eq!(loaded.config.dns.cache_max_size, expected, "{settings}");
        }
    }

    #[test]
    fn rejects_invalid_or_conflicting_dns_cache_sizes() {
        for settings in ["cache-size: -1", "cache-max-size: 65537"] {
            let error = crate::parse_mihomo(&format!(
                "mixed-port: 7890\ndns: {{enable: true, {settings}}}\nrules: ['MATCH,DIRECT']\n"
            ))
            .expect_err("invalid cache size");
            assert!(error.to_string().contains("[dns-cache-size]"), "{error}");
        }

        let error = crate::parse_mihomo(
            "mixed-port: 7890\ndns: {enable: true, cache-size: 8192, cache-max-size: 4096}\nrules: ['MATCH,DIRECT']\n",
        )
        .expect_err("conflicting aliases");
        assert!(error.to_string().contains("cache"), "{error}");
    }

    #[test]
    fn expands_compound_nameserver_policy_keys_for_dns_geosites() {
        let loaded = crate::parse_mihomo(
            r#"
mixed-port: 7890
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [1.1.1.1]
  nameserver-policy:
    "geosite:cn,private,apple": [223.5.5.5]
    "www.baidu.com,+.google.cn": [114.114.114.114]
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("config should parse");
        assert_eq!(
            loaded
                .config
                .dns
                .nameserver_policy
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "geosite:cn",
                "geosite:private",
                "geosite:apple",
                "www.baidu.com",
                "+.google.cn"
            ]
        );
        assert_eq!(
            loaded.config.dns.geosite_codes(),
            ["apple", "cn", "private"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    }

    #[test]
    fn warns_and_keeps_first_on_conflicting_compound_policy_keys() {
        let loaded = crate::parse_mihomo(
            r#"
mixed-port: 7890
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [1.1.1.1]
  nameserver-policy:
    "a.test,b.test": [1.1.1.1]
    "b.test": [8.8.8.8]
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("config should parse");
        assert_eq!(
            loaded.config.dns.nameserver_policy["b.test"][0].value,
            "1.1.1.1"
        );
        assert_eq!(loaded.warnings.len(), 1);
        assert!(loaded.warnings[0].contains("b.test"));
        assert!(!loaded.warnings[0].contains("8.8.8.8"));
    }

    #[test]
    fn rejects_empty_compound_nameserver_policy_patterns() {
        let error = crate::parse_mihomo(
            r#"
mixed-port: 7890
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    "a.test,,b.test": [223.5.5.5]
rules: ['MATCH,DIRECT']
"#,
        )
        .expect_err("empty pattern");
        assert!(error.to_string().contains("empty pattern"), "{error}");
    }

    #[test]
    fn dns_cache_algorithm_is_case_insensitive() {
        for (value, expected) in [("lru", CacheAlgorithm::Lru), ("ARC", CacheAlgorithm::Arc)] {
            let loaded = crate::parse_mihomo(&format!(
                "mixed-port: 7890\ndns: {{enable: true, cache-algorithm: '{value}'}}\nrules: ['MATCH,DIRECT']\n"
            ))
            .expect("config should parse");
            assert_eq!(loaded.config.dns.cache_algorithm, expected, "{value}");
        }
    }

    #[test]
    fn rejects_unknown_dns_cache_algorithm() {
        let error = crate::parse_mihomo(
            "mixed-port: 7890\ndns: {enable: true, cache-algorithm: slru}\nrules: ['MATCH,DIRECT']\n",
        )
        .expect_err("unknown algorithm");
        assert!(error.to_string().contains("cache-algorithm"), "{error}");
    }

    #[test]
    fn rejects_invalid_top_level_hosts_values() {
        let error = crate::parse_mihomo(
            r#"
mixed-port: 7890
hosts:
  'bad.example': 'not-an-ip'
rules: ['MATCH,DIRECT']
"#,
        )
        .expect_err("invalid hosts entry");
        assert!(error.to_string().contains("hosts"), "{error}");
        assert!(error.to_string().contains("bad.example"), "{error}");
    }

    #[test]
    fn expands_provider_prefix_filters_and_empty_fallback() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("provider.yaml"),
            r#"
proxies:
  - { name: 'HK 01', type: direct }
  - { name: 'JP 01', type: direct }
  - { name: 'quota 1', type: direct }
  - { name: 'VM 01', type: vmess, server: 192.0.2.1, port: 443, uuid: 00000000-0000-0000-0000-000000000001 }
"#,
        )
        .expect("write provider");

        let config = r#"
mixed-port: 7890
proxy-providers:
  p:
    type: file
    path: provider.yaml
    exclude-filter: quota
    override:
      additional-prefix: '[p]'
proxy-groups:
  - name: all
    type: select
    use: [p]
    empty-fallback: REJECT
  - name: only-hk
    type: select
    use: [p]
    filter: '^\[p\]HK'
    empty-fallback: REJECT
  - name: none
    type: select
    use: [p]
    filter: '^\[p\]US'
    empty-fallback: REJECT
  - name: stale-default
    type: select
    use: [p]
    default-selected: missing
    empty-fallback: REJECT
  - name: dedup
    type: select
    use: [p, p]
    proxies: ['[p]JP 01', '[p]JP 01', '[p]hk 01']
    filter: '^\[p\]'
    exclude-filter: 'VM'
    empty-fallback: REJECT
rules: ['MATCH,all']
"#;

        let result = parse_with_base(config, directory.path());
        assert_eq!(
            result.config.proxy_providers["p"].nodes,
            ["[p]HK 01", "[p]JP 01", "[p]VM 01"]
        );
        assert_eq!(result.config.groups["only-hk"].members, ["[p]HK 01"]);
        assert_eq!(result.config.groups["none"].members, ["REJECT"]);
        // Explicit JP wins its position; provider-only HK follows, and only
        // case-exact names merge.
        assert_eq!(
            result.config.groups["dedup"].members,
            ["[p]JP 01", "[p]hk 01", "[p]HK 01"]
        );
        assert!(
            result.config.groups["stale-default"]
                .default_selected
                .is_none()
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("default-selected"))
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("unsupported kind: `vmess`"))
        );
        assert!(matches!(
            result.config.resolve_outbound("[p]VM 01"),
            Some(Outbound::Vmess(_))
        ));
    }

    #[test]
    fn group_adopts_provider_health_check() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("provider.yaml"),
            "proxies:\n  - { name: node, type: direct }\n",
        )
        .expect("write provider");

        let config = r#"
port: 7890
proxy-providers:
  p:
    type: file
    path: provider.yaml
    health-check:
      enable: true
      url: http://health.example/generate_204
      interval: 123
      timeout: 4321
      lazy: true
      expected-status: 204
proxy-groups:
  - name: adopted
    type: fallback
    use: [p]
    interval: 10
  - name: partial
    type: fallback
    use: [p]
    timeout: 999
    expected-status: 200
  - name: explicit
    type: fallback
    use: [p]
    url: http://group.example/generate_204
    timeout: 999
rules: ['MATCH,DIRECT']
"#;

        let result = parse_with_base(config, directory.path());
        let adopted = &result.config.groups["adopted"];
        assert_eq!(
            adopted.url.as_deref(),
            Some("http://health.example/generate_204")
        );
        assert_eq!(adopted.interval_secs, Some(10));
        assert_eq!(adopted.timeout_ms, Some(4321));
        assert_eq!(adopted.lazy, Some(true));
        assert_eq!(adopted.expected_status, Some(204));

        let partial = &result.config.groups["partial"];
        assert_eq!(
            partial.url.as_deref(),
            Some("http://health.example/generate_204")
        );
        assert_eq!(partial.interval_secs, Some(123));
        assert_eq!(partial.timeout_ms, Some(999));
        assert_eq!(partial.lazy, Some(true));
        assert_eq!(partial.expected_status, Some(200));

        // A group with its own URL does not adopt provider settings.
        let explicit = &result.config.groups["explicit"];
        assert_eq!(
            explicit.url.as_deref(),
            Some("http://group.example/generate_204")
        );
        assert_eq!(explicit.interval_secs, None);
        assert_eq!(explicit.timeout_ms, Some(999));
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("adopting settings from proxy provider `p`"))
        );
    }

    #[test]
    fn records_rule_provider_metadata() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("ads.yaml"),
            "payload:\n  - '+.ads.example'\n  - tracker.example\n",
        )
        .expect("write ads");
        std::fs::write(
            directory.path().join("unused.yaml"),
            "payload:\n  - unused.example\n",
        )
        .expect("write unused");

        let config = r#"
mixed-port: 7890
rule-providers:
  ads:
    type: file
    behavior: domain
    format: yaml
    path: ads.yaml
  unused:
    type: file
    behavior: domain
    path: unused.yaml
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#;

        let result = parse_with_base(config, directory.path());
        let ads = &result.config.rule_providers["ads"];
        assert_eq!(ads.kind, ProxyProviderKind::File);
        assert_eq!(ads.behavior, "domain");
        assert_eq!(ads.format, "yaml");
        assert_eq!(ads.rule_count, 2);
        assert_eq!(result.config.rule_providers["unused"].rule_count, 0);
        assert_eq!(result.config.rule_providers["unused"].format, "yaml");

        let unused = &result.config.rule_provider_caches["unused"];
        assert_eq!(unused.kind, ProxyProviderKind::File);
        assert_eq!(unused.url, None);
        assert_eq!(unused.interval_secs, None);
        assert!(unused.headers.is_empty());
        assert_eq!(unused.path, directory.path().join("unused.yaml"));
    }

    #[test]
    fn retains_http_rule_provider_refresh_metadata() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "payload:\n  - '+.ads.example'\n  - tracker.example\n",
        )
        .expect("write cache");

        let config = r#"
mixed-port: 7890
rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://example.invalid/ads.yaml
    path: cache.yaml
    interval: 300
    header:
      User-Agent: [xudao-test]
      X-Single: value
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#;

        let result = parse_with_base(config, directory.path());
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
        assert_eq!(result.config.rule_providers["ads"].rule_count, 2);
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("interval is ignored"))
        );
    }

    #[test]
    fn derives_default_http_proxy_provider_cache_path() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let directory = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/feed.yaml?x=1";
        let relative = default_http_cache_relative(HttpCacheKind::Proxy, url);
        let cache = directory.path().join(&relative);
        std::fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache dir");
        std::fs::write(&cache, "proxies:\n  - {name: n1, type: direct}\n").expect("cache");

        for path in ["", "    \n    path: ''"] {
            let config = format!(
                r#"
mixed-port: 7890
proxy-providers:
  feed:
    type: http
    url: '{url}'
    {path}
proxy-groups:
  - {{name: exit, type: select, use: [feed]}}
rules: ['MATCH,exit']
"#
            );
            let result = parse_with_base(&config, directory.path());
            assert_eq!(result.config.proxy_providers["feed"].path, cache);
            assert_eq!(result.config.proxy_providers["feed"].nodes, ["n1"]);
        }
    }

    #[test]
    fn derives_default_http_rule_provider_cache_path() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let directory = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let relative = default_http_cache_relative(HttpCacheKind::Rule, url);
        let cache = directory.path().join(&relative);
        std::fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache dir");
        std::fs::write(
            &cache,
            "payload:\n  - '+.ads.example'\n  - tracker.example\n",
        )
        .expect("cache");

        let config = format!(
            r#"
mixed-port: 7890
rule-providers:
  ads:
    type: http
    behavior: domain
    url: '{url}'
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#
        );
        let result = parse_with_base(&config, directory.path());
        assert_eq!(
            result.config.rule_provider_caches["ads"].path,
            directory
                .path()
                .join("rules/5d606798ff54efae1f162b68771c8268")
        );
        assert_eq!(result.config.rule_providers["ads"].rule_count, 2);
    }

    #[test]
    fn accepts_no_resolve_on_ip_and_domain_rule_sets() {
        use xudao_rules::{RuleSetBehavior, RuleSetMatcher};

        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("private.yaml"),
            "payload:\n  - 10.0.0.0/8\n  - 192.168.0.0/16\n",
        )
        .expect("private IPs");
        std::fs::write(
            directory.path().join("domains.yaml"),
            "payload:\n  - '+.example.org'\n  - example.net\n",
        )
        .expect("domains");
        let config = r#"
mixed-port: 7890
rule-providers:
  private_ip: {type: file, behavior: ipcidr, path: private.yaml}
  domains: {type: file, behavior: domain, path: domains.yaml}
rules:
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,domains,DIRECT,no-resolve
  - MATCH,DIRECT
"#;
        let result = parse_with_base(config, directory.path());
        assert_eq!(result.config.rules.len(), 3);
        match &result.config.rules[0] {
            Rule::RuleSet {
                name,
                behavior: RuleSetBehavior::IpCidrNoResolve,
                matcher: RuleSetMatcher::Ip(matcher),
                target,
            } => {
                assert_eq!(name, "private_ip");
                assert_eq!(target, "DIRECT");
                assert!(matcher.contains("10.1.2.3".parse().expect("ip")));
                assert!(result.config.rules[0].no_resolve());
            }
            other => panic!("expected IP rule set, got {other:?}"),
        }
        assert!(matches!(
            &result.config.rules[1],
            Rule::RuleSet {
                name,
                behavior: RuleSetBehavior::Domain,
                matcher: RuleSetMatcher::Domain(_),
                target,
            } if name == "domains" && target == "DIRECT"
        ));
    }

    #[test]
    fn rejects_invalid_rule_set_options() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("private.yaml"),
            "payload:\n  - 10.0.0.0/8\n",
        )
        .expect("private IPs");
        std::fs::write(
            directory.path().join("classic.yaml"),
            "payload:\n  - DOMAIN,example.com\n",
        )
        .expect("classical");
        let base = r#"
mixed-port: 7890
rule-providers:
  private_ip: {type: file, behavior: ipcidr, path: private.yaml}
  classic: {type: file, behavior: classical, path: classic.yaml}
rules:
"#;
        for rule in [
            "RULE-SET,private_ip,DIRECT,resolve",
            "RULE-SET,private_ip,DIRECT,",
            "RULE-SET,private_ip,DIRECT,no_resolve",
            "RULE-SET,private_ip,DIRECT,no-resolve,extra",
            "RULE-SET,private_ip",
        ] {
            let error = parse_at(
                &format!("{base}  - {rule}\n  - MATCH,DIRECT\n"),
                Some(directory.path()),
            )
            .expect_err("invalid option");
            assert!(
                error.to_string().contains("RULE-SET expects 3 or 4 fields")
                    || error
                        .to_string()
                        .contains("RULE-SET fourth field must be no-resolve"),
                "{error}"
            );
        }
    }

    #[test]
    fn classical_no_resolve_forces_ip_entries() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("classic.yaml"),
            "payload:\n  - IP-CIDR,10.0.0.0/8\n  - DOMAIN-SUFFIX,example.com\n  - SRC-IP-CIDR,192.168.0.0/16\n",
        )
        .expect("classical");
        let config = r#"
mixed-port: 7890
rule-providers:
  classic: {type: file, behavior: classical, path: classic.yaml}
rules:
  - RULE-SET,classic,DIRECT,no-resolve
  - MATCH,DIRECT
"#;
        let result = parse_with_base(config, directory.path());
        assert!(matches!(
            &result.config.rules[0],
            Rule::IpCidr { no_resolve: true, target, .. } if target == "DIRECT"
        ));
        assert!(matches!(
            &result.config.rules[1],
            Rule::DomainSuffix { target, .. } if target == "DIRECT"
        ));
        assert!(matches!(
            &result.config.rules[2],
            Rule::SrcIpCidr { target, .. } if target == "DIRECT"
        ));
    }

    #[test]
    fn expands_ordered_guarded_rule_set_entries_in_sub_rules() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("ips.yaml"),
            "payload:\n  - 10.0.0.0/8\n  - 192.0.2.0/24\n",
        )
        .expect("ips");
        let config = r#"
mixed-port: 7890
rule-providers:
  private: {type: file, behavior: ipcidr, path: ips.yaml}
sub-rules:
  web:
    - RULE-SET,private,DIRECT,no-resolve
    - DOMAIN,example.com,REJECT
rules:
  - SUB-RULE,(DST-PORT,443),web
  - MATCH,DIRECT
"#;
        let result = parse_with_base(config, directory.path());
        assert_eq!(result.config.rules.len(), 3);
        match &result.config.rules[0] {
            Rule::And { rules, target } => {
                assert_eq!(target, "DIRECT");
                assert!(matches!(&rules[0], Rule::DstPort { value: 443, .. }));
                assert!(matches!(&rules[1], Rule::RuleSet { .. }));
                assert!(rules[1].no_resolve());
            }
            other => panic!("expected guarded rule set, got {other:?}"),
        }
        match &result.config.rules[1] {
            Rule::And { rules, target } => {
                assert_eq!(target, "REJECT");
                assert!(matches!(&rules[1], Rule::Domain { value, .. } if value == "example.com"));
            }
            other => panic!("expected guarded domain, got {other:?}"),
        }
    }

    #[test]
    fn innocent_rule_set_substrings_are_not_rejected() {
        let config = r#"
mixed-port: 7890
proxy-groups:
  - {name: rule-set-group, type: select, proxies: [DIRECT]}
sub-rules:
  web:
    - MATCH,DIRECT
rules:
  - AND,((DOMAIN,rule-set.example),(DST-PORT,443)),rule-set-group
  - SUB-RULE,(DOMAIN,web.test),web
  - MATCH,DIRECT
"#;
        let result = parse_with_base(config, Path::new("."));
        assert_eq!(result.config.rules.len(), 3);
        assert!(matches!(
            &result.config.rules[0],
            Rule::And { rules, target } if target == "rule-set-group"
                && matches!(&rules[0], Rule::Domain { value, .. } if value == "rule-set.example")
        ));
    }

    #[test]
    fn rejects_rule_set_in_sub_rule_guard_with_a_hint() {
        let config = r#"
mixed-port: 7890
sub-rules:
  web:
    - MATCH,DIRECT
rules:
  - SUB-RULE,(RULE-SET,peer),web
  - MATCH,DIRECT
"#;
        let error = parse_at(config, None).expect_err("guard rule set");
        assert!(error.to_string().contains("rule-set-condition"), "{error}");
    }

    #[test]
    fn rejects_rule_set_inside_logical_conditions_with_a_hint() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("ips.yaml"),
            "payload:\n  - 10.0.0.0/8\n",
        )
        .expect("ips");
        let config = r#"
mixed-port: 7890
rule-providers:
  private: {type: file, behavior: ipcidr, path: ips.yaml}
rules:
  - AND,((DST-PORT,443),(RULE-SET,private)),DIRECT
  - MATCH,DIRECT
"#;
        let error = parse_at(config, Some(directory.path())).expect_err("nested rule set");
        assert!(error.to_string().contains("rule-set-condition"), "{error}");
    }

    #[test]
    fn deferred_classical_rule_provider_cannot_bypass_no_resolve() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
rule-providers:
  classic: {type: http, behavior: classical, path: classic.yaml, url: 'https://example.invalid/classic.yaml', proxy: DIRECT}
rules:
  - RULE-SET,classic,DIRECT,no-resolve
  - MATCH,DIRECT
"#,
        )
        .expect("configuration");
        let fetch = |_: &crate::Config, _: &str, _: url::Url, _: http::HeaderMap| {
            Err::<Vec<u8>, _>(crate::ProviderRefreshError::new(
                "fetch-transport",
                "synthetic failure",
            ))
        };
        match crate::prepare_from_path_with_routes(
            &path,
            directory.path(),
            &fetch as &crate::ProviderSeedFetcher,
        ) {
            Ok(_) => {}
            Err(error) => panic!("deferred classical no-resolve was rejected: {error}"),
        }
    }

    #[test]
    fn inline_providers_register_typed_payloads_without_origins() {
        use xudao_rules::RuleSetMatcher;

        let directory = tempfile::tempdir().expect("temp dir");
        let config = r#"
mixed-port: 7890
proxy-providers:
  nodes:
    type: inline
    url: 'https://ignored.invalid/list'
    path: ignored.yaml
    interval: 60
    filter: '^keep'
    override: {additional-prefix: '[p] ', additional-suffix: ' [i]', udp: true}
    payload:
      - {name: keep node, type: socks5, server: 127.0.0.1, port: 1}
      - {name: drop node, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: auto, type: select, use: [nodes], filter: '\[i\]$'}
rule-providers:
  domain_rules: {type: inline, behavior: domain, format: mrs, payload: ['exact.example', '+.suffix.example', '*.wild.example']}
rules:
  - RULE-SET,domain_rules,REJECT
  - MATCH,auto
"#;
        let result = parse_with_base(config, directory.path());
        let provider = &result.config.proxy_providers["nodes"];
        assert_eq!(provider.kind, ProxyProviderKind::Inline);
        assert_eq!(provider.nodes, ["[p] keep node [i]"]);
        assert!(provider.url.is_none() && provider.path.as_os_str().is_empty());
        assert_eq!(provider.interval_secs, None);
        assert_eq!(provider.additional_suffix.as_deref(), Some(" [i]"));
        assert_eq!(result.config.groups["auto"].members, ["[p] keep node [i]"]);
        assert!(result.config.rule_provider_caches.is_empty());

        let rule = &result.config.rule_providers["domain_rules"];
        assert_eq!(rule.kind, ProxyProviderKind::Inline);
        assert_eq!(
            (
                rule.behavior.as_str(),
                rule.format.as_str(),
                rule.rule_count
            ),
            ("domain", "mrs", 3)
        );
        let Rule::RuleSet {
            matcher: RuleSetMatcher::Domain(matcher),
            ..
        } = &result.config.rules[0]
        else {
            panic!("expected an inline domain rule set");
        };
        assert!(matcher.matches("exact.example"));
        assert!(!matcher.matches("sub.exact.example"));
        assert!(matcher.matches("suffix.example"));
        assert!(matcher.matches("a.suffix.example"));
        assert!(matcher.matches("one.wild.example"));
        assert!(!matcher.matches("wild.example"));
        assert!(!matcher.matches("two.one.wild.example"));

        for (kind, provider) in [
            ("proxy", "proxy-providers:\n  missing: {type: inline}"),
            (
                "rule",
                "rule-providers:\n  missing: {type: inline, behavior: domain}",
            ),
        ] {
            let error = parse_at(
                &format!("mixed-port: 7890\n{provider}\nrules: ['MATCH,DIRECT']\n"),
                Some(directory.path()),
            )
            .expect_err("missing inline payload");
            assert!(
                error.to_string().contains("missing payload"),
                "{kind}: {error}"
            );
        }

        let empty = parse_at(
            "mixed-port: 7890\n\
             proxy-providers:\n  empty: {type: inline, payload: []}\n\
             rule-providers:\n  empty: {type: inline, behavior: domain, payload: []}\n\
             rules: ['MATCH,DIRECT']\n",
            Some(directory.path()),
        )
        .expect("empty inline payloads");
        assert!(empty.config.proxy_providers["empty"].nodes.is_empty());
        assert!(empty.config.rule_provider_caches.is_empty());
    }

    #[test]
    fn provider_update_reapplies_additional_suffix_to_effective_names() {
        let directory = tempfile::tempdir().expect("temp dir");
        let nodes = directory.path().join("nodes.yaml");
        std::fs::write(
            &nodes,
            "proxies:\n  - {name: old, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("nodes");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  p: {type: file, path: nodes.yaml, override: {additional-prefix: '[p] ', additional-suffix: ' [s]'}}
proxy-groups:
  - {name: g, type: select, use: [p], filter: '^\[p\] '}
rules: ['MATCH,g']
"#,
        )
        .expect("configuration");
        let fetch = |_: &crate::Config, _: &str, _: url::Url, _: http::HeaderMap| {
            Err::<Vec<u8>, _>(crate::ProviderRefreshError::new(
                "fetch-transport",
                "synthetic failure",
            ))
        };
        let config = crate::prepare_from_path_with_routes(
            &path,
            directory.path(),
            &fetch as &crate::ProviderSeedFetcher,
        )
        .expect("prepare")
        .publish()
        .expect("publish")
        .config;
        assert_eq!(config.proxy_providers["p"].nodes, ["[p] old [s]"]);
        assert_eq!(config.groups["g"].members, ["[p] old [s]"]);

        std::fs::write(
            &nodes,
            "proxies:\n  - {name: new, type: socks5, server: 127.0.0.1, port: 3}\n",
        )
        .expect("updated nodes");
        let next = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "p", None)
            .expect("provider update")
            .config
            .expect("changed provider body");
        assert_eq!(next.proxy_providers["p"].nodes, ["[p] new [s]"]);
        assert_eq!(next.groups["g"].members, ["[p] new [s]"]);
        assert_eq!(
            next.proxy_providers["p"].additional_suffix.as_deref(),
            Some(" [s]")
        );
    }

    #[test]
    fn rejects_http_rule_provider_without_url() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write cache");

        let config = r#"
mixed-port: 7890
rule-providers:
  ads:
    type: http
    behavior: domain
    path: cache.yaml
rules: ['MATCH,DIRECT']
"#;

        let error = parse_at(config, Some(directory.path())).expect_err("missing url");
        assert!(format!("{error}").contains("rule provider `ads` is missing url"));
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
mixed-port: 7890
rule-providers:
  ads:
    type: http
    behavior: domain
    url: ftp://example.invalid/ads.yaml
    path: cache.yaml
rules: ['MATCH,DIRECT']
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
mixed-port: 7890
rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://example.invalid/ads.yaml
    path: cache.yaml
    header:
      X-Test: "ok\r\nInjected: yes"
rules: ['MATCH,DIRECT']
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
mixed-port: 7890
rule-providers:
  local:
    type: file
    behavior: domain
    path: local.yaml
    url: https://example.invalid/local.yaml
    interval: 300
    header:
      X-Test: value
rules:
  - RULE-SET,local,DIRECT
  - MATCH,DIRECT
"#;

        let result = parse_with_base(config, directory.path());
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
mixed-port: 7890
rule-providers:
  disabled:
    type: file
    behavior: domain
    path: zero.yaml
  zero:
    type: file
    behavior: domain
    path: zero.yaml
    interval: 0
  short:
    type: file
    behavior: domain
    path: short.yaml
    interval: 5
  valid:
    type: file
    behavior: domain
    path: valid.yaml
    interval: 300
rules: ['MATCH,DIRECT']
"#;

        let result = parse_with_base(config, directory.path());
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
    fn validates_file_proxy_provider_intervals() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("provider.yaml"),
            "proxies:\n  - { name: node, type: direct }\n",
        )
        .expect("write provider");

        let config = r#"
mixed-port: 7890
proxy-providers:
  disabled:
    type: file
    path: provider.yaml
    override: { additional-prefix: '[disabled]' }
  zero:
    type: file
    path: provider.yaml
    interval: 0
    override: { additional-prefix: '[zero]' }
  short:
    type: file
    path: provider.yaml
    interval: 5
    override: { additional-prefix: '[short]' }
  valid:
    type: file
    path: provider.yaml
    interval: 300
    override: { additional-prefix: '[valid]' }
proxy-groups:
  - name: all
    type: select
    use: [disabled, zero, short, valid]
    empty-fallback: REJECT
rules: ['MATCH,all']
"#;

        let result = parse_with_base(config, directory.path());
        assert_eq!(
            result.config.proxy_providers["disabled"].interval_secs,
            None
        );
        assert_eq!(result.config.proxy_providers["zero"].interval_secs, Some(0));
        assert_eq!(
            result.config.proxy_providers["short"].interval_secs,
            Some(5)
        );
        assert_eq!(
            result.config.proxy_providers["valid"].interval_secs,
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
                .any(|warning| { warning.contains("interval is ignored for file providers") })
        );
    }

    #[test]
    fn reads_http_provider_cache_without_network() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("cache.yaml"),
            "proxies:\n  - { name: cached, type: direct }\n",
        )
        .expect("write cache");

        let config = r#"
mixed-port: 7890
proxy-providers:
  p:
    type: http
    url: https://example.invalid/subscription
    path: cache.yaml
proxy-groups:
  - name: all
    type: select
    use: [p]
    empty-fallback: REJECT
rules: ['MATCH,all']
"#;

        let result = parse_with_base(config, directory.path());
        assert_eq!(result.config.proxy_providers["p"].nodes, ["cached"]);
        assert!(
            result.config.groups["all"]
                .members
                .iter()
                .any(|member| member == "cached")
        );
    }

    #[test]
    fn rejects_duplicate_provider_names() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("a.yaml"),
            "proxies:\n  - { name: dup, type: direct }\n",
        )
        .expect("write a");
        std::fs::write(
            directory.path().join("b.yaml"),
            "proxies:\n  - { name: dup, type: direct }\n",
        )
        .expect("write b");

        let config = r#"
mixed-port: 7890
proxy-providers:
  a: { type: file, path: a.yaml }
  b: { type: file, path: b.yaml }
rules: ['MATCH,DIRECT']
"#;

        let error = parse_at(config, Some(directory.path())).expect_err("duplicate");
        assert!(
            format!("{error}").contains("proxy provider `b` produces duplicate proxy name `dup`")
        );
    }

    #[test]
    fn rejects_unknown_provider_in_group() {
        let config = r#"
mixed-port: 7890
proxy-groups:
  - name: all
    type: select
    use: [missing]
    empty-fallback: REJECT
rules: ['MATCH,all']
"#;
        let error = parse(config).expect_err("unknown provider");
        assert!(format!("{error}").contains("unknown proxy provider `missing`"));
    }

    #[test]
    fn honors_skip_cert_verify_on_trojan() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: tr
    type: trojan
    server: 192.0.2.1
    port: 443
    password: fixture
    sni: example.invalid
    skip-cert-verify: true
rules: ['MATCH,tr']
"#;
        let result = parse(config).expect("config should parse");
        match result.config.resolve_outbound("tr") {
            Some(Outbound::Trojan(settings)) => assert!(settings.skip_cert_verify),
            other => panic!("expected trojan, got {other:?}"),
        }
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("skip-cert-verify"))
        );
    }

    #[test]
    fn provider_override_skip_cert_verify_is_typed_and_reversible() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n  - {name: pinned, type: trojan, server: 192.0.2.2, port: 443, password: fixture, sni: example.invalid, skip-cert-verify: true}\n",
        )
        .expect("write nodes");
        for (value, expected) in [("true", true), ("false", false)] {
            let config = format!(
                "mixed-port: 7890\nproxy-providers:\n  p: {{type: file, path: nodes.yaml, override: {{skip-cert-verify: {value}}}}}\nproxy-groups:\n  - {{name: all, type: select, use: [p]}}\nrules: ['MATCH,all']\n"
            );
            let result = parse_at(&config, Some(directory.path())).expect("parse");
            match result.config.resolve_outbound("west") {
                Some(Outbound::Trojan(settings)) => assert_eq!(settings.skip_cert_verify, expected),
                other => panic!("expected trojan, got {other:?}"),
            }
            match result.config.resolve_outbound("pinned") {
                Some(Outbound::Trojan(settings)) => assert_eq!(settings.skip_cert_verify, expected),
                other => panic!("expected trojan, got {other:?}"),
            }
        }
    }

    #[test]
    fn provider_override_security_fields_fail_closed_and_hints_warn() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n",
        )
        .expect("write nodes");
        let rejected = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {name-cert-verify: true}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse_at(rejected, Some(directory.path())).expect_err("must fail closed");
        assert!(
            format!("{error}").contains("[provider-override-unsupported]"),
            "{error}"
        );
        let hinted = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {tfo: true}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let result = parse_at(hinted, Some(directory.path())).expect("hint tolerated");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("override hint `tfo`"))
        );
    }

    #[test]
    fn proxy_security_options_skip_the_node_without_echoing_values() {
        for (field, value) in [
            ("dialer-proxy", "upstream"),
            ("interface-name", "wan0"),
            ("routing-mark", "1234"),
            ("name-cert-verify", "true"),
            ("encryption", "mlkem768x25519plus"),
            (
                "fingerprint",
                "abababababababababababababababababababababababababababababababababab",
            ),
        ] {
            // Unreferenced: the node is dropped with the usual aggregate warning.
            let unused = format!(
                "mixed-port: 7890\nproxies:\n  - name: tr\n    type: trojan\n    server: 192.0.2.1\n    port: 443\n    password: fixture\n    sni: example.invalid\n    {field}: {value}\nrules: ['MATCH,DIRECT']\n"
            );
            let result = parse(&unused).unwrap_or_else(|error| panic!("{field}: {error}"));
            let warning = result
                .warnings
                .iter()
                .find(|warning| warning.contains("[proxy-unsupported-option]"))
                .unwrap_or_else(|| panic!("{field}: missing skip warning: {:?}", result.warnings));
            assert!(
                warning.contains("skipped 1 proxy node(s)"),
                "{field}: {warning}"
            );
            assert!(!warning.contains("192.0.2.1"), "{field}: {warning}");
            assert!(!warning.contains(value), "{field}: {warning}");

            // The dropped node is not an outbound, so it can never route and any
            // reference to it stays unknown for the engine to reject on use.
            assert!(
                result.config.resolve_outbound("tr").is_none(),
                "{field} must not route"
            );
        }
        let hinted = "mixed-port: 7890\nproxies:\n  - {name: tr, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid, tfo: true}\nrules: ['MATCH,tr']\n";
        assert!(parse(hinted).is_ok(), "optional hints stay non-fatal");
    }

    #[test]
    fn provider_override_keeps_only_canonical_tls_spelling() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n",
        )
        .expect("write nodes");
        let base = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {%KEY%}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        for insecure in [
            "skip_cert_verify: true",
            "allow-insecure: true",
            "allow_insecure: true",
        ] {
            let config = base.replace("%KEY%", insecure);
            let result =
                parse_at(&config, Some(directory.path())).expect("non-canonical tolerated");
            match result.config.resolve_outbound("west") {
                Some(Outbound::Trojan(settings)) => assert!(
                    !settings.skip_cert_verify,
                    "`{insecure}` must not weaken verification"
                ),
                other => panic!("expected trojan, got {other:?}"),
            }
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("override has unsupported keys"))
            );
        }
        for malformed in ["'sensitive-marker'", "[true]"] {
            let config = base.replace("%KEY%", &format!("skip-cert-verify: {malformed}"));
            let error = parse_at(&config, Some(directory.path())).expect_err("malformed");
            let text = format!("{error}");
            assert!(text.contains("[provider-override-invalid]"), "{text}");
            assert!(!text.contains("sensitive-marker"), "{text}");
        }
    }

    #[test]
    fn provider_dialer_chain_is_refused_before_any_read() {
        let directory = tempfile::tempdir().expect("temp");
        // Missing file proves the refusal happens before the provider read.
        let file = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: missing.yaml, dialer-proxy: upstream}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse_at(file, Some(directory.path())).expect_err("file chain");
        assert!(
            format!("{error}").contains("[provider-dialer-proxy]"),
            "{error}"
        );
        let http = "mixed-port: 7890\nproxy-providers:\n  p: {type: http, url: 'http://192.0.2.1/s.yaml', dialer-proxy: upstream}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse(http).expect_err("http chain");
        assert!(
            format!("{error}").contains("[provider-dialer-proxy]"),
            "{error}"
        );
        let inline = "mixed-port: 7890\nproxy-providers:\n  p:\n    type: inline\n    dialer-proxy: upstream\n    payload:\n      - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse(inline).expect_err("inline chain");
        assert!(
            format!("{error}").contains("[provider-dialer-proxy]"),
            "{error}"
        );
        // Explicit empty override clears the chain, matching the reference order.
        let cleared = "mixed-port: 7890\nproxy-providers:\n  p: {type: inline, dialer-proxy: '', payload: [{name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}]}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        assert!(parse(cleared).is_ok(), "neutral provider chain is honored");
        let cleared_by_override = "mixed-port: 7890\nproxy-providers:\n  p: {type: inline, dialer-proxy: upstream, override: {dialer-proxy: ''}, payload: [{name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}]}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        assert!(
            parse(cleared_by_override).is_ok(),
            "empty override clears the chain"
        );
    }

    #[test]
    fn provider_override_tls_material_fails_closed_and_inert_keys_warn() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n",
        )
        .expect("write nodes");
        let base = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {%KEY%}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        for field in [
            "pinned-peer-cert-sha256: abc123",
            "certificate-fingerprint: abc123",
            "fingerprint: abc123",
            "certificate: cert.pem",
            "ca: ca.pem",
            "client-cert: cert.pem",
            "client-key: key.pem",
            "private-key: key.pem",
            "public-key: key.pem",
        ] {
            let error =
                parse_at(&base.replace("%KEY%", field), Some(directory.path())).expect_err(field);
            let text = format!("{error}");
            assert!(
                text.contains("[provider-override-unsupported]"),
                "{field}: {text}"
            );
            assert!(!text.contains("abc123"), "{field}: {text}");
            assert!(!text.contains("pem"), "{field}: {text}");
        }
        let inert = parse_at(
            &base.replace("%KEY%", "unknown-inert: 1"),
            Some(directory.path()),
        )
        .expect("inert key warns");
        assert!(
            inert
                .warnings
                .iter()
                .any(|warning| warning.contains("override has unsupported keys: unknown-inert"))
        );
    }

    #[test]
    fn provider_chain_clear_requires_the_canonical_empty_string() {
        let config = |chain: &str, override_clause: &str| {
            format!(
                "mixed-port: 7890\nproxy-providers:\n  p: {{type: inline, dialer-proxy: {chain}, override: {override_clause}, payload: [{{name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}}]}}\nproxy-groups:\n  - {{name: all, type: select, use: [p]}}\nrules: ['MATCH,all']\n"
            )
        };
        for (chain, clause) in [("''", "{}"), ("up", "{dialer-proxy: ''}")] {
            assert!(parse(&config(chain, clause)).is_ok(), "{chain}/{clause}");
        }
        // Standalone nonempty underscore spellings are chain requirements too.
        for underscore in [
            "{dialer_proxy: hop}",
            "{dialer_proxy: ' '}",
            "{dialer_proxy: true}",
        ] {
            let error = parse(&config("''", underscore)).expect_err("override underscore");
            assert!(
                format!("{error}").contains("[provider-dialer-proxy]"),
                "{underscore}: {error}"
            );
        }
        let provider_underscore = "mixed-port: 7890\nproxy-providers:\n  p: {type: inline, dialer_proxy: hop, payload: [{name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}]}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse(provider_underscore).expect_err("provider underscore");
        assert!(
            format!("{error}").contains("[provider-dialer-proxy]"),
            "{error}"
        );
        // An empty underscore value stays harmless and never clears a chain.
        let empty_underscore = "mixed-port: 7890\nproxy-providers:\n  p: {type: inline, dialer_proxy: '', override: {dialer_proxy: ''}, payload: [{name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}]}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        assert!(parse(empty_underscore).is_ok(), "empty underscore is inert");
        for (chain, clause) in [
            ("up", "{}"),
            ("' '", "{}"),
            ("true", "{}"),
            ("up", "{dialer-proxy: false}"),
            ("up", "{dialer-proxy: 0}"),
            ("up", "{dialer-proxy: []}"),
            ("up", "{dialer-proxy: {}}"),
            ("up", "{dialer-proxy: ' '}"),
            ("up", "{dialer_proxy: ''}"),
            // A canonical clear must never mask a malformed base value.
            ("false", "{dialer-proxy: ''}"),
            ("0", "{dialer-proxy: ''}"),
            ("[marker]", "{dialer-proxy: ''}"),
            ("{nested: true}", "{dialer-proxy: ''}"),
            ("' '", "{dialer-proxy: ''}"),
            // Nor a nonempty underscore spelling at either level.
            ("up", "{dialer_proxy: hop, dialer-proxy: ''}"),
            ("{dialer_proxy: hop}", "{dialer-proxy: ''}"),
        ] {
            let error = parse(&config(chain, clause)).expect_err("chain must be refused");
            assert!(
                format!("{error}").contains("[provider-dialer-proxy]"),
                "{chain}/{clause}: {error}"
            );
        }
        // Preflight across declarations: a later blocked provider must not allow
        // an earlier fetch.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let ordered = format!(
            "mixed-port: 7890\nproxy-providers:\n  first: {{type: http, url: 'http://127.0.0.1:{port}/a.yaml'}}\n  second: {{type: inline, dialer-proxy: upstream, payload: []}}\nproxy-groups:\n  - {{name: all, type: select, use: [first, second]}}\nrules: ['MATCH,all']\n"
        );
        let error = parse(&ordered).expect_err("preflight");
        assert!(
            format!("{error}").contains("[provider-dialer-proxy]"),
            "{error}"
        );
        assert!(
            listener.accept().is_err(),
            "no provider fetch may happen before the preflight decision"
        );
    }

    #[test]
    fn provider_override_ip_version_preferences_warn_and_hard_values_fail() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n",
        )
        .expect("write nodes");
        for preference in ["ipv4-prefer", "ipv6-prefer", "dual"] {
            let config = format!(
                "mixed-port: 7890\nproxy-providers:\n  p: {{type: file, path: nodes.yaml, override: {{ip-version: {preference}}}}}\nproxy-groups:\n  - {{name: all, type: select, use: [p]}}\nrules: ['MATCH,all']\n"
            );
            let result = parse_at(&config, Some(directory.path())).expect("preference tolerated");
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("ip-version preference is ignored"))
            );
        }
        for hard in ["ipv4", "ipv6"] {
            let config = format!(
                "mixed-port: 7890\nproxy-providers:\n  p: {{type: file, path: nodes.yaml, override: {{ip-version: {hard}}}}}\nproxy-groups:\n  - {{name: all, type: select, use: [p]}}\nrules: ['MATCH,all']\n"
            );
            let error = parse_at(&config, Some(directory.path())).expect_err("hard family");
            assert!(format!("{error}").contains("[provider-override-unsupported]"));
        }
    }

    #[test]
    fn provider_override_neutral_values_warn_and_active_security_fails() {
        let directory = tempfile::tempdir().expect("temp");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - {name: west, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid}\n",
        )
        .expect("write nodes");
        let neutral = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {interface-name: '', routing-mark: 0, unsupported-flag: 1}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let result = parse_at(neutral, Some(directory.path())).expect("neutral values tolerated");
        assert!(result.warnings.iter().any(|warning| {
            warning.contains("proxy provider `p` override has unsupported keys:")
                && warning.contains("unsupported-flag")
        }));
        let active = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {routing-mark: 1}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let error = parse_at(active, Some(directory.path())).expect_err("active binding");
        assert!(format!("{error}").contains("[provider-override-unsupported]"));
    }

    #[test]
    fn node_tls_material_and_zero_mark_are_handled_explicitly() {
        let neutral = "mixed-port: 7890\nproxies:\n  - {name: tr, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid, routing-mark: 0, routing_mark: 0}\nrules: ['MATCH,tr']\n";
        assert!(parse(neutral).is_ok(), "numeric zero mark is neutral");
        let insecure = "mixed-port: 7890\nproxies:\n  - {name: tr, type: trojan, server: 192.0.2.1, port: 443, password: fixture, sni: example.invalid, insecure: true}\nrules: ['MATCH,tr']\n";
        let result = parse(insecure).expect("insecure stays a warning, verification on");
        assert!(result.config.resolve_outbound("tr").is_some());
        for (field, value) in [
            ("pinned-peer-cert-sha256", "abc123"),
            ("certificate-fingerprint", "abc123"),
            ("ca", "cafile.pem"),
            ("client-key", "key.pem"),
            ("private-key", "key.pem"),
            ("encryption", "true"),
            ("encryption", "[active]"),
        ] {
            let config = format!(
                "mixed-port: 7890\nproxies:\n  - name: tr\n    type: trojan\n    server: 192.0.2.1\n    port: 443\n    password: fixture\n    sni: example.invalid\n    {field}: {value}\nrules: ['MATCH,DIRECT']\n"
            );
            let result = parse(&config).unwrap_or_else(|error| panic!("{field}: {error}"));
            assert!(
                result.config.resolve_outbound("tr").is_none(),
                "{field} must not route"
            );
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("[proxy-unsupported-option]")),
                "{field}: {:?}",
                result.warnings
            );
        }
    }

    #[test]
    fn provider_override_never_weakens_a_pin() {
        let directory = tempfile::tempdir().expect("temp");
        let digest = "ab".repeat(32);
        std::fs::write(
            directory.path().join("nodes.yaml"),
            format!("proxies:\n  - {{name: hy, type: hysteria2, server: 192.0.2.3, port: 8443, password: fixture, sni: example.invalid, fingerprint: '{digest}'}}\n"),
        )
        .expect("write nodes");
        let config = "mixed-port: 7890\nproxy-providers:\n  p: {type: file, path: nodes.yaml, override: {skip-cert-verify: true}}\nproxy-groups:\n  - {name: all, type: select, use: [p]}\nrules: ['MATCH,all']\n";
        let result = parse_at(config, Some(directory.path())).expect("parse");
        match result.config.resolve_outbound("hy") {
            Some(Outbound::Hysteria2(settings)) => {
                assert!(settings.fingerprint.is_some());
            }
            other => panic!("expected hysteria2, got {other:?}"),
        }
    }

    #[test]
    fn maps_vmess_aead_websocket_and_rejects_alter_id() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: vm
    type: vmess
    server: 192.0.2.20
    port: 443
    uuid: 00000000-0000-0000-0000-000000000010
    alterId: 0
    cipher: chacha20-poly1305
    tls: true
    servername: example.invalid
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /vmess
      headers:
        Host: cdn.example.invalid
        X-Test: fixture
  - name: legacy
    type: vmess
    server: 192.0.2.21
    port: 443
    uuid: 00000000-0000-0000-0000-000000000011
    alterId: 32
rules: ['MATCH,vm']
"#;
        let result = parse(config).expect("config should parse");
        match result.config.resolve_outbound("vm") {
            Some(Outbound::Vmess(settings)) => {
                assert_eq!(settings.cipher, "chacha20-poly1305");
                assert!(settings.tls);
                assert_eq!(settings.sni.as_deref(), Some("example.invalid"));
                assert!(settings.skip_cert_verify);
                let StreamTransport::WebSocket(ws) = &settings.transport else {
                    panic!("expected WebSocket options");
                };
                assert_eq!(ws.path, "/vmess");
                assert_eq!(ws.host.as_deref(), Some("cdn.example.invalid"));
                assert_eq!(ws.headers["X-Test"], "fixture");
            }
            other => panic!("expected VMess, got {other:?}"),
        }
        assert!(result.config.resolve_outbound("legacy").is_none());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("nonzero alterId"))
        );
    }

    fn ebpf_yaml(ebpf: &str) -> String {
        format!(
            r#"mixed-port: 7890
{ebpf}
rules: ['MATCH,DIRECT']
"#
        )
    }

    fn parse_ebpf_error(ebpf: &str) -> String {
        crate::parse_mihomo(&ebpf_yaml(ebpf))
            .expect_err("config should be rejected")
            .to_string()
    }

    #[test]
    fn ebpf_extension_defaults_follow_the_platform() {
        let loaded = crate::parse_mihomo("mixed-port: 7890\nrules: ['MATCH,DIRECT']\n")
            .expect("config should load");
        assert_eq!(loaded.config.ebpf, EbpfConfig::default());
        assert_eq!(loaded.config.ebpf.enable, EbpfConfig::DEFAULT_ENABLE);
        assert_eq!(loaded.config.ebpf.max_rules, EBPF_MAX_RULES_DEFAULT);
        assert!(!loaded.config.ebpf.attachment_requested());
    }

    #[test]
    fn omitted_enable_with_interfaces_activates() {
        let loaded =
            crate::parse_mihomo(&ebpf_yaml("ebpf:\n  interfaces: [lan0]\n  require: false"))
                .expect("config should load");
        let ebpf = &loaded.config.ebpf;
        assert_eq!(ebpf.enable, EbpfConfig::DEFAULT_ENABLE);
        assert_eq!(ebpf.interfaces, ["lan0"]);
        assert!(!ebpf.require);
        assert_eq!(ebpf.attachment_requested(), EbpfConfig::DEFAULT_ENABLE);
        if EbpfConfig::DEFAULT_ENABLE {
            assert!(
                !loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("ebpf")),
                "{:?}",
                loaded.warnings
            );
        } else {
            assert!(
                loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("interface list is inert")),
                "{:?}",
                loaded.warnings
            );
        }
    }

    #[test]
    fn enabled_without_interfaces_stays_optional_and_quiet() {
        let loaded = crate::parse_mihomo(&ebpf_yaml("ebpf:\n  enable: true\n  require: false"))
            .expect("config should load");
        let ebpf = &loaded.config.ebpf;
        assert!(ebpf.enable);
        assert!(ebpf.interfaces.is_empty());
        assert!(!ebpf.require);
        assert!(!ebpf.attachment_requested());
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("ebpf")),
            "{:?}",
            loaded.warnings
        );
    }

    #[test]
    fn parses_ebpf_extension() {
        let loaded = crate::parse_mihomo(&ebpf_yaml(
            "ebpf:\n  enable: true\n  interfaces: [lan0, eth0.100]\n  require: true\n  max_rules: 4096",
        ))
        .expect("config should load");
        let ebpf = &loaded.config.ebpf;
        assert!(ebpf.enable);
        assert_eq!(ebpf.interfaces, ["lan0", "eth0.100"]);
        assert!(ebpf.require);
        assert_eq!(ebpf.max_rules, 4096);
    }

    #[test]
    fn enabled_without_an_interface_cannot_require_attachment() {
        let error = parse_ebpf_error("ebpf:\n  enable: true\n  require: true");
        assert!(error.contains("ebpf.require is true"), "{error}");
        assert!(error.contains("ebpf.interfaces is empty"), "{error}");
        assert!(error.contains("ebpf.local_tcp is false"), "{error}");
    }

    #[test]
    fn parses_local_tcp_and_local_only_scope() {
        for key in ["local_tcp", "local-tcp"] {
            let loaded =
                crate::parse_mihomo(&ebpf_yaml(&format!("ebpf:\n  enable: true\n  {key}: true")))
                    .expect("config should load");
            let ebpf = &loaded.config.ebpf;
            assert!(ebpf.local_tcp, "{key}");
            assert!(ebpf.local_tcp_requested(), "{key}");
            assert!(ebpf.any_attachment_requested(), "{key}");
            assert!(ebpf.interfaces.is_empty(), "{key}");
            assert!(!ebpf.attachment_requested(), "{key}");
        }
    }

    #[test]
    fn local_tcp_satisfies_require_without_interfaces() {
        let loaded = crate::parse_mihomo(&ebpf_yaml(
            "ebpf:\n  enable: true\n  local_tcp: true\n  require: true",
        ))
        .expect("config should load");
        assert!(loaded.config.ebpf.local_tcp_requested());
    }

    #[test]
    fn disabled_local_tcp_is_inert_with_a_warning() {
        let loaded = crate::parse_mihomo(&ebpf_yaml("ebpf:\n  enable: false\n  local_tcp: true"))
            .expect("config should load");
        assert!(!loaded.config.ebpf.local_tcp_requested());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("local-output admission is inert")),
            "{:?}",
            loaded.warnings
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
                let loaded = crate::parse_mihomo(&ebpf_yaml(&format!(
                    "tun:\n  enable: true\nebpf:\n  enable: true\n  {key}: true"
                )))
                .expect("config should load");
                let ebpf = &loaded.config.ebpf;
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
            let loaded = crate::parse_mihomo(&ebpf_yaml(&format!(
                "tun:\n  enable: true\nebpf:\n  enable: true\n  {field}: true\n  require: true"
            )))
            .expect("config should load");
            assert!(socket_flags(&loaded.config.ebpf, field).1, "{field}");
        }
    }

    #[test]
    fn disabled_socket_delivery_is_inert_with_a_warning() {
        for (field, warning) in [
            ("udp_socket", "socket-based UDP delivery is inert"),
            ("tcp_socket", "socket-based TCP delivery is inert"),
        ] {
            let loaded = crate::parse_mihomo(&ebpf_yaml(&format!(
                "tun:\n  enable: true\nebpf:\n  enable: false\n  {field}: true"
            )))
            .expect("config should load");
            assert!(!socket_flags(&loaded.config.ebpf, field).1, "{field}");
            assert!(
                loaded.warnings.iter().any(|line| line.contains(warning)),
                "{field}: {:?}",
                loaded.warnings
            );
        }
    }

    #[test]
    fn socket_delivery_requires_an_enabled_tun_capture_switch() {
        for (field, code) in [
            ("udp_socket", "[ebpf-udp-socket-tun]"),
            ("tcp_socket", "[ebpf-tcp-socket-tun]"),
        ] {
            let error = parse_ebpf_error(&format!("ebpf:\n  enable: true\n  {field}: true"));
            assert!(
                error.contains(&format!("ebpf.{field} requires tun.enable = true")),
                "{field}: {error}"
            );
            assert!(error.contains(code), "{field}: {error}");

            let error = parse_ebpf_error(&format!(
                "tun:\n  enable: false\nebpf:\n  enable: true\n  {field}: true"
            ));
            assert!(error.contains(code), "{field}: {error}");
        }
    }

    #[test]
    fn rejects_null_or_non_boolean_socket_delivery() {
        for field in ["udp_socket", "tcp_socket"] {
            for value in ["null", "'true'", "1"] {
                let error = parse_ebpf_error(&format!(
                    "tun:\n  enable: true\nebpf:\n  enable: true\n  {field}: {value}"
                ));
                assert!(error.contains("boolean"), "{field} {value}: {error}");
            }
        }
    }

    #[test]
    fn rejects_null_or_non_boolean_enable_with_an_interface_list() {
        for value in ["null", "'true'", "1"] {
            let error =
                parse_ebpf_error(&format!("ebpf:\n  enable: {value}\n  interfaces: [lan0]"));
            assert!(error.contains("boolean"), "value {value}: {error}");
        }
    }

    #[test]
    fn rejects_loopback_ebpf_interface() {
        let error = parse_ebpf_error("ebpf:\n  enable: true\n  interfaces: [lo]");
        assert!(error.contains("`lo`"), "{error}");
    }

    #[test]
    fn rejects_duplicate_ebpf_interfaces() {
        let error = parse_ebpf_error("ebpf:\n  enable: true\n  interfaces: [lan0, lan0]");
        assert!(error.contains("duplicate interface"), "{error}");
    }

    #[test]
    fn rejects_tun_device_as_ebpf_interface() {
        let config = "mixed-port: 7890\ntun:\n  enable: true\n  device: xudao0\nebpf:\n  enable: true\n  interfaces: [xudao0]\nrules: ['MATCH,DIRECT']\n";
        let error = crate::parse_mihomo(config)
            .expect_err("config should be rejected")
            .to_string();
        assert!(error.contains("configured TUN device"), "{error}");
    }

    #[test]
    fn rejects_invalid_ebpf_interface_names() {
        for (name, reason) in [("bad name", "space"), ("abcdefghijklmnop", "too long")] {
            let ebpf = format!("ebpf:\n  enable: true\n  interfaces: ['{name}']");
            let error = parse_ebpf_error(&ebpf);
            assert!(
                error.contains("not a valid Linux interface name"),
                "{reason}: {error}"
            );
        }
    }

    #[test]
    fn validates_ebpf_max_rules_bounds() {
        let error = parse_ebpf_error("ebpf:\n  max_rules: 0");
        assert!(error.contains("greater than zero"), "{error}");

        let error = parse_ebpf_error("ebpf:\n  max_rules: 65537");
        assert!(error.contains("hard limit of 65536"), "{error}");

        let config = ebpf_yaml("ebpf:\n  max_rules: 65536");
        assert!(crate::parse_mihomo(&config).is_ok());
    }

    #[test]
    fn warns_about_unknown_ebpf_keys_and_preserves_top_level_extras() {
        let loaded = crate::parse_mihomo(&format!(
            "mixed-port: 7890\nfrobnicate: true\n{}\nrules: ['MATCH,DIRECT']\n",
            "ebpf:\n  frobnicate: true"
        ))
        .expect("config should load");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("ebpf has unsupported keys: frobnicate")),
            "{:?}",
            loaded.warnings
        );
        assert!(
            loaded.warnings.iter().any(|warning| warning
                .contains("top-level mihomo config has unsupported keys")
                && warning.contains("frobnicate")),
            "{:?}",
            loaded.warnings
        );
    }

    #[test]
    fn warns_when_disabled_ebpf_has_interfaces() {
        let loaded = crate::parse_mihomo(&ebpf_yaml(
            "ebpf:\n  enable: false\n  interfaces: [lan0]\n  require: true",
        ))
        .expect("config should load");
        assert!(!loaded.config.ebpf.enable);
        assert_eq!(loaded.config.ebpf.interfaces, ["lan0"]);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("interface list is inert")),
            "{:?}",
            loaded.warnings
        );
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("requirement is inert")),
            "{:?}",
            loaded.warnings
        );
    }

    #[test]
    fn accepts_quoted_hysteria2_bandwidth_hints() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: hy
    type: hysteria2
    server: 192.0.2.30
    port: 8443
    password: fixture
    up: "50 Mbps"
    down: "100 Mbps"
    disable-mtu-discovery: true
rules: ['MATCH,hy']
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("hy"),
            Some(Outbound::Hysteria2(_))
        ));
    }

    #[test]
    fn rejects_invalid_smux_limits() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: vm
    type: vmess
    server: 192.0.2.40
    port: 443
    uuid: 00000000-0000-0000-0000-000000000040
    smux:
      enabled: true
      protocol: smux
      max-connections: 17
rules: ['MATCH,vm']
"#;
        let error = parse(config).expect_err("max-connections exceeds the supported cap");
        assert!(error.to_string().contains("smux.max-connections"));
    }

    #[test]
    fn ordinary_socks5_records_explicit_udp_off_and_clears_true() {
        let yaml = r#"
mixed-port: 7890
proxies: [{name: Edge, type: socks5, server: 127.0.0.1, port: 1080, udp: false}]
rules: ['MATCH,Edge']
"#;
        let disabled = parse(yaml).unwrap();
        let omitted = parse(&yaml.replace(", udp: false", "")).unwrap();
        assert_eq!(
            disabled.config.isolated_udp_disabled,
            ["Edge".to_string()].into_iter().collect()
        );
        assert!(omitted.config.isolated_udp_disabled.is_empty());
        let mut disabled_config = disabled.config.clone();
        let mut omitted_config = omitted.config.clone();
        disabled_config.isolated_udp_disabled.clear();
        omitted_config.isolated_udp_disabled.clear();
        assert_eq!(disabled_config, omitted_config);
        assert_eq!(disabled.warnings, omitted.warnings);

        // Replacing the same name with true or an omitted flag removes the
        // prior explicit false instead of accumulating stale state.
        for replacement in [", udp: true", ""] {
            let reloaded = parse(&format!(
                "mixed-port: 7890\nproxies: [{{name: Edge, type: socks5, server: 127.0.0.1, port: 1080{replacement}}}]\nrules: ['MATCH,Edge']\n"
            ))
            .unwrap();
            assert!(reloaded.config.isolated_udp_disabled.is_empty());
        }
    }

    #[test]
    fn include_all_orders_explicit_then_sorted_proxies_then_sorted_provider_nodes() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("prov-zb.yaml"),
            "proxies:\n  - {name: 'zb:y9', type: socks5, server: 127.0.0.1, port: 1}\n  - {name: 'zb:b1', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        std::fs::write(
            directory.path().join("prov-aa.yaml"),
            "proxies:\n  - {name: 'aa:z9', type: socks5, server: 127.0.0.1, port: 1}\n  - {name: 'aa:a1', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        let config = r#"
mixed-port: 7890
proxies:
  - {name: zeta, type: socks5, server: 127.0.0.1, port: 1}
  - {name: alpha, type: socks5, server: 127.0.0.1, port: 1}
  - {name: mike, type: socks5, server: 127.0.0.1, port: 1}
proxy-providers:
  zb: {type: file, path: prov-zb.yaml}
  aa: {type: file, path: prov-aa.yaml}
proxy-groups:
  - {name: all, type: select, include-all: true, use: [zb], proxies: [mike]}
  - {name: providers, type: select, include-all-providers: true, use: [zb]}
  - {name: ordinary, type: select, use: [zb]}
rules: ['MATCH,DIRECT']
"#;
        let result = parse_with_base(config, directory.path());
        let all = &result.config.groups["all"];
        assert_eq!(
            all.members,
            ["mike", "alpha", "zeta", "aa:z9", "aa:a1", "zb:y9", "zb:b1"]
        );
        assert_eq!(all.providers, ["aa", "zb"]);
        let providers = &result.config.groups["providers"];
        assert_eq!(providers.members, ["aa:z9", "aa:a1", "zb:y9", "zb:b1"]);
        assert_eq!(providers.providers, ["aa", "zb"]);
        let ordinary = &result.config.groups["ordinary"];
        assert_eq!(ordinary.members, ["zb:y9", "zb:b1"]);
        assert_eq!(ordinary.providers, ["zb"]);
    }

    #[test]
    fn include_all_proxies_filters_top_level_and_keeps_explicit_use() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("prov-aa.yaml"),
            "proxies:\n  - {name: 'aa:one', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        std::fs::write(
            directory.path().join("prov-bb.yaml"),
            "proxies:\n  - {name: 'bb:one', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        let config = r#"
mixed-port: 7890
proxies:
  - {name: zeta, type: socks5, server: 127.0.0.1, port: 1}
  - {name: alpha, type: socks5, server: 127.0.0.1, port: 1}
  - {name: mike, type: socks5, server: 127.0.0.1, port: 1}
proxy-providers:
  aa: {type: file, path: prov-aa.yaml}
  bb: {type: file, path: prov-bb.yaml}
proxy-groups:
  - {name: filtered, type: select, include-all-proxies: true, use: [aa], proxies: [mike], filter: '^(alpha|zeta|aa)'}
  - {name: excluded, type: select, include-all-proxies: true, exclude-filter: 'mike'}
rules: ['MATCH,DIRECT']
"#;
        let result = parse_with_base(config, directory.path());
        // Explicit members ignore name filters; only automatic top-level nodes are
        // filtered, and `use` still names exactly one provider.
        assert_eq!(
            result.config.groups["filtered"].members,
            ["mike", "alpha", "zeta", "aa:one"]
        );
        assert_eq!(result.config.groups["filtered"].providers, ["aa"]);
        assert_eq!(result.config.groups["excluded"].members, ["alpha", "zeta"]);
        assert!(result.config.groups["excluded"].providers.is_empty());
    }

    #[test]
    fn exclude_type_matches_canonical_types_case_insensitively_and_filters_explicit_members() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("prov-aa.yaml"),
            "proxies:\n  - {name: 'aa:s1', type: socks5, server: 127.0.0.1, port: 1}\n  - {name: 'aa:ss', type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}\n",
        )
        .expect("provider");
        let config = r#"
mixed-port: 7890
proxies:
  - {name: zeta, type: socks5, server: 127.0.0.1, port: 1}
  - {name: ssone, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}
  - {name: directnode, type: direct}
  - {name: rejectnode, type: reject}
proxy-providers:
  aa: {type: file, path: prov-aa.yaml}
proxy-groups:
  - {name: inner, type: select, proxies: ['DIRECT']}
  - {name: explicit-type, type: select, proxies: [ssone, inner, directnode, rejectnode, zeta, DIRECT, REJECT], exclude-type: 'Shadowsocks|SELECTOR|Direct|Reject'}
  - {name: auto-type, type: select, include-all: true, exclude-type: 'SOCKS5'}
  - {name: full-match, type: select, proxies: [zeta], exclude-type: 'Sock'}
  - {name: spaced-type, type: select, proxies: [zeta], exclude-type: ' Socks5 '}
  - {name: fallback, type: select, proxies: [zeta], exclude-type: 'socks5', empty-fallback: REJECT, default-selected: zeta}
rules: ['MATCH,DIRECT']
"#;
        let result = parse_with_base(config, directory.path());
        assert_eq!(result.config.groups["explicit-type"].members, ["zeta"]);
        assert_eq!(
            result.config.groups["auto-type"].members,
            ["directnode", "rejectnode", "ssone", "aa:ss"]
        );
        assert_eq!(result.config.groups["full-match"].members, ["zeta"]);
        // Full type names keep their whitespace; `exclude-type` does not trim.
        assert_eq!(result.config.groups["spaced-type"].members, ["zeta"]);
        let fallback = &result.config.groups["fallback"];
        assert_eq!(fallback.members, ["REJECT"]);
        assert!(fallback.default_selected.is_none());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("default-selected `zeta`")),
            "{:?}",
            result.warnings
        );

        let error = crate::parse_mihomo(
            "mixed-port: 7890\nproxies: [{name: zeta, type: socks5, server: 127.0.0.1, port: 1}]\nproxy-groups: [{name: empty, type: select, proxies: [zeta], exclude-type: socks5}]\nrules: ['MATCH,DIRECT']\n",
        )
        .expect_err("no members and no fallback");
        assert!(error.to_string().contains("no members"), "{error}");
    }

    #[test]
    fn include_all_group_grounds_routed_provider_cold_start() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxies:
  - {name: staticnode, type: socks5, server: 127.0.0.1, port: 1}
proxy-providers:
  feed: {type: http, proxy: auto, path: feed.yaml, url: 'https://feed.invalid/proxy'}
proxy-groups:
  - {name: auto, type: select, include-all: true}
rules: ['MATCH,auto']
"#,
        )
        .expect("configuration");
        let seen = std::cell::RefCell::new(Vec::new());
        let fetch = |_: &crate::Config, outbound: &str, _: url::Url, _: http::HeaderMap| {
            seen.borrow_mut().push(outbound.to_owned());
            Ok(b"proxies: [{name: fetched, type: direct}]\n".to_vec())
        };
        let selections = || -> Result<std::collections::BTreeMap<String, String>, &'static str> {
            Ok(std::collections::BTreeMap::new())
        };
        let prepared = crate::prepare_from_path_with_profile(
            &path,
            directory.path(),
            &fetch,
            Some(&selections as &crate::SelectionLoader),
        )
        .expect("routed cold start");
        assert!(
            !seen.borrow().is_empty()
                && seen
                    .borrow()
                    .iter()
                    .all(|outbound| outbound == "staticnode"),
            "{:?}",
            seen.borrow()
        );
        let config = prepared.publish().expect("publish").config;
        assert_eq!(config.groups["auto"].members, ["staticnode", "fetched"]);
        assert_eq!(config.groups["auto"].providers, ["feed"]);
    }

    #[test]
    fn include_all_reexpands_on_provider_update_without_mixing_peer_nodes() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("prov-aa.yaml"),
            "proxies:\n  - {name: 'aa:old1', type: socks5, server: 127.0.0.1, port: 1}\n  - {name: 'aa:old2', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        std::fs::write(
            directory.path().join("prov-zb.yaml"),
            "proxies:\n  - {name: 'zb:keep', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxies:
  - {name: zeta, type: socks5, server: 127.0.0.1, port: 1}
  - {name: alpha, type: socks5, server: 127.0.0.1, port: 1}
proxy-providers:
  aa: {type: file, path: prov-aa.yaml}
  zb: {type: file, path: prov-zb.yaml}
proxy-groups:
  - {name: all, type: select, include-all: true, use: [zb]}
  - {name: proxies-only, type: select, include-all-proxies: true}
  - {name: use-aa, type: select, use: [aa]}
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("configuration");
        let config = crate::load_from_path(&path).expect("load").config;
        assert_eq!(
            config.groups["all"].members,
            ["alpha", "zeta", "aa:old1", "aa:old2", "zb:keep"]
        );
        assert_eq!(config.groups["proxies-only"].members, ["alpha", "zeta"]);
        assert_eq!(config.groups["use-aa"].members, ["aa:old1", "aa:old2"]);

        std::fs::write(
            directory.path().join("prov-aa.yaml"),
            "proxies:\n  - {name: 'aa:new', type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("updated provider");
        let update = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "aa", None)
            .expect("accepted provider update");
        let next = update.config.expect("changed provider body");
        assert_eq!(
            next.groups["all"].members,
            ["alpha", "zeta", "aa:new", "zb:keep"]
        );
        // A provider update must not leak peer or updated nodes into the
        // include-all-proxies-only group, and must re-expand the `use` group.
        assert_eq!(next.groups["proxies-only"].members, ["alpha", "zeta"]);
        assert_eq!(next.groups["use-aa"].members, ["aa:new"]);
        assert!(!next.outbounds.contains_key("aa:old1"));
        assert!(next.outbounds.contains_key("aa:new"));
        assert!(next.outbounds.contains_key("zb:keep"));
    }

    #[test]
    fn automatic_member_budget_counts_only_effective_members() {
        let top_level = ["keep1".to_owned(), "drop1".to_owned(), "keep2".to_owned()];
        let mut group = MihomoGroup {
            name: "auto".into(),
            kind: "select".into(),
            include_all_proxies: true,
            filter: Some("^keep".into()),
            ..MihomoGroup::default()
        };
        let mut budget = AutoMemberBudget::with_limits(2, 1024);
        normalize_group(
            &mut group,
            &BTreeMap::<String, ()>::new(),
            &top_level,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut budget,
        )
        .expect("filtered-out nodes do not consume the budget");
        assert_eq!(group.proxies, ["keep1", "keep2"]);

        let mut group = MihomoGroup {
            name: "auto".into(),
            kind: "select".into(),
            include_all_proxies: true,
            ..MihomoGroup::default()
        };
        let mut budget = AutoMemberBudget::with_limits(2, 1024);
        let error = normalize_group(
            &mut group,
            &BTreeMap::<String, ()>::new(),
            &top_level,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut budget,
        )
        .expect_err("third effective member exceeds the budget");
        assert!(
            error.to_string().contains("mihomo-auto-group-limit"),
            "{error}"
        );

        let mut budget = AutoMemberBudget::with_limits(10, 3);
        budget.add("abc", "test").expect("fits");
        assert!(budget.add("d", "test").is_err());
    }

    #[test]
    fn automatic_budget_carries_unrebuilt_groups_during_incremental_update() {
        let carried = AutoMemberUsage {
            members: 3,
            bytes: 12,
        };
        let mut budget = AutoMemberBudget::with_limits(4, 1024);
        budget.carry("static", carried);
        budget.begin_group("rebuilt");
        budget.add("new", "test").expect("incremental member fits");
        let error = budget
            .add("extra", "test")
            .expect_err("carried usage participates in the total");
        assert!(
            error.to_string().contains("mihomo-auto-group-limit"),
            "{error}"
        );

        let mut budget = AutoMemberBudget::with_limits(10, 1024);
        budget.carry("static", carried);
        budget.begin_group("rebuilt");
        budget.add("new", "test").expect("fits");
        let usage = budget.finish();
        assert_eq!(usage["static"], carried);
        assert_eq!(
            usage["rebuilt"],
            AutoMemberUsage {
                members: 1,
                bytes: 3
            }
        );
    }

    #[test]
    fn provider_update_skips_unrelated_exclude_type_groups_and_guards_rebuilt_groups() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("peer.yaml"),
            "proxies:\n  - {name: peer-old, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("peer provider");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  chosen: {type: http, proxy: DIRECT, path: chosen.yaml, url: 'https://chosen.invalid/list'}
  peer: {type: file, path: peer.yaml}
proxy-groups:
  - {name: route, type: select, proxies: [DIRECT], use: [chosen], default-selected: chosen-node, exclude-type: Socks5}
  - {name: peer-group, type: select, use: [peer]}
rules: ['MATCH,route']
"#,
        )
        .expect("configuration");
        let fetch = |_: &crate::Config, _: &str, _: url::Url, _: http::HeaderMap| {
            Err::<Vec<u8>, _>(crate::ProviderRefreshError::new(
                "fetch-transport",
                "synthetic timeout",
            ))
        };
        let config = crate::prepare_from_path_with_routes(
            &path,
            directory.path(),
            &fetch as &crate::ProviderSeedFetcher,
        )
        .expect("prepare deferred chosen provider")
        .publish()
        .expect("publish")
        .config;
        assert_eq!(config.groups["route"].members, ["DIRECT", "REJECT"]);
        assert_eq!(
            config.groups["route"].default_member().map(String::as_str),
            Some("REJECT")
        );

        std::fs::write(
            directory.path().join("peer.yaml"),
            "proxies:\n  - {name: peer-new, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("updated peer provider");
        let next = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "peer", None)
            .expect("peer update")
            .config
            .expect("changed peer body");
        assert_eq!(next.groups["peer-group"].members, ["peer-new"]);
        assert_eq!(next.groups["route"].members, ["DIRECT", "REJECT"]);
        assert_eq!(
            next.groups["route"].default_member().map(String::as_str),
            Some("REJECT")
        );

        let body = b"proxies: [{name: chosen-node, type: direct}]\n".to_vec();
        let next = next
            .prepare_provider_update(
                &next.rules,
                crate::ProviderSource::Proxy,
                "chosen",
                Some(body),
            )
            .expect("chosen update")
            .config
            .expect("changed chosen body");
        assert_eq!(next.groups["route"].members, ["DIRECT", "chosen-node"]);
        assert_eq!(
            next.groups["route"].default_member().map(String::as_str),
            Some("chosen-node")
        );
    }

    #[test]
    fn recovered_excluded_guarded_member_keeps_reject_protection() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  chosen: {type: http, proxy: DIRECT, path: chosen.yaml, url: 'https://chosen.invalid/list'}
proxy-groups:
  - {name: route, type: select, proxies: [DIRECT], use: [chosen], default-selected: chosen-node, exclude-type: Socks5}
rules: ['MATCH,route']
"#,
        )
        .expect("configuration");
        let fetch = |_: &crate::Config, _: &str, _: url::Url, _: http::HeaderMap| {
            Err::<Vec<u8>, _>(crate::ProviderRefreshError::new(
                "fetch-transport",
                "synthetic timeout",
            ))
        };
        let config = crate::prepare_from_path_with_routes(
            &path,
            directory.path(),
            &fetch as &crate::ProviderSeedFetcher,
        )
        .expect("prepare deferred chosen provider")
        .publish()
        .expect("publish")
        .config;
        assert_eq!(config.groups["route"].members, ["DIRECT", "REJECT"]);

        let body =
            b"proxies: [{name: chosen-node, type: socks5, server: 127.0.0.1, port: 1}]\n".to_vec();
        let published = config
            .prepare_provider_update(
                &config.rules,
                crate::ProviderSource::Proxy,
                "chosen",
                Some(body),
            )
            .expect("chosen update");
        let next = published.config.clone().expect("changed chosen body");
        published.publish(|| {}).expect("publish chosen update");
        // The guard may be the only record of a saved selection that the engine
        // still needs after recovery, so a response without the chosen member
        // keeps the ADR 0037 REJECT protection rather than falling through.
        assert_eq!(next.groups["route"].members, ["DIRECT", "REJECT"]);
        assert_eq!(
            next.groups["route"].default_member().map(String::as_str),
            Some("REJECT")
        );

        let reloaded = crate::prepare_from_path_with_routes(
            &path,
            directory.path(),
            &fetch as &crate::ProviderSeedFetcher,
        )
        .expect("reload cached chosen provider")
        .publish()
        .expect("publish reload")
        .config;
        assert_eq!(reloaded.groups["route"].members, ["DIRECT"]);
        assert!(reloaded.groups["route"].default_member().is_none());
    }

    #[test]
    fn include_all_providers_alone_is_normalized_and_updates() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: old, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  feed: {type: file, path: feed.yaml}
proxy-groups:
  - {name: all, type: select, include-all-providers: true}
rules: ['MATCH,all']
"#,
        )
        .expect("configuration");
        let config = crate::load_from_path(&path).expect("load").config;
        assert_eq!(config.groups["all"].members, ["old"]);
        assert_eq!(config.groups["all"].providers, ["feed"]);

        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: new, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("updated provider");
        let next = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "feed", None)
            .expect("accepted provider update")
            .config
            .expect("changed provider body");
        assert_eq!(next.groups["all"].members, ["new"]);
        assert_eq!(next.groups["all"].providers, ["feed"]);
    }

    #[test]
    fn provider_type_change_reexpands_explicit_exclude_type_members() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: typed, type: direct}\n",
        )
        .expect("provider");
        let path = directory.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxies:
  - {name: directnode, type: direct}
proxy-providers:
  feed: {type: file, path: feed.yaml}
proxy-groups:
  - {name: typed-group, type: select, proxies: [typed, directnode], exclude-type: socks5}
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("configuration");
        let config = crate::load_from_path(&path).expect("load").config;
        assert_eq!(
            config.groups["typed-group"].members,
            ["typed", "directnode"]
        );

        // The changed node is filtered out during normalization, so dependency
        // detection must use the pre-normalization member list.
        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: typed, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("updated provider");
        let update = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "feed", None)
            .expect("accepted provider update");
        let next = update.config.expect("changed provider body");
        assert_eq!(next.groups["typed-group"].members, ["directnode"]);
    }

    #[test]
    fn groups_parse_disable_udp_kebab_and_underscore_alias() {
        let base = r#"
mixed-port: 7890
proxies: [{name: a, type: socks5, server: 127.0.0.1, port: 1080, udp: true}]
proxy-groups:
  - {name: Off, type: select, proxies: [a], disable-udp: true}
  - {name: On, type: select, proxies: [a], disable-udp: false}
rules: ['MATCH,Off']
"#;
        let parsed = parse(base).expect("kebab group");
        assert!(parsed.config.groups["Off"].disable_udp);
        assert!(!parsed.config.groups["On"].disable_udp);

        let alias = parse(&base.replace("disable-udp", "disable_udp")).expect("alias group");
        assert!(alias.config.groups["Off"].disable_udp);
        assert!(!alias.config.groups["On"].disable_udp);
    }

    #[test]
    fn provider_update_does_not_replace_native_toml_groups() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: typed, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        std::fs::write(
            directory.path().join("profile.yaml"),
            r#"
mixed-port: 7890
proxy-providers:
  feed: {type: file, path: feed.yaml}
proxy-groups:
  - {name: shared, type: select, proxies: [typed], exclude-type: socks5}
rules: ['MATCH,shared']
"#,
        )
        .expect("YAML");
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            "version = 1\ninclude = 'profile.yaml'\n[proxy-groups.shared]\ntype = 'select'\nproxies = ['DIRECT']\n",
        )
        .expect("TOML");
        let config = crate::load_from_path(&path).expect("load").config;
        assert_eq!(config.groups["shared"].members, ["DIRECT"]);

        std::fs::write(
            directory.path().join("feed.yaml"),
            "proxies:\n  - {name: typed, type: direct}\n",
        )
        .expect("updated provider");
        let update = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "feed", None)
            .expect("accepted provider update");
        let next = update.config.expect("changed provider body");
        assert_eq!(next.groups["shared"].members, ["DIRECT"]);
    }

    #[test]
    fn warns_when_http_udp_is_requested() {
        let config = r#"
mixed-port: 7890
proxies:
  - name: web
    type: http
    server: 192.0.2.50
    port: 8080
    udp: true
rules: ['MATCH,web']
"#;
        let result = parse(config).expect("config should parse");
        assert!(matches!(
            result.config.resolve_outbound("web"),
            Some(Outbound::Http(_))
        ));
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("TCP CONNECT only")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn binds_dns_rule_sets_for_policy_and_fake_filter() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("names.yaml"),
            "payload:\n  - '+.blocked.test'\n  - exact.test\n",
        )
        .expect("provider");
        let config = r#"
mixed-port: 7890
rule-providers:
  names: {type: file, behavior: domain, path: names.yaml}
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  nameserver: [1.1.1.1]
  nameserver-policy:
    "rule-set:names": [223.5.5.5]
  fake-ip-filter: ["rule-set:names,names"]
rules: ['MATCH,DIRECT']
"#;
        let loaded = parse_at(config, Some(directory.path())).expect("DNS rule-set binding");
        let matcher = &loaded.config.dns_rule_sets["names"];
        assert!(matcher.matches("a.blocked.test"));
        assert!(matcher.matches("exact.test"));
        assert!(!matcher.matches("other.test"));
        assert_eq!(loaded.config.rule_providers["names"].rule_count, 2);
        assert!(loaded.config.rule_provider_caches.contains_key("names"));
        assert_eq!(loaded.config.dns.fake_ip_filter, ["rule-set:names"]);
    }

    #[test]
    fn binds_inline_classical_domains_and_warns_on_non_domain_entries() {
        let config = r#"
mixed-port: 7890
rule-providers:
  mixed:
    type: inline
    behavior: classical
    payload: ['DOMAIN,exact.test', 'IP-CIDR,192.0.2.0/24']
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [1.1.1.1]
  fake-ip-filter: ["rule-set:mixed"]
rules: ['MATCH,DIRECT']
"#;
        let loaded = parse_at(config, None).expect("classical DNS rule-set");
        assert!(loaded.config.dns_rule_sets["mixed"].matches("exact.test"));
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("1 non-domain")),
            "{:?}",
            loaded.warnings
        );
    }

    #[test]
    fn rejects_missing_or_incompatible_dns_rule_sets() {
        for (provider, name) in [
            ("", "missing"),
            (
                "rule-providers:\n  bad: {type: inline, behavior: ipcidr, payload: ['192.0.2.0/24']}\n",
                "bad",
            ),
        ] {
            let config = format!(
                "mixed-port: 7890\n{provider}dns: {{enable: true, listen: 127.0.0.1:1053, nameserver: [1.1.1.1], fake-ip-filter: ['rule-set:{name}']}}\nrules: ['MATCH,DIRECT']\n"
            );
            let error = parse_at(&config, None).expect_err("unusable DNS provider");
            assert!(
                error.to_string().contains("[dns-rule-set-"),
                "{provider}: {error}"
            );
        }
    }

    #[test]
    fn rejects_unrepresentable_classical_dns_domains() {
        let payload = "DOMAIN-REGEX,^foo";
        let config = format!(
            r#"
mixed-port: 7890
rule-providers:
  bad: {{type: inline, behavior: classical, payload: ['{payload}']}}
dns: {{enable: true, listen: 127.0.0.1:1053, nameserver: [1.1.1.1], fake-ip-filter: ['rule-set:bad']}}
rules: ['MATCH,DIRECT']
"#
        );
        let error = parse_at(&config, None).expect_err("unsupported domain shape");
        assert!(
            error.to_string().contains("[dns-rule-set-unsupported]"),
            "{payload}: {error}"
        );
    }

    #[test]
    fn binds_classical_dns_wildcards_with_upstream_semantics() {
        for (payload, matched, missed) in [
            (
                "DOMAIN-WILDCARD,*.example.test",
                "two.one.example.test",
                "example.test",
            ),
            ("DOMAIN-WILDCARD,time.*.test", "time.a.b.test", "time.test"),
            ("DOMAIN-WILDCARD,foo*.test", "foo.a.b.test", "bar.test"),
            ("DOMAIN-WILDCARD,*", "test.invalid", "test.invalid.other"),
        ] {
            let config = format!(
                r#"
mixed-port: 7890
rule-providers:
  wild: {{type: inline, behavior: classical, payload: ['{payload}']}}
dns: {{enable: true, listen: 127.0.0.1:1053, nameserver: [1.1.1.1], fake-ip-filter: ['rule-set:wild']}}
rules: ['MATCH,DIRECT']
"#
            );
            let loaded = parse_at(&config, None).expect("classical wildcard binding");
            let matcher = &loaded.config.dns_rule_sets["wild"];
            assert!(matcher.matches(matched), "{payload}");
            if payload != "DOMAIN-WILDCARD,*" {
                assert!(!matcher.matches(missed), "{payload}: {missed}");
            }
        }

        let config = r#"
mixed-port: 7890
rule-providers:
  names: {type: inline, behavior: domain, payload: ['*.example.test']}
dns: {enable: true, listen: 127.0.0.1:1053, nameserver: [1.1.1.1], fake-ip-filter: ['rule-set:names']}
rules: ['MATCH,DIRECT']
"#;
        let loaded = parse_at(config, None).expect("provider domain wildcard");
        let matcher = &loaded.config.dns_rule_sets["names"];
        assert!(matcher.matches("one.example.test"));
        assert!(!matcher.matches("two.one.example.test"));
    }
}
