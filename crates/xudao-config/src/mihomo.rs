use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use indexmap::{IndexMap, IndexSet};
use ipnet::IpNet;
use serde::Deserialize;
use xudao_common::vless::VlessUdpMode;
use xudao_rules::Rule;

use crate::dns_conf::{HostsValue, parse_fake_ip_filter_mode, parse_hosts, parse_servers};
use crate::error::ConfigError;
use crate::fetch::{resolve_http_cache_path, resolve_path};
use crate::filter::CompiledFilter;
use crate::hysteria2::{Hysteria2PortHopping, Hysteria2Scalar};
use crate::model::{
    ApiConfig, CacheAlgorithm, Config, DIRECT, DnsConfig, DnsMode, EBPF_MAX_RULES_DEFAULT,
    EbpfConfig, ExternalControllerCors, FindProcessMode, GroupKind, HealthCheckConfig,
    HttpOutbound, Hysteria2Outbound, Inbound, InboundProtocols, LogLevel, Mode, Outbound,
    ProfileInput, ProxyGroup, ProxyProvider, ProxyProviderKind, REJECT, ShadowsocksOutbound,
    Socks5Outbound, StreamTransport, TrojanOutbound, TunConfig, VlessOutbound, VmessOutbound,
    WsOptions,
};
use crate::native;
use crate::provider_files::ProviderFiles;
use crate::providers::{ProviderSet, RuleProviderInput, normalize_headers, warn_provider_interval};
use crate::smux::SmuxInput;
use crate::sniffer::{SnifferInput, convert_sniffer};
#[cfg(feature = "ssh")]
use crate::ssh::{SshInput, invalid_ssh};
use crate::stream_transport::{
    GrpcTransportOptions, H2TransportOptions, HttpOptions, StringOrList,
};
use crate::vless;
use crate::{BuildResult, warn_extra};

const MAX_PROVIDER_PROXIES: usize = 100_000;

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
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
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
    health_check: Option<MihomoHealthCheck>,
    #[serde(default)]
    proxy: Option<String>,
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
    #[serde(default)]
    fallback_filter: Option<serde_yaml_ng::Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml_ng::Value>,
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
                "{} VLESS REALITY Vision proxy node(s) set skip-cert-verify: true. Remove this setting. REALITY peer authentication is always required [vless-reality-skip-cert-verify]",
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
        // An existing YAML dns section defaults to enabled. A native section
        // without a YAML counterpart retains the native disabled default.
        let yaml = self.dns.get_or_insert_with(|| MihomoDns {
            enable: Some(false),
            ..MihomoDns::default()
        });
        yaml.enable = dns.enable.or(yaml.enable);
        yaml.strict = dns.strict.unwrap_or(yaml.strict);
        yaml.respect_rules = dns.respect_rules.unwrap_or(yaml.respect_rules);
        yaml.listen = dns.listen.or(yaml.listen.take());
        yaml.enhanced_mode = dns.mode.or(yaml.enhanced_mode.take());
        yaml.fake_ip_range = dns.fake_ip_range.or(yaml.fake_ip_range.take());
        yaml.fake_ip_filter_mode = dns.fake_ip_filter_mode.or(yaml.fake_ip_filter_mode.take());
        if let Some(filter) = dns.fake_ip_filter {
            yaml.fake_ip_filter = filter;
        }
        yaml.use_hosts = dns.use_hosts.or(yaml.use_hosts);
        yaml.use_system_hosts = dns.use_system_hosts.or(yaml.use_system_hosts);
        yaml.cache_algorithm = dns.cache_algorithm.or(yaml.cache_algorithm.take());
        if let Some(servers) = dns.nameservers {
            yaml.nameserver = servers;
        }
        if let Some(servers) = dns.fallback {
            yaml.fallback = servers;
        }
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
        self.proxy_groups
            .extend(groups.into_values().map(|group| MihomoGroup {
                name: group.name,
                kind: group.kind.as_str().into(),
                proxies: group.members,
                default_selected: group.default_selected,
                url: group.url,
                interval: group.interval_secs,
                tolerance: group.tolerance_ms,
                max_failed_times: group.max_failed_times,
                ..MihomoGroup::default()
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
    let mut raw: MihomoConfig = serde_yaml_ng::from_str(text).map_err(|error| match overlay {
        Some(overlay) => ConfigError::Invalid(format!(
            "failed to parse included YAML config {}{} [config-parse]",
            overlay.include_path.display(),
            crate::error::yaml_location(&error)
        )),
        None => ConfigError::Yaml(error),
    })?;
    let mut warnings = Vec::new();
    let yaml_names = raw.proxy_groups.iter().map(|group| &group.name);
    let (native, group_order) = if let Some(overlay) = overlay {
        let mut native = native::parse_input(&overlay.toml, true, files, &mut warnings)?;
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
        (native, group_order)
    } else {
        (
            native::NativeConfig::default(),
            yaml_names.cloned().collect(),
        )
    };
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
        .values()
        .map(|p| (&p.kind, &p.url, &p.path));
    let rules = raw
        .rule_providers
        .values()
        .map(|p| (&p.kind, &p.url, &p.path));
    for (kind, url, path) in proxies.chain(rules) {
        files.check_definition(kind, url.is_some())?;
        if let (Some(overlay), Some(path)) = (overlay, path)
            && kind.eq_ignore_ascii_case("http")
        {
            let cache = resolve_http_cache_path(base, Path::new(path))?;
            overlay
                .check_cache_path(&cache)
                .map_err(|error| ConfigError::Invalid(format!("{error} [{}]", error.code())))?;
        }
    }
    if files.embedded()
        && raw.tun.as_ref().is_some_and(|tun| {
            !tun.route_exclude_address.is_empty()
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
    if !raw.listeners.is_empty() {
        if !files.embedded() {
            return Err(ConfigError::Unsupported(
                "custom listeners are not implemented yet".into(),
            ));
        }
        warnings.push("Android ignores configured custom listeners".into());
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

    let unsupported_inbound_access = [
        ("authentication", raw.authentication),
        ("lan-allowed-ips", raw.lan_allowed_ips),
        ("lan-disallowed-ips", raw.lan_disallowed_ips),
    ]
    .into_iter()
    .find_map(|(key, value)| match value {
        serde_yaml_ng::Value::Null => None,
        serde_yaml_ng::Value::Sequence(items) if items.is_empty() => None,
        _ => Some(key),
    });
    let allow_lan = raw.allow_lan.unwrap_or(false);
    let bind = choose_bind(raw.bind_address.as_deref(), allow_lan);
    let mut inbounds = Vec::new();
    if let Some(port) = raw.mixed_port {
        inbounds.push(make_inbound("mixed", bind, port, InboundProtocols::MIXED)?);
    }
    if let Some(port) = raw.port {
        inbounds.push(make_inbound("http", bind, port, InboundProtocols::HTTP)?);
    }
    if let Some(port) = raw.socks_port {
        inbounds.push(make_inbound("socks", bind, port, InboundProtocols::SOCKS)?);
    }
    inbounds.extend(native::convert_inbounds(native.inbounds, &mut warnings)?);
    if inbounds.is_empty() && !files.embedded() {
        return Err(ConfigError::Invalid(
            "mihomo config does not define mixed-port, port, or socks-port".to_string(),
        ));
    }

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
        }
    }

    if overlay.is_some() {
        let mut names = crate::load::RouteNames::new(&outbounds)?;
        for group in &raw.proxy_groups {
            names.add_group(&group.name)?;
        }
    }
    let dns = convert_dns(raw.dns, raw.hosts, &mut warnings)?;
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
    for group in &raw.proxy_groups {
        let expanded = expand_group(
            group,
            &proxy_providers,
            files.inputs.get_mut(),
            &mut warnings,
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

    let mut providers = ProviderSet::load(raw.rule_providers, base, files, &mut warnings)?;
    let rules = match native.rules {
        Some(rules) => native::convert_rules(rules, &mut providers, files)?,
        None => convert_rules(&raw.rules, &mut providers, files)?,
    };

    providers.validate_unused(files)?;
    let rule_providers = providers.metadata();
    let rule_provider_caches = providers.refresh_specs();
    let default_ebpf_enable = !files.embedded() && EbpfConfig::DEFAULT_ENABLE;
    let ebpf = convert_ebpf(raw.ebpf, default_ebpf_enable, &mut warnings);
    let sniffer = convert_sniffer(raw.sniffer, &mut warnings)?;

    let api = match raw.external_controller.as_deref() {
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
        proxy_providers,
        rule_providers,
        rule_provider_caches,
        tun,
        ebpf,
        sniffer,
        ipv6: raw.ipv6.unwrap_or(false),
        unified_delay: raw.unified_delay,
        tcp_concurrent: raw.tcp_concurrent,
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

fn convert_rules(
    entries: &[String],
    providers: &mut ProviderSet,
    files: &ProviderFiles<'_>,
) -> Result<Vec<Rule>, ConfigError> {
    let mut rules = Vec::with_capacity(entries.len());
    for (index, rule) in entries.iter().enumerate() {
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
            let expanded = providers
                .expand_with_files(files, fields[1], fields[2])
                .map_err(|error| {
                    ConfigError::Invalid(format!("rule {} (`{rule}`): {error}", index + 1))
                })?;
            files
                .inputs
                .borrow_mut()
                .record_use(fields[1], fields[2], rules.len(), expanded.len());
            rules.extend(expanded);
            continue;
        }
        let parsed = Rule::parse_mihomo(rule).map_err(|error| {
            ConfigError::Invalid(format!("rule {} (`{rule}`): {error}", index + 1))
        })?;
        rules.push(parsed);
    }

    Ok(rules)
}

fn is_reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT)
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
    if let Some(port) = value.strip_prefix(':') {
        let port = port.parse::<u16>().map_err(|error| {
            ConfigError::Invalid(format!(
                "external-controller: invalid port in `{value}`: {error}"
            ))
        })?;
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    value.parse().map_err(|error| {
        ConfigError::Invalid(format!(
            "external-controller: invalid socket address `{value}`: {error}"
        ))
    })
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
        } else {
            return Err(ConfigError::Unsupported(format!(
                "proxy provider `{name}` uses unsupported type `{}`; expected http or file",
                provider.kind
            )));
        };
        crate::provider_routes::validate_selector(
            "proxy provider",
            &name,
            kind,
            provider.proxy.as_deref(),
        )?;
        let path = provider.path.as_deref().ok_or_else(|| {
            ConfigError::Invalid(format!("proxy provider `{name}` is missing path"))
        })?;
        if path.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` path must not be empty"
            )));
        }
        let resolved = match kind {
            ProxyProviderKind::Http => resolve_http_cache_path(base, Path::new(path))?,
            ProxyProviderKind::File => resolve_path(base, Path::new(path)),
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

        let (additional_prefix, override_warnings) = match provider.override_config {
            Some(override_config) => {
                let mut nested = Vec::new();
                warn_extra(
                    &mut nested,
                    &format!("proxy provider `{name}` override"),
                    &override_config.extra,
                );
                (override_config.additional_prefix, nested)
            }
            None => (None, Vec::new()),
        };
        warnings.extend(override_warnings);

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
        };

        let document: MihomoProviderDocument = serde_yaml_ng::from_str(&text).map_err(|error| {
            let location = crate::error::yaml_location(&error);
            ConfigError::Invalid(format!(
                "proxy provider `{name}` failed to parse provider document{location}"
            ))
        })?;
        if document.proxies.len() > MAX_PROVIDER_PROXIES {
            return Err(ConfigError::Invalid(format!(
                "proxy provider `{name}` has {} proxies, limit is {MAX_PROVIDER_PROXIES}",
                document.proxies.len()
            )));
        }

        warn_provider_interval("proxy provider", &name, provider.interval, warnings);

        let mut nodes = Vec::new();
        for mut proxy in document.proxies {
            let source_name = proxy.name.clone();
            require_proxy_name(&source_name, &format!("proxy provider `{name}` proxy"))?;
            if let Some(filter) = &include
                && !filter.is_match(&source_name, &context)?
            {
                continue;
            }
            if let Some(filter) = &exclude
                && filter.is_match(&source_name, &context)?
            {
                continue;
            }

            let final_name = match additional_prefix.as_deref() {
                Some(prefix) if !prefix.is_empty() => format!("{prefix}{source_name}"),
                _ => source_name,
            };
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
            let udp = proxy.udp;
            if let Some(outbound) =
                convert_proxy(proxy, None, global_client_fingerprint, stats, warnings)?
            {
                files.record_outbound_udp(&final_name, udp);
                stats.skip_cert_verify += usize::from(outbound.skips_certificate_verification());
                outbounds.insert(final_name.clone(), outbound);
                nodes.push(final_name);
            }
        }

        providers.insert(
            name.clone(),
            ProxyProvider {
                kind,
                url: provider.url,
                path: resolved,
                interval_secs: provider.interval,
                headers,
                filter: provider.filter,
                exclude_filter: provider.exclude_filter,
                additional_prefix,
                health_check,
                proxy: provider.proxy,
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
) -> Result<Vec<MihomoGroup>, ConfigError> {
    let mut raw: MihomoConfig = serde_yaml_ng::from_str(&source.text)?;
    let definition = raw.proxy_providers.remove(name).ok_or_else(|| {
        ConfigError::Invalid(format!(
            "proxy provider `{name}` is absent from the loaded source"
        ))
    })?;
    if let Some(previous) = config.proxy_providers.get(name) {
        for node in &previous.nodes {
            config.outbounds.remove(node);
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
    stats.finish(warnings);
    // A native replacement has no subscription dependencies. Only the active
    // groups consuming this provider may be re-expanded from the accepted YAML.
    for group in &raw.proxy_groups {
        if config
            .groups
            .get(&group.name)
            .is_some_and(|active| active.providers.iter().any(|provider| provider == name))
        {
            let expanded = expand_group(group, &config.proxy_providers, &source.inputs, warnings)?;
            config.groups.insert(expanded.name.clone(), expanded);
        }
    }
    Ok(raw.proxy_groups)
}

fn expand_group(
    group: &MihomoGroup,
    providers: &BTreeMap<String, ProxyProvider>,
    inputs: &crate::provider_update::ProviderInputs,
    warnings: &mut Vec<String>,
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
    let include = group
        .filter
        .as_deref()
        .map(|pattern| CompiledFilter::new(pattern, &context))
        .transpose()?;
    let exclude = group
        .exclude_filter
        .as_deref()
        .map(|pattern| CompiledFilter::new(pattern, &context))
        .transpose()?;

    // Deduplicate borrowed provider names in declaration order before filtering,
    // then reuse the drained set for exact case-sensitive member deduplication.
    let mut provider_nodes: IndexSet<&str> = IndexSet::new();
    for provider_name in &group.providers {
        let provider = providers.get(provider_name).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "proxy group `{name}` references unknown proxy provider `{provider_name}`"
            ))
        })?;
        provider_nodes.extend(provider.nodes.iter().map(String::as_str));
    }

    let mut derived = Vec::with_capacity(provider_nodes.len());
    for node in provider_nodes.drain(..) {
        if let Some(filter) = &include
            && !filter.is_match(node, &context)?
        {
            continue;
        }
        if let Some(filter) = &exclude
            && filter.is_match(node, &context)?
        {
            continue;
        }
        derived.push(node);
    }

    let mut members = provider_nodes;
    for member in &group.proxies {
        if member.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` has an empty member"
            )));
        }
        members.insert(member.as_str());
    }
    members.extend(derived);
    let mut members: Vec<String> = members.into_iter().map(str::to_owned).collect();
    let mut fallback = group.empty_fallback.clone();
    if members.is_empty() {
        // Only an unavailable subscription can supply a temporary fallback.
        // Keep its declaration unchanged so recovery restores normal expansion.
        if fallback.is_none()
            && group
                .providers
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
        && let Some((provider_name, health)) = group.providers.iter().find_map(|provider_name| {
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
    parsed.providers = group.providers.clone();
    parsed.filter = group.filter.clone();
    parsed.exclude_filter = group.exclude_filter.clone();
    parsed.default_selected = default_selected;
    parsed.empty_fallback = fallback;
    parsed.expected_status = expected_status;
    parsed.max_failed_times = group.max_failed_times;
    parsed.timeout_ms = timeout_ms;
    parsed.lazy = lazy;
    parsed.icon = group.icon.clone();
    Ok(parsed)
}

fn convert_dns(
    dns: Option<MihomoDns>,
    raw_hosts: BTreeMap<String, HostsValue>,
    warnings: &mut Vec<String>,
) -> Result<DnsConfig, ConfigError> {
    let hosts = parse_hosts(raw_hosts, "hosts")?;
    let Some(dns) = dns else {
        return Ok(DnsConfig {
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
    let fake_ip_range = dns
        .fake_ip_range
        .as_deref()
        .map(|value| {
            let network = value.parse::<IpNet>().map_err(|error| {
                ConfigError::Invalid(format!("invalid fake-IP range `{value}`: {error}"))
            })?;
            if matches!(network, IpNet::V6(_)) {
                return Err(ConfigError::Invalid(format!(
                    "fake-IP range `{value}` must be IPv4"
                )));
            }
            Ok(network)
        })
        .transpose()?;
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

    let cache_algorithm = match dns.cache_algorithm.as_deref() {
        Some(value) => CacheAlgorithm::parse(value).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "unknown dns.cache-algorithm `{value}`; expected lru or arc"
            ))
        })?,
        None => CacheAlgorithm::default(),
    };
    if dns.fallback_filter.is_some() {
        warnings.push("dns.fallback-filter is ignored".to_string());
    }

    Ok(DnsConfig {
        enable: dns.enable.unwrap_or(true),
        strict: dns.strict,
        listen,
        mode,
        ipv6: dns.ipv6.unwrap_or(false),
        nameservers: parse_servers(&dns.nameserver, "dns.nameserver")?,
        fallback: parse_servers(&dns.fallback, "dns.fallback")?,
        fake_ip_range,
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
        nameserver_policy,
        direct_nameservers: parse_servers(&dns.direct_nameserver, "dns.direct-nameserver")?,
        direct_nameserver_follow_policy: dns.direct_nameserver_follow_policy.unwrap_or(false),
        prefer_h3: dns.prefer_h3,
        cache_algorithm,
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
    fn unsupported_proxy_access_controls_fail_without_disclosing_values() {
        for port in ["mixed-port", "port", "socks-port"] {
            for (key, value) in [
                ("authentication", "['fixture-user:fixture-pass']"),
                ("authentication", "'fixture-user:fixture-pass'"),
                ("lan-allowed-ips", "[192.0.2.0/24]"),
                ("lan-disallowed-ips", "['2001:db8::/32']"),
            ] {
                for allow in [false, true] {
                    let yaml = format!(
                        r#"
{port}: 7890
allow-lan: {allow}
{key}: {value}
external-controller: ':9090'
secret: fixture-secret
rules: ['MATCH,DIRECT']
"#
                    );
                    let error = crate::parse_mihomo(&yaml).expect_err("unprotected proxy");
                    assert!(matches!(error, ConfigError::Unsupported(_)));
                    let message = error.to_string();
                    assert!(message.contains(key));
                    assert!(message.contains("[mihomo-inbound-access]"));
                    assert!(!message.contains("fixture-"));
                    assert!(!message.contains("192.0.2."));
                    assert!(!message.contains("2001:db8:"));
                }
            }
        }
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
    fn ordinary_socks5_conversion_preserves_udp_defaults() {
        let yaml = r#"
mixed-port: 7890
proxies: [{name: Edge, type: socks5, server: 127.0.0.1, port: 1080, udp: false}]
rules: ['MATCH,Edge']
"#;
        let disabled = parse(yaml).unwrap();
        let omitted = parse(&yaml.replace(", udp: false", "")).unwrap();
        assert_eq!(disabled.config, omitted.config);
        assert_eq!(disabled.warnings, omitted.warnings);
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
}
