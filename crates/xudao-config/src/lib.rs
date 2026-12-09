#![forbid(unsafe_code)]

mod dns_conf;
mod error;
mod fetch;
mod filter;
mod geo;
mod hysteria2;
mod load;
mod mihomo;
mod model;
mod native;
mod providers;
mod refresh;
mod smux;
mod sniffer;
mod stream_transport;

pub use error::ConfigError;
pub use geo::{GeoSiteData, geosite_domains};
pub use hysteria2::Hysteria2PortHopping;
pub use load::{
    ConfigFormat, LoadedConfig, MAX_CONFIG_BYTES, load_from_path, load_from_path_with_base,
    parse_mihomo, parse_native,
};
pub use model::{
    ApiConfig, Config, DIRECT, DnsConfig, DnsMode, DnsServerSpec, EBPF_MAX_RULES_DEFAULT,
    EBPF_MAX_RULES_HARD, EbpfConfig, ExternalControllerCors, FakeIpFilterMode, FindProcessMode,
    GroupKind, HealthCheckConfig, HttpOutbound, Hysteria2Outbound, Inbound, InboundProtocols,
    LogLevel, Mode, Outbound, PortRange, ProfileConfig, ProxyGroup, ProxyProvider,
    ProxyProviderKind, REJECT, RuleProvider, RuleProviderCache, ShadowsocksOutbound, SnifferConfig,
    SnifferProtocol, Socks5Outbound, StreamTransport, TrojanOutbound, TunConfig, VlessOutbound,
    VmessOutbound, WsOptions,
};
pub use refresh::{
    MIN_PROVIDER_REFRESH_INTERVAL_SECS, ProviderCacheStatus, ProviderRefreshError,
    refresh_provider_cache, refresh_rule_provider_cache,
};

pub use smux::SmuxConfig;

#[derive(Debug)]
pub(crate) struct BuildResult {
    pub config: Config,
    pub warnings: Vec<String>,
}

fn warn_extra<V>(
    warnings: &mut Vec<String>,
    context: &str,
    extra: &std::collections::BTreeMap<String, V>,
) {
    if !extra.is_empty() {
        warnings.push(format!(
            "{context} has unsupported keys: {}",
            extra.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
}
