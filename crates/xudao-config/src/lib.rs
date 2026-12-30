#![forbid(unsafe_code)]

mod dns_conf;
mod embedded;
mod error;
mod fetch;
mod filter;
mod geo;
#[cfg(target_os = "linux")]
mod geo_cache;
mod hysteria2;
mod load;
#[cfg(target_os = "linux")]
mod managed_geo;
mod mihomo;
mod model;
mod native;
mod provider_files;
mod provider_routes;
mod provider_update;
mod providers;
mod refresh;
mod smux;
mod sniffer;
#[cfg(feature = "ssh")]
mod ssh;
mod stream_transport;
mod subscription_cache;
mod tuic;
mod vless;
mod yaml;

pub use embedded::PrivateFileOpener;
pub use error::ConfigError;
pub use fetch::MAX_PROVIDER_BYTES;
#[cfg(target_os = "linux")]
pub use geo::MAX_GEO_FILE_BYTES;
pub use geo::{GeoSiteData, geosite_domains};
pub use hysteria2::Hysteria2PortHopping;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub use load::load_private_config;
pub use load::{
    ConfigFormat, ConfigLoadOptions, LoadedConfig, MAX_CONFIG_BYTES, PreparedConfig,
    ProviderCachePublication, ProviderConfigSource, load_from_path, load_from_path_with_base,
    parse_mihomo, parse_native, prepare_from_path, prepare_from_path_with_options,
    prepare_from_path_with_profile, prepare_from_path_with_routes,
};
#[cfg(target_os = "linux")]
pub use load::{
    prepare_daemon_config, prepare_daemon_config_response, prepare_daemon_config_with_profile,
    prepare_daemon_config_with_profile_response, prepare_daemon_config_with_routes,
    prepare_offline_config,
};
#[cfg(target_os = "linux")]
pub use managed_geo::{Database as GeoDatabase, GeoFetcher, PreparedGeoUpdate};
pub use model::{
    ApiConfig, CacheAlgorithm, Config, DIRECT, DnsConfig, DnsMode, DnsServerSpec,
    EBPF_MAX_RULES_DEFAULT, EBPF_MAX_RULES_HARD, EbpfConfig, ExternalControllerCors,
    FakeIpFilterMode, FallbackFilterConfig, FindProcessMode, GroupKind, HealthCheckConfig,
    HttpOutbound, Hysteria2Outbound, Inbound, InboundProtocols, LoadBalanceHashKey,
    LoadBalanceStrategy, LogLevel, Mode, Outbound, PathObjective, PathPolicy, PortRange,
    ProfileConfig, ProxyGroup, ProxyProvider, ProxyProviderKind, REJECT, RoutingConfig,
    RuleProvider, RuleProviderCache, ShadowsocksOutbound, SnifferConfig, SnifferProtocol,
    Socks5Outbound, StreamTransport, TrojanOutbound, TuicOutbound, TunConfig, VlessOutbound,
    VmessOutbound, WsOptions,
};
pub use provider_files::{
    DirectSeedFetcher, DirectSeedResponseFetcher, ProviderFileIdentity, ProviderSeedFetcher,
    ProviderSeedResponseFetcher, SelectionLoader,
};
pub use provider_update::{PreparedProviderUpdate, ProviderSource};
pub use refresh::{
    MIN_PROVIDER_REFRESH_INTERVAL_SECS, ProviderCacheStatus, ProviderRefreshError,
    download_direct_provider, download_direct_provider_response, routed_provider_request,
};

pub use smux::{SmuxConfig, SmuxProtocol};
#[cfg(feature = "ssh")]
pub use ssh::SshOutbound;

/// SSH settings when this crate is built without SSH support. The variant
/// stays available to downstream code under Cargo feature unification.
#[cfg(not(feature = "ssh"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOutbound {
    pub server: String,
    _disabled: std::convert::Infallible,
}

#[cfg(not(feature = "ssh"))]
fn ssh_feature_required() -> ConfigError {
    ConfigError::Unsupported("SSH outbound requires the Cargo feature `ssh` [ssh-feature]".into())
}

#[derive(Debug)]
pub(crate) struct BuildResult {
    pub config: Config,
    pub warnings: Vec<String>,
    /// Keep only the key until the embedder has removed any unused listeners.
    pub unsupported_inbound_access: Option<&'static str>,
}

/// A declared field must have a value of type T, even in formats with nulls.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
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
