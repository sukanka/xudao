#![forbid(unsafe_code)]

mod error;
mod geo;
mod load;
mod mihomo;
mod model;
mod native;
mod providers;

pub use error::ConfigError;
pub use load::{
    ConfigFormat, LoadedConfig, MAX_CONFIG_BYTES, load_from_path, parse_mihomo, parse_native,
};
pub use model::{
    ApiConfig, Config, DIRECT, DnsConfig, DnsMode, GroupKind, HttpOutbound, Hysteria2Outbound,
    Inbound, InboundProtocols, LogLevel, Mode, Outbound, ProxyGroup, REJECT, ShadowsocksOutbound,
    Socks5Outbound, TrojanOutbound, VlessOutbound,
};

pub(crate) struct BuildResult {
    pub config: Config,
    pub warnings: Vec<String>,
}
