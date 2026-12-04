#![forbid(unsafe_code)]

mod error;
mod load;
mod mihomo;
mod model;
mod native;

pub use error::ConfigError;
pub use load::{
    ConfigFormat, LoadedConfig, MAX_CONFIG_BYTES, load_from_path, parse_mihomo, parse_native,
};
pub use model::{
    ApiConfig, Config, DIRECT, DnsConfig, DnsMode, HttpOutbound, Inbound, InboundProtocols,
    LogLevel, Mode, Outbound, REJECT, ShadowsocksOutbound, Socks5Outbound, TrojanOutbound,
    VlessOutbound,
};

pub(crate) struct BuildResult {
    pub config: Config,
    pub warnings: Vec<String>,
}
