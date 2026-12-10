use std::collections::BTreeMap;

use serde::{Deserialize, de::IgnoredAny};

use crate::ConfigError;

const MAX_CONNECTIONS: u8 = 16;
const MAX_STREAMS: u8 = 64;

/// Wire protocol for a sing-mux session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmuxProtocol {
    Smux,
    H2mux,
    Yamux,
}

/// Validated sing-mux settings for a TCP outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmuxConfig {
    pub protocol: SmuxProtocol,
    pub max_connections: u8,
    pub min_streams: u8,
    pub max_streams: u8,
    pub padding: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SmuxInput {
    enabled: bool,
    protocol: Option<String>,
    #[serde(alias = "max_connections")]
    max_connections: u8,
    #[serde(alias = "min_streams")]
    min_streams: u8,
    #[serde(alias = "max_streams")]
    max_streams: u8,
    padding: bool,
    statistic: bool,
    #[serde(alias = "only_tcp")]
    only_tcp: Option<bool>,
    #[serde(alias = "brutal_opts")]
    brutal_opts: BrutalInput,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BrutalInput {
    enabled: bool,
    #[serde(rename = "up")]
    _up: Option<IgnoredAny>,
    #[serde(rename = "down")]
    _down: Option<IgnoredAny>,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

impl SmuxInput {
    pub(crate) fn validate(
        self,
        kind: &str,
        mut warn: impl FnMut(String),
    ) -> Result<Option<SmuxConfig>, ConfigError> {
        for key in self.extra.keys() {
            warn(format!("unknown key `smux.{key}`"));
        }
        for key in self.brutal_opts.extra.keys() {
            warn(format!("unknown key `smux.brutal-opts.{key}`"));
        }
        if !self.enabled {
            return Ok(None);
        }
        if !matches!(kind, "vmess" | "vless" | "trojan") {
            return Err(ConfigError::Unsupported(format!(
                "smux is unsupported for `{kind}` outbounds"
            )));
        }
        let protocol = match self.protocol.as_deref() {
            Some("smux") => SmuxProtocol::Smux,
            Some("yamux") => SmuxProtocol::Yamux,
            None | Some("" | "h2mux") => SmuxProtocol::H2mux,
            Some(protocol) => {
                return Err(ConfigError::Unsupported(format!(
                    "unsupported smux.protocol `{protocol}`; supported protocols are `h2mux`, `smux`, and `yamux`"
                )));
            }
        };
        if self.statistic {
            return Err(ConfigError::Unsupported(
                "smux.statistic=true requests unsupported physical transport statistics"
                    .to_string(),
            ));
        }
        if self.brutal_opts.enabled {
            return Err(ConfigError::Unsupported(
                "smux.brutal-opts.enabled=true requests unsupported TCP Brutal".to_string(),
            ));
        }
        if self.only_tcp == Some(false) {
            warn("smux.only-tcp=false requests unsupported UDP multiplexing; UDP uses dedicated transports".to_string());
        }
        // Mihomo uses zero for an uncapped session count. Preserve its
        // allocation preference within the pool's physical connection limit.
        let max_connections = if self.max_connections == 0 {
            MAX_CONNECTIONS
        } else {
            self.max_connections
        };
        let min_streams = match self.min_streams {
            0 if self.max_connections == 0 => self.max_streams.max(1),
            value => value.max(1),
        };
        let max_streams = if self.max_streams == 0 {
            MAX_STREAMS
        } else {
            self.max_streams
        };
        if max_connections > MAX_CONNECTIONS {
            return Err(ConfigError::Invalid(format!(
                "smux.max-connections must be in 0..={MAX_CONNECTIONS}"
            )));
        }
        if max_streams > MAX_STREAMS || min_streams > max_streams {
            return Err(ConfigError::Invalid(format!(
                "smux stream limits require min-streams <= max-streams <= {MAX_STREAMS}"
            )));
        }
        Ok(Some(SmuxConfig {
            protocol,
            max_connections,
            min_streams,
            max_streams,
            padding: self.padding,
        }))
    }
}
