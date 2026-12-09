use std::collections::BTreeMap;

use serde::{Deserialize, de::IgnoredAny};

use crate::ConfigError;

/// Validated sing-mux settings for a TCP outbound using smux v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmuxConfig {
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
        match self.protocol.as_deref() {
            Some("smux") => {}
            None | Some("") => {
                return Err(ConfigError::Unsupported(
                    "smux.protocol defaults to unsupported `h2mux`; select `smux` explicitly"
                        .to_string(),
                ));
            }
            Some(protocol) => {
                return Err(ConfigError::Unsupported(format!(
                    "unsupported smux.protocol `{protocol}`; supported protocol is `smux`"
                )));
            }
        }
        if self.statistic || self.brutal_opts.enabled {
            return Err(ConfigError::Unsupported(
                "smux.statistic and smux.brutal-opts.enabled must be false".to_string(),
            ));
        }
        if self.only_tcp == Some(false) {
            warn("smux.only-tcp=false requests unsupported UDP multiplexing; UDP uses dedicated transports".to_string());
        }
        let max_connections = self.max_connections.max(1);
        let min_streams = self.min_streams.max(1);
        let max_streams = if self.max_streams == 0 {
            64
        } else {
            self.max_streams
        };
        if max_connections > 16 {
            return Err(ConfigError::Invalid(
                "smux.max-connections must be in 0..=16".to_string(),
            ));
        }
        if max_streams > 64 || min_streams > max_streams {
            return Err(ConfigError::Invalid(
                "smux stream limits require min-streams <= max-streams <= 64".to_string(),
            ));
        }
        Ok(Some(SmuxConfig {
            max_connections,
            min_streams,
            max_streams,
            padding: self.padding,
        }))
    }
}
