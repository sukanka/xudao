use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("config file {path} is too large ({size} bytes, limit is {limit})")]
    TooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("unsupported config: {0}")]
    Unsupported(String),
    /// Only the cold daemon fetcher may defer a miss, using a public failure code.
    #[cfg(target_os = "linux")]
    #[error("managed geo download deferred [{0}]")]
    DeferredGeoDownload(&'static str),
}

// Deserializer errors can quote credentials even without a source excerpt.
pub(crate) fn yaml_location(error: &serde_yaml_ng::Error) -> String {
    error.location().map_or_else(String::new, |location| {
        format!(" at line {}, column {}", location.line(), location.column())
    })
}

impl ConfigError {
    /// Keep the parse location without exposing input values in a preflight error chain.
    pub fn without_parse_values(self) -> Self {
        match self {
            Self::Yaml(error) => Self::Invalid(format!(
                "failed to parse YAML config{} [config-parse]",
                yaml_location(&error)
            )),
            Self::Toml(error) => {
                let location = error.span().map_or_else(String::new, |span| {
                    format!(" at byte offset {}", span.start)
                });
                Self::Invalid(format!(
                    "failed to parse TOML config{location} [config-parse]"
                ))
            }
            other => other,
        }
    }
}
