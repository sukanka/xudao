use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::IgnoredAny;
use xudao_common::http2::{GrpcOptions, Http2Options, Http2RequestOptions};

use crate::error::ConfigError;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum StringOrList {
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    pub(crate) fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct HttpOptions {
    path: Option<StringOrList>,
    host: Option<String>,
    method: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, StringOrList>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, IgnoredAny>,
}

impl HttpOptions {
    pub(crate) fn convert(self) -> Result<Http2Options, ConfigError> {
        Http2RequestOptions::new(
            self.path.map(StringOrList::into_vec).unwrap_or_default(),
            self.host,
            self.headers
                .into_iter()
                .map(|(name, values)| (name, values.into_vec()))
                .collect(),
            self.method.as_deref(),
        )
        .map(Http2Options::Http)
        .map_err(ConfigError::Invalid)
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct GrpcTransportOptions {
    #[serde(alias = "grpc-service-name")]
    service_name: Option<String>,
    #[serde(alias = "grpc-user-agent")]
    user_agent: Option<String>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, IgnoredAny>,
}

impl GrpcTransportOptions {
    pub(crate) fn convert(self) -> Result<Http2Options, ConfigError> {
        GrpcOptions::new(self.service_name.as_deref(), self.user_agent.as_deref())
            .map(Http2Options::Grpc)
            .map_err(ConfigError::Invalid)
    }
}
