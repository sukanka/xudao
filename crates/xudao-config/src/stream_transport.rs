use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::IgnoredAny;
use xudao_common::http_transport::{GrpcOptions, H2Options, Http2Options, HttpCamouflageOptions};

use crate::error::ConfigError;
use crate::model::StreamTransport;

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
    method: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, StringOrList>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, IgnoredAny>,
}

impl HttpOptions {
    pub(crate) fn convert(self) -> Result<StreamTransport, ConfigError> {
        HttpCamouflageOptions::new(
            self.method.as_deref(),
            self.path.map(StringOrList::into_vec).unwrap_or_default(),
            self.headers
                .into_iter()
                .map(|(name, values)| (name, values.into_vec()))
                .collect(),
        )
        .map(StreamTransport::HttpCamouflage)
        .map_err(ConfigError::Invalid)
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct H2TransportOptions {
    host: Option<StringOrList>,
    path: Option<String>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, IgnoredAny>,
}

impl H2TransportOptions {
    pub(crate) fn convert(self) -> Result<StreamTransport, ConfigError> {
        H2Options::new(
            self.host.map(StringOrList::into_vec).unwrap_or_default(),
            self.path.as_deref(),
        )
        .map(|options| StreamTransport::Http2(Http2Options::H2(options)))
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
    pub(crate) fn convert(self) -> Result<StreamTransport, ConfigError> {
        GrpcOptions::new(self.service_name.as_deref(), self.user_agent.as_deref())
            .map(|options| StreamTransport::Http2(Http2Options::Grpc(options)))
            .map_err(ConfigError::Invalid)
    }
}
