use std::io;
use std::sync::Arc;

use thiserror::Error;
use xudao_common::net::is_transient_connection_error;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error(transparent)]
    Protect(#[from] xudao_common::net::ProtectError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("setting SO_MARK failed: {0}")]
    SocketMark(#[source] Arc<io::Error>),
    #[error("invalid DNS message: {0}")]
    Invalid(String),
    #[error("DNS upstream error: {0}")]
    Resolve(String),
    #[error("DNS upstream unavailable: {0}")]
    Unavailable(String),
    #[error("DNS upstream proxy `{0}` is unavailable during provider bootstrap")]
    StartupRoutePending(String),
    #[error("DNS upstream error: {0}: response code Refused")]
    Refused(String),
    #[error("no addresses found for `{0}`")]
    NoAddresses(String),
    #[error("{context}: {source}")]
    Upstream {
        context: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        temporary: bool,
    },
    #[error("unsupported DNS upstream: {0}")]
    Unsupported(String),
    #[error("DNS routing policy: {0}")]
    Policy(&'static str),
    #[error("DNS listen port must not be zero")]
    ZeroPort,
    #[error("system DNS is not available: no usable nameservers in {0}")]
    SystemUnavailable(String),
    #[error("DNS bootstrap for `{0}` failed: {1}")]
    Bootstrap(String, #[source] Box<DnsError>),
    #[error("DNS configuration error: {0}")]
    Config(String),
}

impl DnsError {
    /// Stable error code for logs and the control API.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protect(_) => "E_PROTECT",
            Self::Io(_) | Self::SocketMark(_) => "E_DNS_IO",
            Self::Invalid(_) => "E_DNS_INVALID",
            Self::Resolve(_)
            | Self::Unavailable(_)
            | Self::StartupRoutePending(_)
            | Self::Refused(_)
            | Self::NoAddresses(_)
            | Self::Upstream { .. } => "E_DNS_RESOLVE",
            Self::Unsupported(_) => "E_DNS_UNSUPPORTED",
            Self::Policy(_) => "E_DNS_POLICY",
            Self::ZeroPort => "E_DNS_PORT",
            Self::SystemUnavailable(_) => "E_DNS_SYSTEM",
            Self::Bootstrap(_, _) => "E_DNS_BOOTSTRAP",
            Self::Config(_) => "E_DNS_CONFIG",
        }
    }

    /// Whether a later fetch can retry this DNS or transport failure.
    pub fn is_temporary(&self) -> bool {
        match self {
            Self::Unavailable(_) | Self::StartupRoutePending(_) => true,
            Self::Io(error) => is_transient_connection_error(error.kind()),
            Self::Upstream { temporary, .. } => *temporary,
            Self::Bootstrap(_, source) => source.is_temporary(),
            _ => false,
        }
    }

    pub(crate) fn is_socket_policy_error(&self) -> bool {
        matches!(self, Self::Protect(_) | Self::SocketMark(_))
    }
}
