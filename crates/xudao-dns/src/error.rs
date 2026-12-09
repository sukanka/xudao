use thiserror::Error;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error(transparent)]
    Protect(#[from] xudao_common::net::ProtectError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid DNS message: {0}")]
    Invalid(String),
    #[error("DNS upstream error: {0}")]
    Resolve(String),
    #[error("unsupported DNS upstream: {0}")]
    Unsupported(String),
    #[error("DNS listen port must not be zero")]
    ZeroPort,
    #[error("system DNS is not available: no usable nameservers in {0}")]
    SystemUnavailable(String),
    #[error("DNS bootstrap for `{0}` failed: {1}")]
    Bootstrap(String, String),
    #[error("DNS configuration error: {0}")]
    Config(String),
}

impl DnsError {
    /// Stable error code for logs and the control API.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protect(_) => "E_PROTECT",
            Self::Io(_) => "E_DNS_IO",
            Self::Invalid(_) => "E_DNS_INVALID",
            Self::Resolve(_) => "E_DNS_RESOLVE",
            Self::Unsupported(_) => "E_DNS_UNSUPPORTED",
            Self::ZeroPort => "E_DNS_PORT",
            Self::SystemUnavailable(_) => "E_DNS_SYSTEM",
            Self::Bootstrap(_, _) => "E_DNS_BOOTSTRAP",
            Self::Config(_) => "E_DNS_CONFIG",
        }
    }
}
