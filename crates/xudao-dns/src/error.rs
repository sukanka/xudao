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

/// A later fetch can retry a local decision, but it must not authorize an
/// immediate transport retry or an ordinary listener's transient SERVFAIL.
pub(crate) fn transient_upstream_failure(error: &DnsError) -> bool {
    error.is_temporary() && !has_local_decision(error)
}

/// Whether a local decision appears in the bounded resolver error chain.
///
/// [`DnsError::Io`] and the proxy I/O variants keep the wrapped [`io::Error`]
/// as `source()`, so the walk finds a local egress marker through bootstrap and
/// dialer wrappers. `Bootstrap` boxes its source, so `source()` yields that
/// `Box`, whose own `source()` already skips the pending-route variant. A
/// chain deeper than any real wrapper is not trusted to be a transient remote
/// failure.
fn has_local_decision(error: &DnsError) -> bool {
    const MAX_SOURCE_DEPTH: usize = 8;
    let mut next = Some(error as &(dyn std::error::Error + 'static));
    for _ in 0..=MAX_SOURCE_DEPTH {
        let Some(current) = next else {
            return false;
        };
        // A proxy DNS error keeps its source behind `Arc<dyn Error>`, whose
        // own `source()` already skips the wrapped error, so unwrap it here.
        let current = match current.downcast_ref::<Arc<dyn std::error::Error + Send + Sync>>() {
            Some(wrapped) => &**wrapped as &(dyn std::error::Error + 'static),
            None => current,
        };
        let dns = current.downcast_ref::<DnsError>().or_else(|| {
            current
                .downcast_ref::<Box<DnsError>>()
                .map(|error| &**error)
        });
        if matches!(dns, Some(DnsError::StartupRoutePending(_))) {
            return true;
        }
        #[cfg(target_os = "linux")]
        if current
            .downcast_ref::<io::Error>()
            .is_some_and(xudao_common::net::is_local_egress_error)
        {
            return true;
        }
        next = current.source();
    }
    true
}
