use std::io;
use std::sync::Arc;

use thiserror::Error;
use xudao_common::net::{is_tls_handshake_eof, is_transient_connection_error};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error(transparent)]
    Protect(#[from] xudao_common::net::ProtectError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("setting SO_MARK failed: {0}")]
    SocketMark(#[source] Arc<io::Error>),
    #[error("{context}: {source}")]
    Dns {
        context: String,
        #[source]
        source: Arc<dyn std::error::Error + Send + Sync>,
        temporary: bool,
    },
    #[error("{0}: {1}")]
    Tls(String, #[source] Arc<io::Error>),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A known VLESS XUDP peer terminal error frame with static display text.
    #[error("protocol error: XUDP peer reported an error [vless-xudp-closed]")]
    XudpPeerError,
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("connection rejected")]
    Rejected,
    #[error("failed to connect: {0}")]
    Connect(String),
    #[error("timed out: {0}")]
    Timeout(String),
}

impl ProxyError {
    /// Classify only typed DNS and transport failures for provider downloads.
    pub fn is_transient_transport(&self) -> bool {
        match self {
            Self::Io(error) => is_transient_connection_error(error.kind()),
            Self::Tls(_, error) => {
                // A peer can close mid-handshake without sending a TLS alert.
                (is_transient_connection_error(error.kind()) || is_tls_handshake_eof(error))
                    && !error.get_ref().is_some_and(|cause| {
                        cause.is::<rustls::Error>() || cause.is::<shaped_rustls::Error>()
                    })
            }
            Self::Dns { temporary, .. } => *temporary,
            Self::Timeout(_) => true,
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, ProxyError>;
