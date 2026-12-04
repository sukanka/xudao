use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("connection rejected")]
    Rejected,
    #[error("failed to connect: {0}")]
    Connect(String),
}

pub type Result<T> = std::result::Result<T, ProxyError>;
