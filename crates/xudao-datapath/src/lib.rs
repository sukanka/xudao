//! Linux packet-steering backends.
//!
//! The TPROXY backend uses nftables and a transparent socket. It is deliberately
//! kept separate from the proxy engine so the userspace proxy does not depend on
//! root-only kernel features.

pub mod nft;
pub mod tproxy;

use thiserror::Error;

/// Mark used to keep the proxy's own outbound sockets out of the capture rules.
pub const MARK: u32 = 0x1;

#[derive(Debug, Error)]
pub enum DataPathError {
    #[error("failed to run {program} {args}: {source}")]
    Command {
        program: &'static str,
        args: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{program} {args} failed: {stderr}")]
    CommandFailed {
        program: &'static str,
        args: String,
        stderr: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot determine original destination: {0}")]
    OriginalDestination(String),
    #[error("transparent proxy port must not be zero")]
    ZeroPort,
}
