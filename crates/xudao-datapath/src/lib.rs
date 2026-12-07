//! Linux packet-steering backends.
//!
//! The TPROXY backend uses nftables and transparent sockets for TCP. The TUN
//! backend captures UDP into a userspace relay so the original destination can
//! be recovered from the IP header and replies can preserve the server source
//! address. Both are deliberately kept separate from the proxy engine so the
//! userspace proxy does not depend on root-only kernel features.

pub mod nft;
pub mod tproxy;
pub mod tun;

use thiserror::Error;

/// Mark used to keep the proxy's own outbound sockets out of the capture rules.
pub const MARK: u32 = 0x1;
/// Mark used to policy-route captured UDP datagrams into the TUN device.
pub const UDP_MARK: u32 = 0x2;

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
    #[error("invalid TUN device name `{0}`")]
    InvalidTunName(String),
    #[error("no free transparent TCP port starting at {0}")]
    NoPort(u16),
    #[error("TUN device error: {0}")]
    Tun(String),
}
