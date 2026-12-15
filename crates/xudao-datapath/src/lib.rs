//! Linux packet-steering backends.
//!
//! The TPROXY backend uses nftables and transparent sockets for TCP. UDP uses
//! a TUN or, with eBPF, transparent sockets. Both feed the same bounded relay
//! and preserve the original server address and port on replies.

#[cfg(target_os = "linux")]
pub mod isolation;
#[cfg(target_os = "linux")]
pub mod nft;
pub mod process;
#[cfg(target_os = "linux")]
pub mod route_events;
#[cfg(target_os = "linux")]
pub mod tproxy;
#[cfg(target_os = "linux")]
pub mod tun;

#[cfg(all(feature = "ebpf", target_os = "linux"))]
pub mod ebpf;

#[cfg(test)]
#[path = "build_support.rs"]
mod build_support;

use thiserror::Error;

/// TPROXY delivery mark. Packets captured by the prerouting rule carry this
/// mark and policy table 2023 routes marked traffic to loopback so the
/// transparent socket can accept it.
pub const MARK: u32 = 0x1;
/// Mark used to policy-route captured UDP datagrams into the TUN device.
pub const UDP_MARK: u32 = 0x2;
/// Mark applied to proxy-originated outbound sockets. It only bypasses the
/// capture rules; it must not have a policy-routing rule, so marked sockets
/// keep using the main routing table and reach the real network.
pub const OUTBOUND_MARK: u32 = 0x4;
/// Mark requested by the eBPF fast path for a DIRECT flow. It only gates the
/// unreachable nft `direct` chain; it must not overlap [`MARK`], [`UDP_MARK`],
/// or [`OUTBOUND_MARK`] and must not have a policy-routing rule, so marked
/// packets keep using the normal routing table.
pub const DIRECT_MARK: u32 = 0x8;

#[derive(Debug, Error)]
pub enum DataPathError {
    #[error("nftables ownership conflict: {0}")]
    NftOwnership(String),
    #[error("{0}")]
    NftCapture(&'static str),
    #[error("{0}")]
    RouteCapture(String),
    #[error("IPv6 UDP policy routing conflict: {0}")]
    Ipv6UdpRoutingConflict(String),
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
    #[error("TCP DNS hijack requires a reachable bound DNS TCP listener")]
    DnsTcpListener,
    #[error("cannot connect to DNS TCP listener {target}: {source}")]
    DnsTcpConnect {
        target: std::net::SocketAddr,
        #[source]
        source: xudao_proxy::ProxyError,
    },
    #[error("E_TCP_HANDLER: TCP handler failed: {0}")]
    TcpHandler(#[source] xudao_proxy::ProxyError),
    #[error("transparent proxy port must not be zero")]
    ZeroPort,
    #[error("invalid TUN device name `{0}`")]
    InvalidTunName(String),
    #[error("no free transparent TCP port starting at {0}")]
    NoPort(u16),
    #[error("TUN device error: {0}")]
    Tun(String),
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[error("E_TCP_SOCKET_CAPTURE: transparent TCP socket capture unavailable: {0}")]
    TcpSocketCapture(#[source] std::io::Error),
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[error("E_TCP_SOCKET_LINK: eBPF TCP socket assignment unavailable: {0}")]
    TcpSocketLink(#[source] ebpf::EbpfError),
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[error("E_UDP_SOCKET_CAPTURE: transparent socket capture unavailable: {0}")]
    UdpSocketCapture(#[source] std::io::Error),
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    #[error("E_UDP_SOCKET_LINK: eBPF UDP socket assignment unavailable: {0}")]
    UdpSocketLink(#[source] ebpf::EbpfError),
}

#[cfg(target_os = "linux")]
impl DataPathError {
    /// A policy rejection is expected traffic, not a datapath fault. Listeners
    /// use this to avoid reporting it as a connection error.
    pub(crate) fn is_policy_rejection(&self) -> bool {
        matches!(self, Self::TcpHandler(xudao_proxy::ProxyError::Rejected))
    }
}
