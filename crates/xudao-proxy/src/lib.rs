#![forbid(unsafe_code)]

mod address;
mod dialer;
mod error;
mod http;
mod http2;
mod http_camouflage;
pub mod http_download;
mod hysteria2;
pub mod inbound;
pub mod outbound;
pub mod probe;
pub mod relay;
mod shadowsocks;
mod smux;
pub mod sniff;
mod socks5_udp;
#[cfg(feature = "ssh")]
mod ssh;
mod target;
mod tls;
mod transport;
mod trojan;
pub mod udp;
mod vless;
mod vmess;
mod ws;

use tokio::io::{AsyncRead, AsyncWrite};

pub use dialer::{Dialer, HostResolver};
pub use error::{ProxyError, Result};
pub use inbound::{
    ConnectionMeta, InboundOptions, ProcessMetadata, Protocols, TrafficHandler, serve,
    serve_with_options,
};
pub use outbound::{Hysteria2HopConfig, Hysteria2Outbound, Outbound};
pub use smux::SmuxPool;
pub use socks5_udp::MAX_UDP_FLOWS_PER_ASSOCIATION;
#[cfg(feature = "ssh")]
pub use ssh::SshOutbound;
pub use target::{Target, TargetHost};
pub use transport::StreamTransport;
pub use udp::{
    MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UDP_IDLE_TIMEOUT, UdpCounters, UdpFlow, UdpSession,
};
pub use ws::WsOptions;
pub use xudao_common::http_transport::{
    GrpcOptions, H2Options, Http2Options, HttpCamouflageOptions,
};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn AsyncStream>;
