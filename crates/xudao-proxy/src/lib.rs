#![forbid(unsafe_code)]

mod address;
mod dialer;
mod error;
mod http;
pub mod inbound;
pub mod outbound;
pub mod probe;
pub mod relay;
mod shadowsocks;
pub mod sniff;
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
pub use inbound::{ConnectionMeta, ProcessMetadata, Protocols, TrafficHandler, serve};
pub use outbound::{Hysteria2Outbound, Outbound};
pub use target::{Target, TargetHost};
pub use udp::{
    MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UDP_IDLE_TIMEOUT, UdpCounters, UdpFlow, UdpSession,
};
pub use ws::WsOptions;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn AsyncStream>;
