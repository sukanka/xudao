#![forbid(unsafe_code)]

mod address;
mod admission;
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
mod profile_tls;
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
mod tuic;
pub mod udp;
mod vless;
mod vmess;
mod ws;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use admission::{AcceptBackoff, TcpAdmission, TcpAdmissionSnapshot};
pub use dialer::{Dialer, HostResolver, KeepAliveOptions, TcpOptions};
pub use error::{ProxyError, Result};
pub use hysteria2::Hysteria2Tls;
pub use inbound::{
    ConnectionMeta, InboundOptions, InboundType, IngressMetadata, ProcessMetadata, Protocols,
    TrafficHandler, serve, serve_with_options,
};
pub use outbound::{Hysteria2HopConfig, Hysteria2Outbound, Outbound, TuicOutbound};
pub use rsteria2::{UdpSnapshot as Hysteria2UdpSnapshot, UdpStats as Hysteria2UdpStats};
pub use smux::{SmuxPool, SmuxProtocol};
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
pub use xudao_common::inbound::{InboundAccess, InboundAuthenticator};
pub use xudao_common::vless::{ClientFingerprint, VlessTlsProfile, VlessUdpMode};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// A byte stream that can be inspected without consuming bytes.
///
/// Datapaths that terminate a transport connection themselves (for example an
/// Android `VpnService` netstack) hand the proxy a stream that is not a kernel
/// socket but must still support the TLS/HTTP/DNS peeker. The kernel
/// [`tokio::net::TcpStream`] implementation is the compatibility adapter for
/// every existing inbound and transparent-capture path.
pub trait PeekableStream: AsyncRead + AsyncWrite + Unpin + Send {
    /// Copy buffered bytes into `buf` without removing them from the stream.
    fn poll_peek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>>;

    /// Completion signal of a stream that replays one bounded request.
    ///
    /// Such a stream reports end-of-file once its declared request body was
    /// fully delivered. The flag turns true at that synthetic end so a relay
    /// can keep the origin connection open for its response instead of
    /// forwarding the end as a client abort. The default keeps genuine
    /// end-of-file propagation for every other stream.
    fn bounded_completion(&self) -> Option<Arc<AtomicBool>> {
        None
    }

    /// Watch for a confirmed client abort after a bounded request completed.
    ///
    /// A production relay enables this on a bounded request stream so a client
    /// reset releases the pending origin connection instead of waiting for the
    /// origin to respond or close. An orderly half-close and an idle client
    /// keep the previous behavior. The default keeps it for every other
    /// stream.
    fn watch_client_abort(&mut self) {}
}

impl PeekableStream for tokio::net::TcpStream {
    fn poll_peek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        tokio::net::TcpStream::poll_peek(self.get_mut(), cx, &mut ReadBuf::new(buf))
    }
}

/// Object-safe boxed [`PeekableStream`].
pub type BoxedPeekableStream = Box<dyn PeekableStream>;
