use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::time::timeout;
use xudao_common::net::{OutboundSockets, SocketPath};

use crate::error::{ProxyError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolves hostnames for outbound connections.
///
/// Proxy server names must use the proxy-server resolver so they cannot be
/// resolved through a proxy that is itself being dialed. Direct targets use the
/// normal resolver policy.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Opt in only when both lookup methods protect every network socket they create.
    fn supports_socket_protection(&self) -> bool {
        false
    }

    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>>;
    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>>;
}

#[derive(Clone, Copy)]
enum ResolveKind {
    ProxyServer,
    Direct,
}

/// Outbound dialing context: socket mark plus an optional host resolver.
///
/// The operating system resolver is available when socket protection is optional.
#[derive(Clone, Default)]
pub struct Dialer {
    mark: Option<u32>,
    resolver: Option<Arc<dyn HostResolver>>,
    sockets: OutboundSockets,
}

impl Dialer {
    pub fn new(mark: Option<u32>, resolver: Option<Arc<dyn HostResolver>>) -> Self {
        Self {
            mark,
            resolver,
            sockets: OutboundSockets::default(),
        }
    }

    /// Apply the embedder's socket policy to every connection and lookup.
    pub fn with_socket_policy(mut self, sockets: OutboundSockets) -> Self {
        self.sockets = sockets;
        self
    }

    pub fn mark(&self) -> Option<u32> {
        self.mark
    }

    pub(crate) fn permits(&self, path: SocketPath) -> bool {
        self.sockets.permits(path)
    }

    pub(crate) fn shares_context(&self, other: &Self) -> bool {
        self.mark == other.mark
            && self.sockets.shares_policy(&other.sockets)
            && match (&self.resolver, &other.resolver) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }

    /// Connect to a proxy server address. Hostnames are resolved through
    /// [`HostResolver::resolve_proxy_server`].
    pub async fn connect_proxy_server(&self, host: &str, port: u16) -> Result<TcpStream> {
        self.connect_host(host, port, ResolveKind::ProxyServer)
            .await
    }

    /// Connect to a direct target. Hostnames are resolved through
    /// [`HostResolver::resolve_direct`].
    pub async fn connect_direct(&self, host: &str, port: u16) -> Result<TcpStream> {
        self.connect_host(host, port, ResolveKind::Direct).await
    }

    /// Connect to an already resolved socket address.
    pub async fn connect_addr(&self, address: SocketAddr) -> Result<TcpStream> {
        connect_addr(address, self.mark, &self.sockets).await
    }

    /// Resolve a DIRECT target to socket addresses, preserving address order.
    pub async fn resolve_direct_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_addresses(host, port, ResolveKind::Direct)
            .await
    }

    /// Resolve a proxy server to socket addresses, preserving address order.
    pub async fn resolve_proxy_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_addresses(host, port, ResolveKind::ProxyServer)
            .await
    }

    /// Bind a connected UDP socket for a DIRECT target, trying resolved
    /// addresses in order.
    pub async fn connect_udp_direct(&self, host: &str, port: u16) -> Result<UdpSocket> {
        self.connect_udp_host(host, port, ResolveKind::Direct).await
    }

    /// Bind a connected UDP socket for a proxy server. Hostnames use the
    /// proxy-server resolver.
    pub async fn connect_udp_proxy_server(&self, host: &str, port: u16) -> Result<UdpSocket> {
        self.connect_udp_host(host, port, ResolveKind::ProxyServer)
            .await
    }

    /// Bind a connected UDP socket for an already resolved remote address.
    pub async fn connect_udp_addr(&self, remote: SocketAddr) -> Result<UdpSocket> {
        bind_udp(remote, self.mark, true, &self.sockets).await
    }

    /// Bind an unconnected UDP socket matching the address family of `remote`.
    /// The outbound mark is applied before use.
    pub async fn bind_udp(&self, remote: SocketAddr) -> Result<UdpSocket> {
        bind_udp(remote, self.mark, false, &self.sockets).await
    }

    async fn connect_udp_host(
        &self,
        host: &str,
        port: u16,
        kind: ResolveKind,
    ) -> Result<UdpSocket> {
        let addresses = self.resolve_addresses(host, port, kind).await?;
        if addresses.is_empty() {
            return Err(ProxyError::Connect(format!(
                "{host}:{port}: no addresses returned"
            )));
        }

        let mut last_error = None;
        for address in addresses {
            match self.connect_udp_addr(address).await {
                Ok(socket) => return Ok(socket),
                Err(ProxyError::Io(error)) => last_error = Some(error.to_string()),
                Err(ProxyError::Connect(error)) => last_error = Some(error),
                Err(error) => return Err(error),
            }
        }

        Err(ProxyError::Connect(match last_error {
            Some(error) => format!("{host}:{port}: {error}"),
            None => format!("{host}:{port}: no UDP socket could be bound"),
        }))
    }

    async fn resolve_addresses(
        &self,
        host: &str,
        port: u16,
        kind: ResolveKind,
    ) -> Result<Vec<SocketAddr>> {
        if port == 0 {
            return Err(ProxyError::Protocol(
                "outbound port must not be zero".to_string(),
            ));
        }
        let host = normalize_host(host);
        if host.is_empty() {
            return Err(ProxyError::Protocol(
                "outbound host must not be empty".to_string(),
            ));
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }

        let addresses = self.resolve(&host, port, kind).await?;
        Ok(addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect())
    }

    async fn connect_host(&self, host: &str, port: u16, kind: ResolveKind) -> Result<TcpStream> {
        if port == 0 {
            return Err(ProxyError::Protocol(
                "outbound port must not be zero".to_string(),
            ));
        }
        let host = normalize_host(host);
        if host.is_empty() {
            return Err(ProxyError::Protocol(
                "outbound host must not be empty".to_string(),
            ));
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.connect_addr(SocketAddr::new(address, port)).await;
        }

        let addresses = self.resolve(&host, port, kind).await?;
        if addresses.is_empty() {
            return Err(ProxyError::Connect(format!(
                "{host}:{port}: no addresses returned"
            )));
        }

        let mut last_error = None;
        for address in addresses {
            match self.connect_addr(SocketAddr::new(address, port)).await {
                Ok(stream) => return Ok(stream),
                Err(ProxyError::Io(error)) => {
                    last_error = Some(error.to_string());
                }
                Err(ProxyError::Connect(error)) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }

        Err(ProxyError::Connect(match last_error {
            Some(error) => format!("{host}:{port}: {error}"),
            None => format!("{host}:{port}: no connection succeeded"),
        }))
    }

    async fn resolve(&self, host: &str, port: u16, kind: ResolveKind) -> Result<Vec<IpAddr>> {
        match &self.resolver {
            Some(resolver) => {
                self.sockets
                    .check_delegate(|| resolver.supports_socket_protection())?;
                let resolve = async {
                    match kind {
                        ResolveKind::ProxyServer => resolver.resolve_proxy_server(host).await,
                        ResolveKind::Direct => resolver.resolve_direct(host).await,
                    }
                };
                timeout(RESOLVE_TIMEOUT, resolve)
                    .await
                    .map_err(|_| ProxyError::Connect(format!("timed out resolving `{host}`")))?
            }
            None if !self.permits(SocketPath::SystemLookup) => Err(ProxyError::Unsupported(
                "system hostname lookup cannot protect its sockets".into(),
            )),
            None => {
                let lookup = lookup_host((host, port));
                let addresses = timeout(RESOLVE_TIMEOUT, lookup)
                    .await
                    .map_err(|_| ProxyError::Connect(format!("timed out resolving `{host}`")))?
                    .map_err(|error| ProxyError::Connect(format!("{host}:{port}: {error}")))?;
                Ok(addresses.map(|address| address.ip()).collect())
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    host.trim_end_matches('.').to_string()
}

async fn connect_addr(
    address: SocketAddr,
    mark: Option<u32>,
    sockets: &OutboundSockets,
) -> Result<TcpStream> {
    let future = async {
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        sockets.protect(&socket, mark)?;
        tracing::debug!(%address, ?mark, "connecting outbound socket");
        socket.set_nonblocking(true)?;
        if let Some(mark) = mark {
            socket.set_mark(mark)?;
        }
        match socket.connect(&address.into()) {
            Ok(()) => {}
            Err(error)
                if error.raw_os_error() == Some(libc::EINPROGRESS)
                    || error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(ProxyError::Io(error)),
        }
        let stream = TcpStream::from_std(socket.into())?;
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(ProxyError::Io(error));
        }
        stream.set_nodelay(true)?;
        Ok(stream)
    };

    match timeout(CONNECT_TIMEOUT, future).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ProxyError::Connect(format!(
            "{address}: connection timed out"
        ))),
    }
}

async fn bind_udp(
    remote: SocketAddr,
    mark: Option<u32>,
    connect: bool,
    sockets: &OutboundSockets,
) -> Result<UdpSocket> {
    let future = async {
        let socket = Socket::new(
            Domain::for_address(remote),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sockets.protect(&socket, mark)?;
        tracing::debug!(%remote, ?mark, connect, "binding outbound UDP socket");
        socket.set_nonblocking(true)?;
        if let Some(mark) = mark {
            socket.set_mark(mark)?;
        }
        let local = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        socket.bind(&local.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        if connect {
            socket.connect(remote).await?;
        }
        Ok(socket)
    };

    match timeout(CONNECT_TIMEOUT, future).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ProxyError::Connect(format!("{remote}: UDP bind timed out"))),
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod protection_tests;
