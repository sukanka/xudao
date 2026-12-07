use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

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
/// Without a resolver the dialer falls back to the operating system resolver,
/// which keeps standalone protocol tests working.
#[derive(Clone, Default)]
pub struct Dialer {
    mark: Option<u32>,
    resolver: Option<Arc<dyn HostResolver>>,
}

impl Dialer {
    pub fn new(mark: Option<u32>, resolver: Option<Arc<dyn HostResolver>>) -> Self {
        Self { mark, resolver }
    }

    pub fn mark(&self) -> Option<u32> {
        self.mark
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
        connect_addr(address, self.mark).await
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

async fn connect_addr(address: SocketAddr, mark: Option<u32>) -> Result<TcpStream> {
    tracing::debug!(%address, ?mark, "connecting outbound socket");
    let future = async {
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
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
