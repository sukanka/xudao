use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::task::JoinSet;
use tokio::time::timeout;
use xudao_common::net::{IpFamily, OutboundSockets, SocketPath};

use crate::Hysteria2UdpStats;
use crate::error::{ProxyError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_ATTEMPT_BUDGET_MIN: Duration = Duration::from_secs(1);
const PROXY_ATTEMPT_BUDGET_MAX: Duration = Duration::from_secs(2);

/// Resolves hostnames for outbound connections.
///
/// Proxy server names must use the proxy-server resolver so they cannot be
/// resolved through a proxy that is itself being dialed. Direct targets use the
/// normal resolver policy.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Opt in only when all lookups protect every network socket they create.
    fn supports_socket_protection(&self) -> bool {
        false
    }

    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>>;
    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>>;

    /// Resolve a destination for a proxy protocol that needs its numeric address.
    async fn resolve_proxy_target(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_direct(host).await
    }

    /// Resolvers with independent A and AAAA lookups can start either family immediately.
    async fn resolve_direct_family(&self, host: &str, family: IpFamily) -> Result<Vec<IpAddr>> {
        let mut addresses = self.resolve_direct(host).await?;
        addresses.retain(|address| family.matches(*address));
        Ok(addresses)
    }
}

#[derive(Clone, Copy)]
enum ResolveKind {
    ProxyServer,
    ProxyTarget,
    Direct,
    DirectFamily(IpFamily),
}

impl ResolveKind {
    /// Ordinary proxy-server and direct dials share the sequential address
    /// budget. Proxy targets use one address, and family downloads keep their
    /// provider-specific policy.
    fn shares_sequential_budget(self) -> bool {
        matches!(self, Self::ProxyServer | Self::Direct)
    }
}

/// Optional TCP keep-alive tuning for outbound sockets.
///
/// Unset values leave the operating-system default in place. Wrapping the
/// settings in an `Option` on [`TcpOptions`] lets a dialer opt out of
/// keep-alive entirely, which mirrors mihomo on Android.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAliveOptions {
    idle: Option<Duration>,
    interval: Option<Duration>,
}

impl KeepAliveOptions {
    pub const fn new(idle: Option<Duration>, interval: Option<Duration>) -> Self {
        Self { idle, interval }
    }
}

/// Connection policy applied when creating outbound TCP sockets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    /// Try every resolved address concurrently and keep the first success.
    concurrent: bool,
    /// `None` leaves `SO_KEEPALIVE` disabled for new sockets.
    keep_alive: Option<KeepAliveOptions>,
}

impl TcpOptions {
    pub const fn new(concurrent: bool, keep_alive: Option<KeepAliveOptions>) -> Self {
        Self {
            concurrent,
            keep_alive,
        }
    }
}

/// Outbound dialing context: socket mark plus an optional host resolver.
///
/// The operating system resolver is available when socket protection is optional.
#[derive(Clone, Default)]
pub struct Dialer {
    mark: Option<u32>,
    resolver: Option<Arc<dyn HostResolver>>,
    sockets: OutboundSockets,
    tcp: TcpOptions,
    hysteria2_udp_stats: Option<Arc<Hysteria2UdpStats>>,
    #[cfg(target_os = "linux")]
    isolated_proxy: bool,
}

impl Dialer {
    pub fn new(mark: Option<u32>, resolver: Option<Arc<dyn HostResolver>>) -> Self {
        Self {
            mark,
            resolver,
            ..Self::default()
        }
    }

    /// Apply the embedder's socket policy to every connection and lookup.
    pub fn with_socket_policy(mut self, sockets: OutboundSockets) -> Self {
        self.sockets = sockets;
        self
    }

    /// Apply the configured TCP concurrency and keep-alive policy.
    pub fn with_tcp_options(mut self, tcp: TcpOptions) -> Self {
        self.tcp = tcp;
        self
    }

    /// Share UDP diagnostics across Hysteria2 sessions opened by this dialer and its clones.
    pub fn with_hysteria2_udp_stats(mut self, stats: Arc<Hysteria2UdpStats>) -> Self {
        self.hysteria2_udp_stats = Some(stats);
        self
    }

    pub(crate) fn hysteria2_udp_stats(&self) -> Option<Arc<Hysteria2UdpStats>> {
        self.hysteria2_udp_stats.clone()
    }

    /// Enable the isolated proxy policy for `exec` across outbound transports.
    #[cfg(target_os = "linux")]
    pub fn with_isolated_proxy(mut self) -> Self {
        self.isolated_proxy = true;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn isolated_proxy(&self) -> bool {
        self.isolated_proxy
    }

    pub fn mark(&self) -> Option<u32> {
        self.mark
    }

    pub(crate) fn requires_protection(&self) -> bool {
        self.sockets.requires_protection()
    }

    pub(crate) fn permits(&self, path: SocketPath) -> bool {
        self.sockets.permits(path)
    }

    pub(crate) fn shares_context(&self, other: &Self) -> bool {
        #[cfg(target_os = "linux")]
        if self.isolated_proxy() != other.isolated_proxy() {
            return false;
        }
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

    pub(crate) async fn connect_direct_family(
        &self,
        host: &str,
        port: u16,
        family: IpFamily,
    ) -> Result<Option<TcpStream>> {
        self.connect_host_if_resolved(host, port, ResolveKind::DirectFamily(family))
            .await
    }

    /// Connect to an already resolved socket address.
    pub async fn connect_addr(&self, address: SocketAddr) -> Result<TcpStream> {
        connect_addr_until(address, self.mark, &self.sockets, self.tcp, CONNECT_TIMEOUT).await
    }

    /// Resolve a DIRECT target to socket addresses, preserving address order.
    pub async fn resolve_direct_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_addresses(host, port, ResolveKind::Direct)
            .await
    }

    pub(crate) async fn resolve_proxy_target(&self, host: &str, port: u16) -> Result<SocketAddr> {
        self.resolve_addresses(host, port, ResolveKind::ProxyTarget)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ProxyError::Connect(format!("{host}:{port}: no target addresses returned"))
            })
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
                Err(error @ (ProxyError::Io(_) | ProxyError::Timeout(_))) => {
                    remember_dial_error(&mut last_error, error);
                }
                Err(error) => return Err(error),
            }
        }

        Err(last_error.unwrap_or_else(|| {
            ProxyError::Connect(format!("{host}:{port}: no UDP socket could be bound"))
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
        self.connect_host_if_resolved(host, port, kind)
            .await?
            .ok_or_else(|| ProxyError::Connect(format!("{host}:{port}: no addresses returned")))
    }

    async fn connect_host_if_resolved(
        &self,
        host: &str,
        port: u16,
        kind: ResolveKind,
    ) -> Result<Option<TcpStream>> {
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
            if matches!(kind, ResolveKind::DirectFamily(family) if !family.matches(address)) {
                return Ok(None);
            }
            return self
                .connect_addr(SocketAddr::new(address, port))
                .await
                .map(Some);
        }

        let shares_budget = kind.shares_sequential_budget();
        let direct_recovery = matches!(kind, ResolveKind::Direct);
        let mut addresses = self.resolve(&host, port, kind).await?;
        if shares_budget && !self.tcp.concurrent {
            dedupe_addresses(&mut addresses);
        }
        if addresses.is_empty() {
            return Ok(None);
        }

        let result = if addresses.len() == 1 {
            self.connect_addr(SocketAddr::new(addresses[0], port)).await
        } else {
            let deadline = Instant::now() + CONNECT_TIMEOUT;
            if self.tcp.concurrent {
                dial_parallel(
                    &addresses,
                    port,
                    self.mark,
                    &self.sockets,
                    self.tcp,
                    deadline,
                )
                .await
            } else {
                dial_dual_stack(
                    &addresses,
                    port,
                    self.mark,
                    &self.sockets,
                    self.tcp,
                    deadline,
                    SequentialPolicy {
                        fair_budget: shares_budget,
                        direct_recovery,
                    },
                )
                .await
            }
        };
        result.map(Some)
    }

    async fn resolve(&self, host: &str, port: u16, kind: ResolveKind) -> Result<Vec<IpAddr>> {
        let resolution_timeout = |source| ProxyError::Dns {
            context: format!("resolving `{host}`"),
            source: Arc::new(source),
            temporary: true,
        };
        match &self.resolver {
            Some(resolver) => {
                self.sockets
                    .check_delegate(|| resolver.supports_socket_protection())?;
                let resolve = async {
                    match kind {
                        ResolveKind::ProxyServer => resolver.resolve_proxy_server(host).await,
                        ResolveKind::ProxyTarget => resolver.resolve_proxy_target(host).await,
                        ResolveKind::Direct => resolver.resolve_direct(host).await,
                        ResolveKind::DirectFamily(family) => {
                            resolver.resolve_direct_family(host, family).await
                        }
                    }
                };
                timeout(RESOLVE_TIMEOUT, resolve)
                    .await
                    .map_err(resolution_timeout)?
            }
            None if !self.permits(SocketPath::SystemLookup) => Err(ProxyError::Unsupported(
                "system hostname lookup cannot protect its sockets".into(),
            )),
            None => {
                let lookup = lookup_host((host, port));
                let addresses = timeout(RESOLVE_TIMEOUT, lookup)
                    .await
                    .map_err(resolution_timeout)??;
                let addresses = addresses.map(|address| address.ip());
                Ok(match kind {
                    ResolveKind::DirectFamily(family) => {
                        addresses.filter(|ip| family.matches(*ip)).collect()
                    }
                    _ => addresses.collect(),
                })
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

/// Result of one connection attempt.
enum Attempt {
    Connected(TcpStream),
    /// Our own per-address slice expired before the attempt finished.
    SliceExpired,
    /// The target actively refused the TCP connection.
    Refused(io::Error),
    /// Any other failure, including setup, policy, or OS-level errors.
    Failed(ProxyError),
}

/// Only a TCP connect or its asynchronous check can report a real refusal.
fn is_tcp_refusal(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::ConnectionRefused
}

async fn connect_addr_until(
    address: SocketAddr,
    mark: Option<u32>,
    sockets: &OutboundSockets,
    tcp: TcpOptions,
    limit: Duration,
) -> Result<TcpStream> {
    match connect_addr_outcome(address, mark, sockets, tcp, limit).await {
        Attempt::Connected(stream) => Ok(stream),
        Attempt::SliceExpired => Err(connect_timed_out(address)),
        Attempt::Refused(error) => Err(ProxyError::Io(error)),
        Attempt::Failed(error) => Err(error),
    }
}

async fn connect_addr_outcome(
    address: SocketAddr,
    mark: Option<u32>,
    sockets: &OutboundSockets,
    tcp: TcpOptions,
    limit: Duration,
) -> Attempt {
    // Skip attempts with no budget before opening a socket. Report the slice
    // expiry explicitly so callers can tell it apart from socket errors.
    if limit.is_zero() {
        return Attempt::SliceExpired;
    }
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
            socket
                .set_mark(mark)
                .map_err(|error| ProxyError::SocketMark(Arc::new(error)))?;
        }
        #[cfg(target_os = "linux")]
        sockets.bind_egress(&socket, address)?;
        apply_tcp_options(&socket, tcp)?;
        match socket.connect(&address.into()) {
            Ok(()) => {}
            Err(error)
                if error.raw_os_error() == Some(libc::EINPROGRESS)
                    || error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) if is_tcp_refusal(&error) => return Ok(Attempt::Refused(error)),
            Err(error) => return Err(ProxyError::Io(error)),
        }
        let stream = TcpStream::from_std(socket.into())?;
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            if is_tcp_refusal(&error) {
                return Ok(Attempt::Refused(error));
            }
            return Err(ProxyError::Io(error));
        }
        Ok(Attempt::Connected(stream))
    };

    match timeout(limit, future).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) => Attempt::Failed(error),
        Err(_) => Attempt::SliceExpired,
    }
}

fn connect_timed_out(address: SocketAddr) -> ProxyError {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{address}: connection timed out"),
    )
    .into()
}

/// Apply disabled Nagle and the configured TCP keep-alive settings.
///
/// Keep-alive is enabled with operating-system defaults when the policy carries
/// no idle or interval values, matching mihomo's default keep-alive behavior.
fn apply_tcp_options(socket: &Socket, tcp: TcpOptions) -> std::io::Result<()> {
    socket.set_tcp_nodelay(true)?;
    if let Some(keep_alive) = tcp.keep_alive {
        let mut params = TcpKeepalive::new();
        let mut configured = false;
        if let Some(idle) = keep_alive.idle {
            params = params.with_time(idle);
            configured = true;
        }
        if let Some(interval) = keep_alive.interval {
            params = params.with_interval(interval);
            configured = true;
        }
        if configured {
            socket.set_tcp_keepalive(&params)?;
        } else {
            socket.set_keepalive(true)?;
        }
    }
    Ok(())
}

/// Keep the most useful failure: non-transient, then genuine transient, then
/// a locally marked transient egress failure. The last value wins within a tier.
fn remember_dial_error(last: &mut Option<ProxyError>, error: ProxyError) {
    if last
        .as_ref()
        .is_none_or(|last| dial_error_priority(last) >= dial_error_priority(&error))
    {
        *last = Some(error);
    }
}

fn dial_error_priority(error: &ProxyError) -> u8 {
    if !error.is_transient_transport() {
        return 0;
    }
    #[cfg(target_os = "linux")]
    if matches!(error, ProxyError::Io(io) if xudao_common::net::is_local_egress_error(io)) {
        return 2;
    }
    1
}

/// Drop repeated addresses while preserving resolver order.
fn dedupe_addresses(addresses: &mut Vec<IpAddr>) {
    if addresses.len() <= 2 {
        addresses.dedup();
        return;
    }
    let mut seen = HashSet::with_capacity(addresses.len());
    addresses.retain(|address| seen.insert(*address));
}

/// Give each nonfinal candidate a fair share of the shared deadline so one
/// stalled address cannot starve the rest of its family.
fn sequential_attempt_budget(remaining: Duration, candidates: usize) -> Duration {
    if candidates <= 1 {
        return remaining;
    }
    let candidates = u32::try_from(candidates).unwrap_or(u32::MAX);
    (remaining / candidates)
        .clamp(PROXY_ATTEMPT_BUDGET_MIN, PROXY_ATTEMPT_BUDGET_MAX)
        .min(remaining)
}

/// Per-address budget policy for a sequential dial.
#[derive(Clone, Copy)]
struct SequentialPolicy {
    /// Split the remaining deadline across candidates instead of spending it
    /// all on the first address.
    fair_budget: bool,
    /// Allow one final attempt to a slow first ordinary-DIRECT address.
    direct_recovery: bool,
}

async fn dial_sequential(
    addresses: &[IpAddr],
    port: u16,
    mark: Option<u32>,
    sockets: &OutboundSockets,
    tcp: TcpOptions,
    deadline: Instant,
    policy: SequentialPolicy,
) -> Result<TcpStream> {
    let mut last_error = None;
    // Set only when the first non-final address is cut off by our own slice.
    // Any later attempt that is not a TCP refusal clears the candidate.
    let mut recovery = None;
    for (index, address) in addresses.iter().enumerate() {
        let target = SocketAddr::new(*address, port);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            recovery = None;
            remember_dial_error(&mut last_error, connect_timed_out(target));
            break;
        }
        let limit = if policy.fair_budget {
            sequential_attempt_budget(remaining, addresses.len() - index)
        } else {
            remaining
        };
        match connect_addr_outcome(target, mark, sockets, tcp, limit).await {
            Attempt::Connected(stream) => return Ok(stream),
            Attempt::SliceExpired => {
                if index == 0 && policy.direct_recovery && addresses.len() > 1 {
                    recovery = Some((target, limit));
                } else {
                    recovery = None;
                }
                remember_dial_error(&mut last_error, connect_timed_out(target));
            }
            Attempt::Refused(error) => {
                remember_dial_error(&mut last_error, ProxyError::Io(error));
            }
            Attempt::Failed(error) => {
                recovery = None;
                match error {
                    ProxyError::Io(_) => remember_dial_error(&mut last_error, error),
                    other => return Err(other),
                }
            }
        }
    }

    if let Some((target, slice)) = recovery {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining > slice {
            return connect_addr_until(target, mark, sockets, tcp, remaining).await;
        }
    }

    Err(last_error.unwrap_or_else(|| {
        ProxyError::Connect("no connection attempt had time remaining".to_string())
    }))
}

async fn dial_parallel(
    addresses: &[IpAddr],
    port: u16,
    mark: Option<u32>,
    sockets: &OutboundSockets,
    tcp: TcpOptions,
    deadline: Instant,
) -> Result<TcpStream> {
    let mut tasks = JoinSet::new();
    for address in addresses {
        let address = *address;
        let sockets = OutboundSockets::clone(sockets);
        tasks.spawn(async move {
            let target = SocketAddr::new(address, port);
            let remaining = deadline.saturating_duration_since(Instant::now());
            connect_addr_until(target, mark, &sockets, tcp, remaining).await
        });
    }
    collect_first(tasks).await
}

async fn dial_dual_stack(
    addresses: &[IpAddr],
    port: u16,
    mark: Option<u32>,
    sockets: &OutboundSockets,
    tcp: TcpOptions,
    deadline: Instant,
    policy: SequentialPolicy,
) -> Result<TcpStream> {
    let (ipv4, ipv6): (Vec<IpAddr>, Vec<IpAddr>) = addresses
        .iter()
        .copied()
        .partition(|address| address.is_ipv4());
    match (ipv4.is_empty(), ipv6.is_empty()) {
        (true, true) => Err(ProxyError::Connect("no addresses returned".to_string())),
        (false, true) => dial_sequential(&ipv4, port, mark, sockets, tcp, deadline, policy).await,
        (true, false) => dial_sequential(&ipv6, port, mark, sockets, tcp, deadline, policy).await,
        // With no per-outbound address-family preference, mihomo races the two
        // family groups and keeps the first success, dialing sequentially
        // inside each family. The race is never eligible for DIRECT recovery.
        (false, false) => {
            let mut tasks = JoinSet::new();
            for family in [ipv4, ipv6] {
                let sockets = OutboundSockets::clone(sockets);
                let policy = SequentialPolicy {
                    fair_budget: policy.fair_budget,
                    direct_recovery: false,
                };
                tasks.spawn(async move {
                    dial_sequential(&family, port, mark, &sockets, tcp, deadline, policy).await
                });
            }
            collect_first(tasks).await
        }
    }
}

async fn collect_first(mut tasks: JoinSet<Result<TcpStream>>) -> Result<TcpStream> {
    let mut last_error = None;
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(stream)) => {
                tasks.abort_all();
                return Ok(stream);
            }
            Ok(Err(
                error @ (ProxyError::Protect(_)
                | ProxyError::SocketMark(_)
                | ProxyError::Unsupported(_)),
            )) => {
                return Err(error);
            }
            Ok(Err(error)) => remember_dial_error(&mut last_error, error),
            Err(error) => {
                remember_dial_error(&mut last_error, ProxyError::Connect(error.to_string()))
            }
        }
    }
    Err(last_error.unwrap_or_else(|| ProxyError::Connect("no connection attempts".into())))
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
            socket
                .set_mark(mark)
                .map_err(|error| ProxyError::SocketMark(Arc::new(error)))?;
        }
        #[cfg(target_os = "linux")]
        sockets.bind_egress(&socket, remote)?;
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
        Err(_) => Err(ProxyError::Timeout(format!("binding UDP for {remote}"))),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn socks5_isolation_separates_dialer_contexts() {
    let ordinary = Dialer::new(None, None).with_tcp_options(TcpOptions::new(true, None));
    let isolated = ordinary.clone().with_isolated_proxy();
    assert!(!Dialer::default().isolated_proxy());
    assert!(!ordinary.isolated_proxy());
    assert!(isolated.isolated_proxy());
    assert!(!isolated.shares_context(&ordinary));
    assert!(isolated.shares_context(&isolated.clone()));
    assert!(
        isolated
            .with_tcp_options(TcpOptions::default())
            .isolated_proxy()
    );
}

#[cfg(all(test, not(target_os = "android")))]
mod dialing_tests;
#[cfg(all(test, not(target_os = "android")))]
mod protection_tests;
