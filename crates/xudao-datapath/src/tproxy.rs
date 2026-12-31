use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use rustix::process::{Resource, getrlimit};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use xudao_proxy::{
    AcceptBackoff, ConnectionMeta, Dialer, InboundType, Target, TargetHost, TrafficHandler,
};

use crate::DataPathError;
use crate::nft;

#[cfg(any(feature = "ebpf", test))]
pub(crate) mod socket;
mod syn;

/// Maximum concurrent TCP sessions allowed by the process's soft `RLIMIT_NOFILE`.
/// Reserve three quarters of the descriptors for outbounds and other services.
pub fn tcp_descriptor_limit() -> usize {
    tcp_limit_from_nofile(getrlimit(Resource::Nofile).current)
}

fn tcp_limit_from_nofile(soft: Option<u64>) -> usize {
    // rustix reports RLIM_INFINITY as None. Keep even that limit safe for Tokio.
    let slots = soft.unwrap_or(u64::MAX) / 4;
    usize::try_from(slots)
        .unwrap_or(usize::MAX)
        .clamp(1, Semaphore::MAX_PERMITS)
}

pub struct TproxyServer {
    local_addr: SocketAddr,
    handles: Vec<JoinHandle<()>>,
    guard: nft::Guard,
}

impl TproxyServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Synchronize synthetic destination capture with the resolver generation.
    pub fn set_fake_ip_ranges(
        &mut self,
        active: &[ipnet::IpNet],
        retired: &[(ipnet::IpNet, std::time::Instant)],
    ) -> Result<(), DataPathError> {
        self.guard.set_fake_ip_ranges(active, retired)
    }

    /// Blocking check of installed nftables rules and TCP capture policy routing.
    pub fn check_capture(&self) -> Result<(), DataPathError> {
        self.guard.check_capture()
    }
}

impl Drop for TproxyServer {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// Start with the legacy IPv4 DNS port assumption. Call
/// [`start_with_dns_listener`] when the bound socket modes are available.
pub async fn start(
    inbound: String,
    listen: SocketAddr,
    dns_port: Option<u16>,
    block_quic: bool,
    handler: Arc<dyn TrafficHandler>,
) -> Result<TproxyServer, DataPathError> {
    let dns = dns_port.map(|port| nft::DnsRedirect {
        port,
        tcp_v4: true,
        tcp_v6: false,
        udp_v4: true,
        udp_v6: false,
    });
    start_inner(inbound, listen, dns, block_quic, handler).await
}

/// Start using the actual bound DNS sockets to select local redirects.
pub async fn start_with_dns_listener(
    inbound: String,
    listen: SocketAddr,
    dns: Option<nft::DnsListener>,
    block_quic: bool,
    handler: Arc<dyn TrafficHandler>,
) -> Result<TproxyServer, DataPathError> {
    start_inner(
        inbound,
        listen,
        dns.map(nft::DnsListener::redirect),
        block_quic,
        handler,
    )
    .await
}

async fn start_inner(
    inbound: String,
    listen: SocketAddr,
    dns: Option<nft::DnsRedirect>,
    block_quic: bool,
    handler: Arc<dyn TrafficHandler>,
) -> Result<TproxyServer, DataPathError> {
    if listen.port() == 0 {
        return Err(DataPathError::ZeroPort);
    }

    // Bind before installing kernel state so a bind failure cannot leave
    // nftables rules or policy routing behind.
    let (listener, listener_v6) = bind_transparent_pair(listen, false, true)?;
    let local_addr = listener.local_addr()?;
    let proxy_port = local_addr.port();
    let families = listener_families(&listener, local_addr, listener_v6.is_some())?;
    let guard = nft::apply(
        proxy_port,
        dns,
        block_quic,
        families,
        None,
        nft::CaptureSwitches::default(),
        &nft::CaptureScope::default(),
    )?;
    let inbound: Arc<str> = Arc::from(inbound);
    let mut handles = Vec::with_capacity(2);
    handles.push(tokio::spawn(accept_loop(
        listener,
        Arc::clone(&inbound),
        proxy_port,
        None,
        Arc::clone(&handler),
    )));
    if let Some(listener_v6) = listener_v6 {
        handles.push(tokio::spawn(accept_loop(
            listener_v6,
            inbound,
            proxy_port,
            None,
            handler,
        )));
    }

    Ok(TproxyServer {
        local_addr,
        handles,
        guard,
    })
}

/// Bind the configured transparent TCP listener.
///
/// With IPv6 enabled, an unspecified IPv4 address also gets a separate
/// v6-only listener on the same port. Two sockets give the kernel an
/// unambiguous family-specific match for TPROXY delivery and output REDIRECT;
/// a dual-stack wildcard would make IPv6 and IPv4 handling depend on
/// `IPV6_V6ONLY` defaults and could collide with an existing IPv4 bind.
pub(crate) fn bind_transparent_pair(
    listen: SocketAddr,
    fallback: bool,
    ipv6_enabled: bool,
) -> Result<(TcpListener, Option<TcpListener>), DataPathError> {
    let bind_sibling = ipv6_enabled && needs_ipv6_sibling(listen);
    if !fallback {
        let primary = create_listener(listen)?;
        if !bind_sibling {
            return Ok((primary, None));
        }
        return match ipv6_sibling(listen.port()) {
            Ok(listener) => Ok((primary, Some(listener))),
            Err(error) if ipv6_unavailable(&error) => {
                tracing::warn!(
                    %error,
                    "IPv6 is unavailable; transparent capture stays IPv4-only"
                );
                Ok((primary, None))
            }
            Err(error) => Err(error),
        };
    }

    let base = listen.port();
    if base == 0 {
        return Err(DataPathError::NoPort(base));
    }
    for offset in 0..10u16 {
        let Some(port) = base.checked_add(offset) else {
            break;
        };
        let address = SocketAddr::new(listen.ip(), port);
        let primary = match create_listener(address) {
            Ok(listener) => listener,
            Err(DataPathError::Io(error)) if error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        };
        if !bind_sibling {
            return Ok((primary, None));
        }
        match ipv6_sibling(port) {
            Ok(listener) => return Ok((primary, Some(listener))),
            Err(DataPathError::Io(error)) if error.kind() == ErrorKind::AddrInUse => {
                drop(primary);
                continue;
            }
            Err(error) if ipv6_unavailable(&error) => {
                tracing::warn!(
                    %error,
                    "IPv6 is unavailable; transparent capture stays IPv4-only"
                );
                return Ok((primary, None));
            }
            Err(error) => return Err(error),
        }
    }
    Err(DataPathError::NoPort(base))
}

pub(crate) fn listener_families(
    listener: &TcpListener,
    primary: SocketAddr,
    has_v6_sibling: bool,
) -> std::io::Result<nft::Families> {
    // A native IPv6 address only accepts IPv6. The wildcard can also
    // receive mapped IPv4 when the bound socket permits it.
    Ok(match primary.ip().to_canonical() {
        IpAddr::V4(_) if has_v6_sibling => nft::Families::DUAL,
        IpAddr::V4(_) => nft::Families::V4,
        IpAddr::V6(ip) if ip.is_unspecified() && !SockRef::from(listener).only_v6()? => {
            nft::Families::DUAL
        }
        IpAddr::V6(_) => nft::Families::V6,
    })
}

fn needs_ipv6_sibling(listen: SocketAddr) -> bool {
    listen.is_ipv4() && listen.ip().is_unspecified()
}

fn ipv6_sibling(port: u16) -> Result<TcpListener, DataPathError> {
    create_listener_ipv6_only(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
}

fn ipv6_unavailable(error: &DataPathError) -> bool {
    matches!(
        error,
        DataPathError::Io(error)
            if matches!(
                error.kind(),
                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
            )
    )
}

pub(crate) fn create_listener(listen: SocketAddr) -> Result<TcpListener, DataPathError> {
    create_listener_with(listen, false)
}

fn create_listener_ipv6_only(listen: SocketAddr) -> Result<TcpListener, DataPathError> {
    create_listener_with(listen, true)
}

fn create_listener_with(listen: SocketAddr, ipv6_only: bool) -> Result<TcpListener, DataPathError> {
    let domain = if listen.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    if ipv6_only && listen.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    set_transparent(&socket, listen.is_ipv6())?;
    syn::save(&socket);
    // The listening socket is intentionally left unmarked. Accepted sockets
    // are marked with OUTBOUND_MARK in `handle_connection`, so replies bypass
    // capture without being policy-routed to loopback.
    socket.bind(&listen.into())?;
    socket.listen(1024)?;

    let listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(listener)?)
}

pub(crate) fn set_mark(fd: RawFd, mark: u32) -> Result<(), DataPathError> {
    let value = mark as libc::c_int;
    // SAFETY: `fd` is a valid socket, and `value` is a valid `c_int` for the
    // duration of the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn set_transparent(socket: &Socket, ipv6: bool) -> Result<(), DataPathError> {
    let fd = socket.as_raw_fd();
    let value: libc::c_int = 1;
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::IPPROTO_IP, libc::IP_TRANSPARENT)
    };

    // SAFETY: `fd` is a valid socket owned by `socket`, and `value` is a valid
    // `c_int` that remains alive for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

#[derive(Clone, Copy)]
enum Delivery {
    Transparent {
        dns_tcp_target: Option<SocketAddr>,
    },
    #[cfg(any(feature = "ebpf", test))]
    LocalSocket {
        listener: SocketAddr,
    },
}

pub(crate) async fn accept_loop(
    listener: TcpListener,
    inbound: Arc<str>,
    proxy_port: u16,
    dns_tcp_target: Option<SocketAddr>,
    handler: Arc<dyn TrafficHandler>,
) {
    accept(
        &listener,
        inbound,
        proxy_port,
        Delivery::Transparent { dns_tcp_target },
        handler,
    )
    .await;
}

async fn accept(
    listener: &TcpListener,
    inbound: Arc<str>,
    proxy_port: u16,
    delivery: Delivery,
    handler: Arc<dyn TrafficHandler>,
) {
    // Only this accept loop owns the sender. Startup rollback aborts the loop
    // and closes every handler's receiver, while rule reloads keep it alive.
    let (lifetime, _) = watch::channel(());
    let admission = handler.tcp_admission();
    let mut backoff = AcceptBackoff::default();
    let mut accept_errors = 0u64;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                backoff.reset();
                let permit = if let Some(admission) = &admission {
                    let Some(permit) = admission.try_acquire() else {
                        continue;
                    };
                    Some(permit)
                } else {
                    None
                };
                let mut shutdown = lifetime.subscribe();
                let handler = Arc::clone(&handler);
                let inbound = Arc::clone(&inbound);
                tokio::spawn(async move {
                    let _permit = permit;
                    let meta = ConnectionMeta {
                        inbound,
                        inbound_port: proxy_port,
                        source: canonical_addr(peer),
                        client_remote: None,
                        process: None,
                    };
                    let result = tokio::select! {
                        biased;
                        _ = shutdown.changed() => return,
                        result = handle_connection(stream, meta, delivery, handler) => result,
                    };
                    if let Err(error) = result
                        && !error.is_policy_rejection()
                    {
                        tracing::debug!(%peer, %error, "tproxy connection closed with error");
                    }
                });
            }
            Err(error) => {
                if let Some(admission) = &admission {
                    admission.record_accept_error(&error);
                }
                accept_errors = accept_errors.saturating_add(1);
                if accept_errors.is_power_of_two() {
                    tracing::warn!(%error, accept_errors, "tproxy accept failed");
                }
                tokio::time::sleep(backoff.delay(&error)).await;
            }
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    mut meta: ConnectionMeta,
    delivery: Delivery,
    handler: Arc<dyn TrafficHandler>,
) -> Result<(), DataPathError> {
    // Replies generated by the accepted socket must not be captured again.
    // Use the outbound mark rather than MARK: MARK has a policy rule pointing
    // at the TPROXY loopback table, which would send replies for forwarded
    // clients back into the local stack.
    set_mark(stream.as_raw_fd(), crate::OUTBOUND_MARK)?;
    let (original, inbound_type) = match delivery {
        Delivery::Transparent { .. } => original_dst(&stream, meta.inbound_port)?,
        #[cfg(any(feature = "ebpf", test))]
        Delivery::LocalSocket { listener } => socket::destination(stream.local_addr()?, listener)?,
    };
    if let Delivery::Transparent {
        dns_tcp_target: Some(target),
    } = delivery
        && original.port() == 53
    {
        // Mark the local relay before connect to bypass transparent capture,
        // including when the DNS listener itself uses port 53.
        let mut dns = Dialer::new(Some(crate::OUTBOUND_MARK), None)
            .connect_addr(target)
            .await
            .map_err(|source| DataPathError::DnsTcpConnect { target, source })?;
        tokio::io::copy_bidirectional(&mut stream, &mut dns).await?;
        return Ok(());
    }
    // The original destination is the remote endpoint of the client's socket.
    // Both local delivery paths identify the client socket. Forwarded TPROXY
    // has no client socket in this namespace and the lookup misses by design.
    meta.client_remote = Some(original);
    let target = Target::new(TargetHost::Ip(original.ip()), original.port())
        .map_err(|error| DataPathError::OriginalDestination(error.to_string()))?;
    let ingress = syn::ingress(&stream, meta.source, inbound_type);
    handler
        .handle_tcp_with_ingress(target, Box::new(stream), meta, ingress)
        .await
        .map_err(DataPathError::TcpHandler)
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::from((ip, v6.port()));
    }
    addr
}

fn original_dst(
    stream: &TcpStream,
    proxy_port: u16,
) -> Result<(SocketAddr, InboundType), DataPathError> {
    // Mapped connections on a dual-stack listener have IPv4 conntrack entries.
    let local = canonical_addr(stream.local_addr()?);
    if local.port() != proxy_port {
        // TPROXY keeps the original destination as the socket's local address.
        // The accepted port therefore differs from the configured proxy port.
        return Ok((local, InboundType::TProxy));
    }
    // Both REDIRECT and TPROXY aimed at the listener port can reach this
    // branch. Preserve destination recovery and require a changed endpoint
    // as evidence of REDIRECT.
    let original = match local {
        SocketAddr::V4(_) => original_dst_v4(stream),
        SocketAddr::V6(_) => original_dst_v6(stream),
    }?;
    let inbound_type = if original.port() != local.port()
        || original.ip().to_canonical() != local.ip().to_canonical()
    {
        InboundType::Redir
    } else {
        InboundType::Unknown
    };
    Ok((original, inbound_type))
}

fn original_dst_v4(stream: &TcpStream) -> Result<SocketAddr, DataPathError> {
    let fd = stream.as_raw_fd();
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_in>::zeroed();
    let mut length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

    // SAFETY: `fd` is a valid connected socket, `address` points to a writable
    // `sockaddr_in`, and `length` describes its size.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            address.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(DataPathError::OriginalDestination(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    // SAFETY: the successful `getsockopt` call initialized the `sockaddr_in`.
    let address = unsafe { address.assume_init() };
    if address.sin_family != libc::AF_INET as libc::sa_family_t {
        return Err(DataPathError::OriginalDestination(format!(
            "unexpected address family {}",
            address.sin_family
        )));
    }

    let ip = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
    let port = u16::from_be(address.sin_port);
    Ok(SocketAddr::from((ip, port)))
}

fn original_dst_v6(stream: &TcpStream) -> Result<SocketAddr, DataPathError> {
    let fd = stream.as_raw_fd();
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_in6>::zeroed();
    let mut length = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;

    // `IP6T_SO_ORIGINAL_DST` (80) is the ip6_tables UAPI option that returns
    // the pre-NAT destination for an IPv6 REDIRECT. It must be read at
    // `SOL_IPV6`, not `SOL_IP`; libc exposes it on Linux and Android.
    //
    // SAFETY: `fd` is a valid connected socket, `address` points to a writable
    // `sockaddr_in6`, and `length` describes its size. On success the kernel
    // initializes the structure and updates the length.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            libc::IP6T_SO_ORIGINAL_DST,
            address.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(DataPathError::OriginalDestination(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    // SAFETY: the successful `getsockopt` call initialized the `sockaddr_in6`.
    let address = unsafe { address.assume_init() };
    parse_original_dst_v6(&address)
}

fn parse_original_dst_v6(address: &libc::sockaddr_in6) -> Result<SocketAddr, DataPathError> {
    if address.sin6_family != libc::AF_INET6 as libc::sa_family_t {
        return Err(DataPathError::OriginalDestination(format!(
            "unexpected address family {}",
            address.sin6_family
        )));
    }

    let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
    let port = u16::from_be(address.sin6_port);
    Ok(SocketAddr::V6(SocketAddrV6::new(
        ip,
        port,
        address.sin6_flowinfo,
        address.sin6_scope_id,
    )))
}

#[cfg(test)]
mod tests {
    use xudao_proxy::ProxyError;

    use super::*;

    #[test]
    fn tcp_descriptor_budget_rounds_down_and_keeps_one_slot() {
        for (soft, slots) in [(0, 1), (3, 1), (7, 1), (8, 2), (63, 15), (524_288, 131_072)] {
            assert_eq!(tcp_limit_from_nofile(Some(soft)), slots, "soft={soft}");
        }
    }

    #[test]
    fn unlimited_and_extreme_nofile_are_safe_for_admission() {
        for soft in [None, Some(u64::MAX - 1)] {
            assert_eq!(tcp_limit_from_nofile(soft), Semaphore::MAX_PERMITS);
        }
    }

    fn sockaddr_in6(octets: [u8; 16], port: u16, family: libc::sa_family_t) -> libc::sockaddr_in6 {
        libc::sockaddr_in6 {
            sin6_family: family,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr { s6_addr: octets },
            sin6_scope_id: 0,
        }
    }

    #[test]
    fn parses_ipv6_original_destination() {
        let address = sockaddr_in6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
            ],
            19003,
            libc::AF_INET6 as libc::sa_family_t,
        );
        let parsed = parse_original_dst_v6(&address).expect("parse IPv6 original destination");
        assert_eq!(parsed, "[2001:db8::2]:19003".parse().expect("expected"));
    }

    #[test]
    fn parses_ipv4_mapped_ipv6_original_destination() {
        let mut octets = [0u8; 16];
        octets[10] = 0xff;
        octets[11] = 0xff;
        octets[12..].copy_from_slice(&[203, 0, 113, 5]);
        let address = sockaddr_in6(octets, 443, libc::AF_INET6 as libc::sa_family_t);
        let parsed = parse_original_dst_v6(&address).expect("parse mapped destination");
        assert_eq!(
            parsed,
            "[::ffff:203.0.113.5]:443".parse().expect("expected")
        );
    }

    #[test]
    fn rejects_non_ipv6_original_destination() {
        let address = sockaddr_in6([0u8; 16], 80, libc::AF_INET as libc::sa_family_t);
        assert!(parse_original_dst_v6(&address).is_err());
    }

    #[test]
    fn binds_ipv6_sibling_only_for_unspecified_ipv4() {
        assert!(needs_ipv6_sibling(
            "0.0.0.0:7893".parse().expect("wildcard")
        ));
        assert!(!needs_ipv6_sibling(
            "127.0.0.1:7893".parse().expect("loopback")
        ));
        assert!(!needs_ipv6_sibling("[::]:7893".parse().expect("IPv6")));
    }

    #[test]
    fn tcp_handler_error_maps_and_preserves_proxy_source() {
        let result: xudao_proxy::Result<()> = Err(ProxyError::Connect("upstream refused".into()));
        let mapped = result
            .map_err(DataPathError::TcpHandler)
            .expect_err("handler failure must surface");
        let text = mapped.to_string();
        assert!(text.starts_with("E_TCP_HANDLER:"), "{text}");
        assert!(text.contains("upstream refused"), "{text}");
        assert!(!mapped.is_policy_rejection(), "{text}");

        let source = std::error::Error::source(&mapped).expect("proxy error must be the source");
        assert!(source.downcast_ref::<ProxyError>().is_some());

        let success: xudao_proxy::Result<()> = Ok(());
        assert!(success.map_err(DataPathError::TcpHandler).is_ok());
    }

    #[test]
    fn only_rejected_tcp_handler_errors_are_policy_rejections() {
        assert!(DataPathError::TcpHandler(ProxyError::Rejected).is_policy_rejection());

        for source in [
            ProxyError::Connect("upstream refused".into()),
            ProxyError::Timeout("relay stalled".into()),
            ProxyError::Unsupported("UDP".into()),
        ] {
            let error = DataPathError::TcpHandler(source);
            assert!(!error.is_policy_rejection(), "{error}");
        }

        assert!(
            !DataPathError::OriginalDestination("missing original destination".into())
                .is_policy_rejection()
        );
    }
}
