//! Linux hybrid capture and isolated application TUN transport.
//!
//! UDP cannot use TPROXY for locally generated datagrams because the kernel
//! rejects `tproxy` in the output hook. REDIRECT loses the original destination
//! for UDP. The hybrid therefore marks UDP in a route-type nftables output
//! chain (and in prerouting for forwarded traffic), policy-routes it into a TUN
//! device, and reconstructs replies from the original destination in the IP
//! header. The opt-in eBPF backend uses loopback assignment and prerouting
//! TPROXY to receive intact UDP datagrams on sockets instead. Both backends
//! share the UDP relay. Local TCP can also use private transparent sockets,
//! retaining the configured listener for REDIRECT and forwarded TPROXY.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Poll, ready};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use xudao_proxy::udp::{
    self, InboundPackets, OutboundReplies, Queued, QueuedUdpHandler, UDP_CHANNEL_CAPACITY,
    UDP_IDLE_TIMEOUT, UdpFlow, UdpQueues, UdpSession,
};
use xudao_proxy::{
    ConnectionMeta, InboundType, IngressMetadata, ProxyError, Target, TargetHost, TrafficHandler,
};

use crate::nft::{self, UdpCapture};
use crate::tproxy;
use crate::{DataPathError, OUTBOUND_MARK};

mod isolated;
#[cfg(any(feature = "ebpf", test))]
mod socket;

pub use isolated::start_isolated;

/// Device name used when the hybrid TUN configuration omits one.
pub const DEFAULT_DEVICE: &str = "xudao0";
const DEFAULT_MTU: u16 = 1500;
/// Upper bound for the UDP flow table.
const FLOW_CAPACITY: usize = 8192;
/// Bounded queue between UDP flows and the packet writer.
const WRITE_QUEUE_CAPACITY: usize = 1024;
const READ_BUFFER: usize = 65_536;
/// IPv6 excludes the fixed header from its 16-bit payload length.
const MAX_IP_PACKET: usize = 40 + u16::MAX as usize;
const READY_RETRIES: usize = 16;
/// Bounded settle window for udev's per-interface sysctl job after TUN creation.
const RP_FILTER_SETTLE: Duration = Duration::from_secs(3);
/// Poll interval while keeping `rp_filter` disabled during the settle window.
const RP_FILTER_POLL: Duration = Duration::from_millis(100);

/// DNS listener used for local redirects and forwarded DNS hijack.
#[derive(Debug, Clone, Copy)]
pub struct DnsCapture {
    pub listen: SocketAddr,
    /// Capture forwarded UDP/53. Local DNS uses the existing output redirect.
    pub hijack_udp: bool,
    /// Capture forwarded TCP/53 on the transparent TCP listener.
    pub hijack_tcp: bool,
}

/// Configuration for [`start`].
pub struct HybridOptions {
    pub inbound: String,
    /// Requested transparent TCP listener. TPROXY preserves the original
    /// destination for accepted TCP streams. An unspecified IPv4 address gets
    /// a v6-only sibling on the same port automatically.
    pub tcp_listen: SocketAddr,
    /// Try up to ten consecutive ports when the implicit listener port is taken.
    pub tcp_port_fallback: bool,
    pub tun_device: Option<String>,
    pub tun_mtu: Option<u16>,
    pub dns: Option<DnsCapture>,
    pub block_quic: bool,
    pub route_exclude: Vec<IpNet>,
    pub route_address: Vec<IpNet>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    /// Inclusive UID ranges.
    pub include_uid: Vec<(u32, u32)>,
    pub exclude_uid: Vec<(u32, u32)>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    /// `tun.strict-route`: reject traffic the capture cannot serve.
    pub strict_route: bool,
    pub handler: Arc<dyn TrafficHandler>,
}

/// Effective `[tun]` policy of a running hybrid server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridPolicy {
    pub auto_route: bool,
    pub auto_redirect: bool,
    pub strict_route: bool,
}

pub struct HybridServer {
    local_addr: SocketAddr,
    #[cfg(feature = "ebpf")]
    ipv4_tcp: bool,
    #[cfg(feature = "ebpf")]
    forwarded_scope: bool,
    // The kernel guard stops capture and detaches TCX before the listeners
    // and their sockets (or the TUN device) are released.
    kernel: Option<nft::Guard>,
    // Plain manual routing owns no firewall table until the resolver needs
    // synthetic destination protection. Keep the scope for a later reload.
    manual_scope: Option<(nft::Families, nft::CaptureScope)>,
    policy: HybridPolicy,
    mtu: Option<u16>,
    #[cfg(feature = "ebpf")]
    tcp_sockets: Vec<tproxy::socket::AcceptTask>,
    tasks: ListenerTasks,
    udp: UdpBackend,
}

enum UdpBackend {
    Tun(TunDevice),
    #[cfg(feature = "ebpf")]
    Socket(Arc<socket::Sockets>),
}

struct ListenerTasks {
    tcp: Option<JoinHandle<()>>,
    tcp_v6: Option<JoinHandle<()>>,
    reader: JoinHandle<()>,
    // The TCP/UDP packet pump owns both directions in a single task.
    writer: Option<JoinHandle<()>>,
}

impl ListenerTasks {
    fn udp_running(&self) -> bool {
        !self.reader.is_finished() && !self.writer.as_ref().is_some_and(JoinHandle::is_finished)
    }

    #[cfg(any(feature = "ebpf", test))]
    fn ipv4_tcp_running(&self, ipv4_tcp: bool) -> bool {
        ipv4_tcp && self.tcp.as_ref().is_some_and(|task| !task.is_finished())
    }

    fn check(&self) -> io::Result<()> {
        if self.tcp.as_ref().is_some_and(JoinHandle::is_finished)
            || self.tcp_v6.as_ref().is_some_and(JoinHandle::is_finished)
        {
            return Err(io::Error::other("transparent TCP accept loop stopped"));
        }
        if !self.udp_running() {
            return Err(io::Error::other("transparent UDP reader or writer stopped"));
        }
        Ok(())
    }
}

impl Drop for ListenerTasks {
    fn drop(&mut self) {
        for task in [&self.tcp, &self.tcp_v6, &self.writer]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
        self.reader.abort();
    }
}

impl HybridServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Effective policy this server was started with.
    pub fn policy(&self) -> HybridPolicy {
        self.policy
    }

    /// Effective MTU of the owned TUN, or `None` without a TUN device.
    pub fn mtu(&self) -> Option<u16> {
        self.mtu
    }

    /// Whether this server installed capture policy routing.
    pub fn capture_routing_owned(&self) -> bool {
        self.policy.auto_route
    }

    pub fn has_tcp_listener(&self) -> bool {
        self.tasks.tcp.is_some()
    }

    /// Synchronize synthetic destination capture with the resolver generation.
    pub fn set_fake_ip_ranges(
        &mut self,
        active: &[IpNet],
        retired: &[(IpNet, Instant)],
    ) -> Result<(), DataPathError> {
        let now = Instant::now();
        let needed = !active.is_empty() || retired.iter().any(|(_, until)| *until > now);
        if let Some((families, scope)) = &self.manual_scope {
            if !needed {
                self.kernel = None;
                return Ok(());
            }
            if self.kernel.is_none() {
                // No routes, packet marks or listeners are installed here.
                // A rejected first batch drops the provisional table owner.
                let mut guard = nft::apply(
                    self.local_addr.port(),
                    None,
                    false,
                    *families,
                    Some(UdpCapture {
                        device: self.device(),
                        ipv6: families.v6,
                        dns_targets: Default::default(),
                        route_exclude: &[],
                    }),
                    nft::CaptureSwitches {
                        routing: nft::Routing::Manual { local_tcp: false },
                        strict_route: false,
                    },
                    scope,
                )?;
                guard.set_fake_ip_ranges(active, retired)?;
                self.kernel = Some(guard);
                return Ok(());
            }
        }
        if let Some(kernel) = &mut self.kernel {
            return kernel.set_fake_ip_ranges(active, retired);
        }
        if !needed {
            return Ok(());
        }
        Err(DataPathError::NftCapture(
            "Fake-IP ranges require an active capture guard",
        ))
    }

    /// Timed elements expire in the kernel. Release the now-empty manual
    /// table during periodic supervision, without touching independent guards.
    pub fn release_expired_fake_ip_guard(&mut self) {
        if self.manual_scope.is_some()
            && self
                .kernel
                .as_ref()
                .is_some_and(|guard| !guard.has_live_fake_ip_ranges())
        {
            self.kernel = None;
        }
    }

    /// Blocking check of installed rules, policy routing and socket delivery.
    pub fn check_capture(&self) -> Result<(), DataPathError> {
        if let Some(kernel) = &self.kernel {
            kernel.check_capture()?;
        }
        #[cfg(feature = "ebpf")]
        for task in &self.tcp_sockets {
            task.check().map_err(DataPathError::TcpSocketCapture)?;
        }
        match &self.udp {
            UdpBackend::Tun(_) => self.tasks.check()?,
            #[cfg(feature = "ebpf")]
            UdpBackend::Socket(sockets) => {
                self.tasks
                    .check()
                    .map_err(DataPathError::UdpSocketCapture)?;
                sockets.check().map_err(DataPathError::UdpSocketCapture)?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn supports_lan_classifier(&self) -> bool {
        self.policy.auto_redirect && !self.forwarded_scope
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn udp_relay_is_running(&self) -> bool {
        // PROXY_UDP4 requires a live TUN and table 2024, even if the socket
        // backend is successfully serving UDP on the same relay.
        self.supports_lan_classifier()
            && matches!(self.udp, UdpBackend::Tun(_))
            && self.tasks.udp_running()
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn ipv4_tcp_capture_is_running(&self) -> bool {
        self.tasks.ipv4_tcp_running(self.ipv4_tcp)
    }

    /// Name of the owned TUN, or the empty string for socket capture.
    pub fn device(&self) -> &str {
        match &self.udp {
            UdpBackend::Tun(tun) => &tun.name,
            #[cfg(feature = "ebpf")]
            UdpBackend::Socket(_) => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureMode {
    Hybrid,
    Routed {
        auto_route: bool,
        local_tcp: bool,
    },
    #[cfg(feature = "ebpf")]
    UdpSocket,
    #[cfg(feature = "ebpf")]
    TcpSocket,
    #[cfg(feature = "ebpf")]
    BothSockets,
}

/// Start the hybrid datapath.
///
/// The TCP listener is transparent and is wired to TPROXY by the nftables
/// rules. UDP is captured by the same rules and read from the TUN device.
pub async fn start(options: HybridOptions) -> Result<HybridServer, DataPathError> {
    // An address alone cannot establish IPv4 coverage for an IPv6 socket.
    start_with_dns_socket_modes(options, (true, true)).await
}

/// Start with the bound DNS sockets' TCP and UDP IPV6_V6ONLY settings.
pub async fn start_with_dns_socket_modes(
    options: HybridOptions,
    ipv6_only: (bool, bool),
) -> Result<HybridServer, DataPathError> {
    start_inner(&options, ipv6_only, CaptureMode::Hybrid)
}

/// Terminate both transports on the TUN. Manual routing leaves policy rules
/// to the operator. An independent local TCP admission still needs its
/// listener for misses outside the operator's TUN routes.
pub async fn start_routed(
    options: HybridOptions,
    ipv6_only: (bool, bool),
    auto_route: bool,
    local_tcp: bool,
) -> Result<HybridServer, DataPathError> {
    if local_tcp && (auto_route || options.strict_route) {
        return Err(DataPathError::NftCapture(
            "local TCP admission requires non-strict manual routing on TCP-over-TUN",
        ));
    }
    start_inner(
        &options,
        ipv6_only,
        CaptureMode::Routed {
            auto_route,
            local_tcp,
        },
    )
}

/// Try transparent UDP sockets with loopback eBPF assignment. If optional,
/// retry with the hybrid only after all resources from the attempt have dropped.
#[cfg(feature = "ebpf")]
pub async fn start_with_udp_socket(
    options: HybridOptions,
    ipv6_only: (bool, bool),
    required: bool,
) -> Result<HybridServer, DataPathError> {
    match start_inner(&options, ipv6_only, CaptureMode::UdpSocket) {
        Err(error) if !required => {
            tracing::warn!(
                code = "ebpf.udp_socket.fallback",
                %error,
                "eBPF UDP socket datapath unavailable, falling back to hybrid TPROXY/TUN"
            );
            start_with_dns_socket_modes(options, ipv6_only).await
        }
        result => result,
    }
}

/// Request private local TCP listeners alongside the configured transparent
/// listener. Optional socket paths fall back independently to REDIRECT or TUN.
#[cfg(feature = "ebpf")]
pub async fn start_with_tcp_socket(
    options: HybridOptions,
    ipv6_only: (bool, bool),
    udp_socket: bool,
    required: bool,
) -> Result<HybridServer, DataPathError> {
    start_tcp_socket(udp_socket, required, |mode| {
        start_inner(&options, ipv6_only, mode)
    })
}

#[cfg(feature = "ebpf")]
fn start_tcp_socket<T>(
    udp_socket: bool,
    required: bool,
    mut start: impl FnMut(CaptureMode) -> Result<T, DataPathError>,
) -> Result<T, DataPathError> {
    use CaptureMode::{BothSockets, Hybrid, TcpSocket, UdpSocket};

    let mode = if udp_socket { BothSockets } else { TcpSocket };
    let mut failure = match start(mode) {
        Err(error) if !required => error,
        result => return result,
    };
    let fallback_tcp = |error: &DataPathError| {
        tracing::warn!(
            code = "ebpf.tcp_socket.fallback",
            %error,
            "eBPF TCP socket datapath unavailable, falling back to TCP REDIRECT"
        );
    };
    if udp_socket {
        let fallback_udp = |error: &DataPathError| {
            tracing::warn!(
                code = "ebpf.udp_socket.fallback",
                %error,
                "eBPF UDP socket datapath unavailable, falling back to UDP TUN"
            );
        };
        // TCP binds and attaches first. Even a UDP error can mean TCP held
        // the last descriptor or TCX slot. Retry without TCP after rollback
        // unless the UDP socket itself lacks permission.
        if matches!(&failure, DataPathError::UdpSocketCapture(error)
            if error.kind() == io::ErrorKind::PermissionDenied)
        {
            fallback_udp(&failure);
        } else {
            match start(UdpSocket) {
                Ok(server) => {
                    fallback_tcp(&failure);
                    return Ok(server);
                }
                Err(error) => fallback_udp(&error),
            }
        }
        if !matches!(
            failure,
            DataPathError::TcpSocketCapture(_) | DataPathError::TcpSocketLink(_)
        ) {
            failure = match start(TcpSocket) {
                Ok(server) => return Ok(server),
                Err(error) => error,
            };
        }
    }
    fallback_tcp(&failure);
    start(Hybrid)
}

struct Capture {
    port: u16,
    dns: Option<nft::DnsRedirect>,
    block_quic: bool,
    switches: nft::CaptureSwitches,
    scope: nft::CaptureScope,
    families: nft::Families,
    #[cfg(feature = "ebpf")]
    tcp: Option<tproxy::socket::Listeners>,
}

impl Capture {
    fn with_tun(&self, udp: UdpCapture<'_>) -> Result<nft::Guard, DataPathError> {
        #[cfg(feature = "ebpf")]
        if let Some(tcp) = &self.tcp {
            let (guard, link) = self.prepare_tcp(tcp, nft::TcpSocketUdp::Tun(udp))?;
            return guard.activate_tcp_socket(link, None);
        }
        nft::apply(
            self.port,
            self.dns,
            self.block_quic,
            self.families,
            Some(udp),
            self.switches,
            &self.scope,
        )
    }

    #[cfg(feature = "ebpf")]
    fn with_udp_socket(
        &self,
        udp: nft::SocketCapture<'_>,
        sockets: &socket::Sockets,
    ) -> Result<nft::Guard, DataPathError> {
        let (guard, tcp_link) = if let Some(tcp) = &self.tcp {
            let (guard, link) = self.prepare_tcp(tcp, nft::TcpSocketUdp::Socket(udp))?;
            (guard, Some(link))
        } else {
            let guard = nft::prepare_udp_socket(
                self.port,
                self.dns,
                self.block_quic,
                self.families,
                udp,
                self.switches,
                &self.scope,
            )?;
            (guard, None)
        };
        let (v4, v6) = sockets.listeners();
        let udp_link =
            crate::ebpf::UdpSocketLink::attach(v4, v6).map_err(DataPathError::UdpSocketLink)?;
        match tcp_link {
            Some(link) => guard.activate_tcp_socket(link, Some(udp_link)),
            None => guard.activate_udp_socket(udp_link),
        }
    }

    #[cfg(feature = "ebpf")]
    fn prepare_tcp(
        &self,
        tcp: &tproxy::socket::Listeners,
        udp: nft::TcpSocketUdp<'_>,
    ) -> Result<(nft::Guard, crate::ebpf::TcpSocketLink), DataPathError> {
        let (v4_port, v6_port) = tcp.ports();
        let guard = nft::prepare_tcp_socket(
            self.port,
            self.dns,
            self.block_quic,
            self.families,
            udp,
            nft::TcpSocketCapture { v4_port, v6_port },
            self.switches,
            &self.scope,
        )?;
        // TCX starts consuming requests on attach. Hold the dormant reservation
        // across both attachments, including rollback if the second one fails.
        let (v4, v6) = tcp.fds();
        let link =
            crate::ebpf::TcpSocketLink::attach(v4, v6).map_err(DataPathError::TcpSocketLink)?;
        Ok((guard, link))
    }
}

fn start_inner(
    options: &HybridOptions,
    ipv6_only: (bool, bool),
    mode: CaptureMode,
) -> Result<HybridServer, DataPathError> {
    if !options.include_interface.is_empty() && !options.exclude_interface.is_empty() {
        return Err(DataPathError::NftCapture("conflicting interface scopes"));
    }
    for name in options
        .include_interface
        .iter()
        .chain(&options.exclude_interface)
    {
        validate_device_name(name)?;
    }
    if options
        .include_uid
        .iter()
        .chain(&options.exclude_uid)
        .any(|(start, end)| start > end)
    {
        return Err(DataPathError::NftCapture("reversed UID range"));
    }
    // A new TUN can inherit IPv6 settings different from all existing links.
    let ipv6_udp = ipv6_enabled()?;
    let routing = match mode {
        CaptureMode::Routed {
            auto_route: false,
            local_tcp,
        } => nft::Routing::Manual { local_tcp },
        CaptureMode::Routed {
            auto_route: true, ..
        } => nft::Routing::Tun,
        _ => nft::Routing::Hybrid,
    };
    let (listener, listener_v6, local_addr, families) = if routing.redirect_local() {
        let (listener, sibling) =
            tproxy::bind_transparent_pair(options.tcp_listen, options.tcp_port_fallback, ipv6_udp)?;
        let addr = listener.local_addr()?;
        let families = tproxy::listener_families(&listener, addr, sibling.is_some())?;
        (Some(listener), sibling, addr, families)
    } else {
        (
            None,
            None,
            options.tcp_listen,
            nft::Families {
                v4: true,
                v6: ipv6_udp,
            },
        )
    };
    let tcp_port = local_addr.port();
    let local_addr_v6 = match &listener_v6 {
        Some(listener) => Some(listener.local_addr()?),
        None => None,
    };

    let dns_listener = options
        .dns
        .map(|dns| nft::DnsListener::new(dns.listen, ipv6_only));
    let dns_redirect = dns_listener.map(nft::DnsListener::redirect);
    let dns_targets = nft::ForwardedDns {
        tcp: dns_listener
            .filter(|_| options.dns.is_some_and(|dns| dns.hijack_tcp))
            .map(|listener| listener.tcp_target().ok_or(DataPathError::DnsTcpListener))
            .transpose()?,
        udp: dns_listener
            .filter(|_| options.dns.is_some_and(|dns| dns.hijack_udp))
            .map(nft::DnsListener::udp_targets),
    };
    if dns_targets.tcp.is_some()
        && let Some(redirect) = dns_redirect
        && ((families.v4 && !redirect.tcp_v4) || (families.v6 && !redirect.tcp_v6))
    {
        tracing::warn!(
            redirect_ipv4 = redirect.tcp_v4,
            redirect_ipv6 = redirect.tcp_v6,
            "the DNS bind limits local TCP/53 redirects; forwarded TCP DNS hijack is active"
        );
    }
    if let Some(targets) = dns_targets.udp
        && (targets.ipv4.is_none() || (ipv6_udp && targets.ipv6.is_none()))
    {
        tracing::warn!(
            code = "dns.hijack.udp.unavailable",
            ipv4 = targets.ipv4.is_some(),
            ipv6 = ipv6_udp && targets.ipv6.is_some(),
            "forwarded UDP/53 will be dropped for uncovered families"
        );
    }

    let capture = Capture {
        port: tcp_port,
        dns: dns_redirect,
        block_quic: options.block_quic,
        switches: nft::CaptureSwitches {
            routing,
            strict_route: options.strict_route,
        },
        scope: nft::CaptureScope {
            route_address: options.route_address.clone(),
            include_interface: options.include_interface.clone(),
            exclude_interface: options.exclude_interface.clone(),
            include_uid: options.include_uid.clone(),
            exclude_uid: options.exclude_uid.clone(),
            include_mac_address: options.include_mac_address.clone(),
            exclude_mac_address: options.exclude_mac_address.clone(),
        },
        families,
        #[cfg(feature = "ebpf")]
        tcp: matches!(mode, CaptureMode::TcpSocket | CaptureMode::BothSockets)
            .then(|| tproxy::socket::Listeners::bind(families))
            .transpose()
            .map_err(DataPathError::TcpSocketCapture)?,
    };
    let inbound: Arc<str> = Arc::from(options.inbound.as_str());
    let (relay, replies) = UdpRelay::new(
        Arc::clone(&inbound),
        tcp_port,
        dns_targets.udp,
        Arc::clone(&options.handler),
    );
    // No listener task may outlive a failed attempt. Register descriptors
    // and finish all fallible setup before spawning even the first task.
    let (kernel, udp, reader, writer) = match mode {
        #[cfg(feature = "ebpf")]
        CaptureMode::UdpSocket | CaptureMode::BothSockets => {
            let sockets =
                Arc::new(socket::Sockets::bind(ipv6_udp).map_err(DataPathError::UdpSocketCapture)?);
            let (v4_port, v6_port) = sockets.ports();
            let kernel = capture.with_udp_socket(
                nft::SocketCapture {
                    v4_port,
                    v6_port,
                    dns_targets,
                    route_exclude: &options.route_exclude,
                },
                &sockets,
            )?;
            let (reader, writer) = spawn_udp(
                Arc::clone(&sockets).reader(relay),
                Arc::clone(&sockets).writer(replies),
            );
            (
                Some(kernel),
                UdpBackend::Socket(sockets),
                reader,
                Some(writer),
            )
        }
        _ => {
            let tun = TunDevice::create(
                options.tun_device.as_deref(),
                options.tun_mtu.unwrap_or(DEFAULT_MTU),
            )?;
            let udp = UdpCapture {
                device: &tun.name,
                ipv6: ipv6_udp,
                dns_targets,
                route_exclude: &options.route_exclude,
            };
            if routing == nft::Routing::Hybrid {
                let kernel = capture.with_tun(udp)?;
                let (reader, writer) = spawn_udp(
                    reader_loop(Arc::downgrade(&tun.fd), relay),
                    writer_loop(Arc::downgrade(&tun.fd), replies),
                );
                (Some(kernel), UdpBackend::Tun(tun), reader, Some(writer))
            } else {
                let pump = isolated::start_pump(
                    Arc::downgrade(&tun.fd),
                    usize::from(tun.mtu),
                    relay,
                    replies,
                    dns_targets.tcp,
                )?;
                let kernel = (routing.auto_route()
                    || routing.redirect_local()
                    || options.strict_route
                    || options.block_quic)
                    .then(|| capture.with_tun(udp))
                    .transpose()?;
                let task = tokio::spawn(async move {
                    if let Err(error) = pump.await {
                        tracing::error!(%error, "TUN packet pump stopped");
                    }
                });
                (kernel, UdpBackend::Tun(tun), task, None)
            }
        }
    };
    let mtu = match &udp {
        UdpBackend::Tun(tun) => Some(tun.mtu),
        #[cfg(feature = "ebpf")]
        UdpBackend::Socket(_) => None,
    };
    #[cfg(feature = "ebpf")]
    let tcp_sockets = capture.tcp.map_or_else(Vec::new, |listeners| {
        listeners.spawn(&inbound, tcp_port, &options.handler)
    });
    let tcp = listener.map(|listener| {
        tokio::spawn(tproxy::accept_loop(
            listener,
            Arc::clone(&inbound),
            tcp_port,
            dns_targets.tcp,
            Arc::clone(&options.handler),
        ))
    });
    let tcp_v6 = listener_v6.map(|listener| {
        tokio::spawn(tproxy::accept_loop(
            listener,
            inbound,
            tcp_port,
            dns_targets.tcp,
            Arc::clone(&options.handler),
        ))
    });

    #[cfg(feature = "ebpf")]
    if !tcp_sockets.is_empty() {
        tracing::info!(
            tcp_port,
            ipv4_tcp = families.v4,
            ipv6_tcp = families.v6,
            udp_socket = matches!(udp, UdpBackend::Socket(_)),
            "eBPF TCP socket datapath started"
        );
    }
    match &udp {
        UdpBackend::Tun(tun) if routing != nft::Routing::Hybrid => tracing::info!(
            device = %tun.name, tcp_port, ipv6_udp, ?routing,
            dns_hijack_tcp = dns_targets.tcp.is_some(), dns_hijack_udp = dns_targets.udp.is_some(),
            "TCP and UDP TUN datapath started"
        ),
        UdpBackend::Tun(tun) => tracing::info!(
            device = %tun.name,
            tcp_port,
            ipv6_tcp = families.v6,
            ipv6_udp,
            local_addr_v6 = ?local_addr_v6,
            dns_hijack_tcp = dns_targets.tcp.is_some(),
            dns_hijack_udp = dns_targets.udp.is_some(),
            "hybrid TPROXY/TUN datapath started"
        ),
        #[cfg(feature = "ebpf")]
        UdpBackend::Socket(_) => tracing::info!(
            tcp_port,
            ipv6_tcp = families.v6,
            ipv6_udp,
            dns_hijack_tcp = dns_targets.tcp.is_some(),
            dns_hijack_udp = dns_targets.udp.is_some(),
            "eBPF UDP socket datapath started"
        ),
    }

    Ok(HybridServer {
        local_addr,
        #[cfg(feature = "ebpf")]
        ipv4_tcp: families.v4,
        // Route exclusions are checked by the nft request rule. UID filters
        // apply only to local traffic. Neither restricts the LAN classifier.
        #[cfg(feature = "ebpf")]
        forwarded_scope: !options.route_address.is_empty()
            || !options.include_interface.is_empty()
            || !options.exclude_interface.is_empty()
            || !options.include_mac_address.is_empty()
            || !options.exclude_mac_address.is_empty(),
        manual_scope: kernel.is_none().then_some((families, capture.scope)),
        kernel,
        policy: HybridPolicy {
            auto_route: routing.auto_route(),
            auto_redirect: routing == nft::Routing::Hybrid,
            strict_route: options.strict_route,
        },
        mtu,
        #[cfg(feature = "ebpf")]
        tcp_sockets,
        tasks: ListenerTasks {
            tcp,
            tcp_v6,
            reader,
            writer,
        },
        udp,
    })
}

fn ipv6_enabled() -> io::Result<bool> {
    match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(_) => {}
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    }
    // `all.disable_ipv6` can stay set after IPv6 is enabled on one interface.
    for entry in fs::read_dir("/proc/sys/net/ipv6/conf")? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "all" || name == "default" {
            continue;
        }
        match fs::read_to_string(entry.path().join("disable_ipv6")) {
            Ok(value) if value.trim() == "0" => return Ok(true),
            Ok(_) => {}
            // The interface can disappear between reading the directory and its sysctl.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    client: SocketAddr,
    target: SocketAddr,
}

// Either endpoint exiting must stop its peer. In particular a send racing
// writer shutdown can still enqueue until the last sender is dropped.
fn spawn_udp(
    reader: impl Future<Output = ()> + Send + 'static,
    writer: impl Future<Output = ()> + Send + 'static,
) -> (JoinHandle<()>, JoinHandle<()>) {
    let (mut stop_reader, stop_writer) = oneshot::channel::<()>();
    let reader = tokio::spawn(async move {
        tokio::select! {
            _ = stop_reader.closed() => (),
            _ = reader => (),
        }
    });
    let writer = tokio::spawn(async move {
        tokio::select! {
            _ = stop_writer => (),
            _ = writer => (),
        }
    });
    (reader, writer)
}

struct ReplyGeneration {
    key: FlowKey,
    superseded: AtomicBool,
    // Set on completion only if the writer still owns replies for this key.
    retired: OnceLock<Weak<Mutex<FlowTable>>>,
}

impl Drop for ReplyGeneration {
    fn drop(&mut self) {
        if *self.superseded.get_mut() {
            return;
        }
        if let Some(table) = self.retired.get().and_then(Weak::upgrade) {
            let mut table = lock_table(&table);
            // A new flow can retire on this key while this destructor waits.
            if table
                .pending
                .get(&self.key)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                table.pending.remove(&self.key);
            }
        }
    }
}

struct QueuedReply {
    generation: Arc<ReplyGeneration>,
    payload: Queued<Vec<u8>>,
}

struct WriterReplies(mpsc::Receiver<QueuedReply>);

impl WriterReplies {
    async fn recv(&mut self) -> Option<Reply> {
        while let Some(reply) = self.0.recv().await {
            // A replacement can win after the old flow handed off its reply.
            if !reply.generation.superseded.load(Ordering::Relaxed) {
                return Some(Reply {
                    key: reply.generation.key,
                    payload: reply.payload.into_inner(),
                });
            }
        }
        None
    }
}

// Aborting a Tokio task does not synchronously drop its future. Borrow the
// descriptor only for a nonblocking poll so sleeping tasks cannot keep the
// nonpersistent link alive after the server drops. There is one waiter per side.
async fn tun_io(
    tun: &Weak<AsyncFd<File>>,
    interest: Interest,
    mut operation: impl FnMut(&File) -> io::Result<usize>,
) -> Option<io::Result<usize>> {
    poll_fn(|cx| {
        let Some(fd) = tun.upgrade() else {
            return Poll::Ready(None);
        };
        let readiness = if interest.is_readable() {
            fd.poll_read_ready(cx)
        } else {
            fd.poll_write_ready(cx)
        };
        let mut guard = match ready!(readiness) {
            Ok(guard) => guard,
            Err(error) => {
                tracing::debug!(%error, ?interest, "TUN readiness failed");
                return Poll::Ready(None);
            }
        };
        let result = guard.try_io(|inner| operation(inner.get_ref()));
        Poll::Ready(Some(
            result.unwrap_or_else(|_| Err(io::ErrorKind::WouldBlock.into())),
        ))
    })
    .await
}

async fn writer_loop(tun: Weak<AsyncFd<File>>, mut replies: WriterReplies) {
    let mut buffer = vec![0; MAX_IP_PACKET];
    while let Some(reply) = replies.recv().await {
        let Some(packet) = reply.encode(&mut buffer) else {
            continue;
        };
        let mut attempts = 0;
        loop {
            let Some(result) =
                tun_io(&tun, Interest::WRITABLE, |mut file| file.write(packet)).await
            else {
                return;
            };
            match result {
                Ok(written) if written == packet.len() => break,
                Ok(written) => {
                    tracing::debug!(written, expected = packet.len(), "TUN short write");
                    break;
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && attempts < READY_RETRIES =>
                {
                    attempts += 1;
                    continue;
                }
                Err(error) => {
                    tracing::debug!(%error, "TUN write failed");
                    break;
                }
            }
        }
    }
}

async fn reader_loop(tun: Weak<AsyncFd<File>>, relay: UdpRelay) {
    let mut buffer = vec![0u8; READ_BUFFER];
    loop {
        let Some(result) =
            tun_io(&tun, Interest::READABLE, |mut file| file.read(&mut buffer)).await
        else {
            return;
        };
        match result {
            Ok(0) => {
                tracing::debug!("TUN reader reached EOF");
                return;
            }
            Ok(length) => {
                if let Some(packet) = parse_udp(&buffer[..length]) {
                    relay.dispatch(packet);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => {
                tracing::debug!(%error, "TUN read failed");
                return;
            }
        }
    }
}

type ChargedPacket = Queued<Box<[u8]>>;

enum FlowEntry {
    Plain(mpsc::Sender<Vec<u8>>),
    Charged(mpsc::Sender<ChargedPacket>),
}

enum IngressSlot {
    Plain(mpsc::OwnedPermit<Vec<u8>>),
    Charged(mpsc::OwnedPermit<ChargedPacket>),
}

impl IngressSlot {
    fn send(self, queues: &UdpQueues, payload: &[u8]) -> Option<()> {
        match self {
            Self::Plain(permit) => drop(permit.send(payload.to_vec())),
            Self::Charged(permit) => drop(permit.send(queues.try_ingress(payload)?)),
        }
        Some(())
    }
}

impl FlowEntry {
    fn charged_channel() -> (Self, mpsc::Receiver<ChargedPacket>) {
        let (sender, receiver) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        (Self::Charged(sender), receiver)
    }

    fn reserve(&self, queues: &UdpQueues) -> Result<IngressSlot, TrySendError<()>> {
        fn slot<T>(
            sender: &mpsc::Sender<T>,
            queues: &UdpQueues,
        ) -> Result<mpsc::OwnedPermit<T>, TrySendError<()>> {
            match sender.clone().try_reserve_owned() {
                Ok(permit) => Ok(permit),
                Err(TrySendError::Full(_)) => {
                    queues.record_ingress_slot_drop();
                    Err(TrySendError::Full(()))
                }
                Err(TrySendError::Closed(_)) => Err(TrySendError::Closed(())),
            }
        }

        match self {
            Self::Plain(sender) => slot(sender, queues).map(IngressSlot::Plain),
            Self::Charged(sender) => slot(sender, queues).map(IngressSlot::Charged),
        }
    }

    fn enqueue(&self, queues: &UdpQueues, payload: &[u8]) -> Option<()> {
        self.reserve(queues).ok()?.send(queues, payload)
    }
}

struct Registration {
    sender: FlowEntry,
    generation: Arc<ReplyGeneration>,
    stop: oneshot::Sender<()>,
}

impl Registration {
    fn new(key: FlowKey, sender: FlowEntry) -> (Self, oneshot::Receiver<()>) {
        let (stop, stopped) = oneshot::channel();
        let registration = Self {
            sender,
            generation: Arc::new(ReplyGeneration {
                key,
                superseded: AtomicBool::new(false),
                retired: OnceLock::new(),
            }),
            stop,
        };
        (registration, stopped)
    }
}

struct FlowTable {
    entries: HashMap<FlowKey, Registration>,
    // Finished flows occupy no admission slots. The bounded writer owns the
    // last references and removes each weak entry on final dequeue or drop.
    pending: HashMap<FlowKey, Weak<ReplyGeneration>>,
    full_warned: bool,
    // try_ingress reserves bytes and copies together. Keep one empty channel
    // so even the first copy has a slot and a refusal allocates no channel.
    next: (FlowEntry, mpsc::Receiver<ChargedPacket>),
}

fn lock_table(table: &Mutex<FlowTable>) -> MutexGuard<'_, FlowTable> {
    table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

enum ChargedTarget {
    Dns(SocketAddr),
    Handler(Arc<dyn QueuedUdpHandler>),
}

enum FlowInput {
    Plain(Arc<dyn TrafficHandler>, mpsc::Receiver<Vec<u8>>),
    Charged(ChargedTarget, mpsc::Receiver<ChargedPacket>),
}

struct UdpRelay {
    table: Arc<Mutex<FlowTable>>,
    inbound: Arc<str>,
    tcp_port: u16,
    dns_targets: Option<nft::DnsTargets>,
    handler: Arc<dyn TrafficHandler>,
    queued: Option<Arc<dyn QueuedUdpHandler>>,
    queues: Arc<UdpQueues>,
    writer: mpsc::Sender<QueuedReply>,
}

impl UdpRelay {
    fn new(
        inbound: Arc<str>,
        tcp_port: u16,
        dns_targets: Option<nft::DnsTargets>,
        handler: Arc<dyn TrafficHandler>,
    ) -> (Self, WriterReplies) {
        let (writer, replies) = mpsc::channel(WRITE_QUEUE_CAPACITY);
        let queued = Arc::clone(&handler).queued_udp();
        let queues = queued
            .as_ref()
            .map_or_else(Arc::default, |handler| handler.queues());
        (
            Self {
                table: Arc::new(Mutex::new(FlowTable {
                    entries: HashMap::new(),
                    pending: HashMap::new(),
                    full_warned: false,
                    next: FlowEntry::charged_channel(),
                })),
                inbound,
                tcp_port,
                dns_targets,
                handler,
                queued,
                queues,
                writer,
            },
            WriterReplies(replies),
        )
    }

    fn dispatch(&self, parsed: UdpPacket<'_>) {
        if let Some((flow, input)) = self.admit(parsed) {
            tokio::spawn(flow.run(input));
        }
    }

    fn admit(&self, parsed: UdpPacket<'_>) -> Option<(ActiveFlow, FlowInput)> {
        if self.writer.is_closed() {
            return None;
        }
        let key = FlowKey {
            client: parsed.src,
            target: parsed.dst,
        };
        let mut table = lock_table(&self.table);
        if let Some(current) = table.entries.get(&key) {
            // Reserve under the table lock so only one caller can replace a closed
            // receiver. An owned permit lets live flows copy after unlocking.
            match current.sender.reserve(&self.queues) {
                Ok(slot) => {
                    drop(table);
                    slot.send(&self.queues, parsed.payload);
                    return None;
                }
                Err(TrySendError::Full(())) => return None,
                Err(TrySendError::Closed(())) => {}
            }
        } else if table.entries.len() >= FLOW_CAPACITY {
            let warn = !table.full_warned;
            table.full_warned = true;
            drop(table);
            self.queues.record_flow_drop();
            if warn {
                tracing::warn!(
                    capacity = FLOW_CAPACITY,
                    "UDP flow table is full; dropping new flows"
                );
            }
            return None;
        }

        let charged = if key.target.port() == 53
            && let Some(targets) = self.dns_targets
        {
            // Mirror nft's fail-closed decision even if a packet reaches the relay directly.
            Some(ChargedTarget::Dns(
                targets.for_family(key.target.is_ipv6())?,
            ))
        } else {
            self.queued.clone().map(ChargedTarget::Handler)
        };
        let (entry, input) = match charged {
            Some(target) => {
                table.next.0.enqueue(&self.queues, parsed.payload)?;
                let (entry, packets) =
                    std::mem::replace(&mut table.next, FlowEntry::charged_channel());
                (entry, FlowInput::Charged(target, packets))
            }
            None => {
                let (sender, packets) = mpsc::channel(UDP_CHANNEL_CAPACITY);
                let entry = FlowEntry::Plain(sender);
                entry.enqueue(&self.queues, parsed.payload)?;
                (entry, FlowInput::Plain(Arc::clone(&self.handler), packets))
            }
        };
        let (registration, stopped) = Registration::new(key, entry);
        let generation = Arc::clone(&registration.generation);
        let previous = table.entries.insert(key, registration);
        let retired = if previous.is_none() {
            table.full_warned = false;
            table.pending.remove(&key).and_then(|entry| entry.upgrade())
        } else {
            None
        };
        if let Some(old) = previous
            .as_ref()
            .map(|old| &old.generation)
            .or(retired.as_ref())
        {
            old.superseded.store(true, Ordering::Relaxed);
        }
        drop(table);
        // The last writer reference can disappear during admission.
        drop(retired);
        // Closing ingress need not finish the handler. Wake its drive after unlocking.
        if let Some(old) = previous {
            let _ = old.stop.send(());
        }
        let flow = ActiveFlow {
            generation,
            stopped,
            dscp: parsed.dscp,
            table: Arc::clone(&self.table),
            inbound: Arc::clone(&self.inbound),
            tcp_port: self.tcp_port,
            writer: self.writer.clone(),
            queues: Arc::clone(&self.queues),
        };
        Some((flow, input))
    }
}

// Own the registration before spawning so aborting an unpolled task also
// removes its sender. Only successful reuse invalidates a flow's final replies.
struct ActiveFlow {
    generation: Arc<ReplyGeneration>,
    stopped: oneshot::Receiver<()>,
    // Only the first successfully queued datagram determines ingress policy.
    dscp: Option<u8>,
    table: Arc<Mutex<FlowTable>>,
    inbound: Arc<str>,
    tcp_port: u16,
    writer: mpsc::Sender<QueuedReply>,
    queues: Arc<UdpQueues>,
}

impl Drop for ActiveFlow {
    fn drop(&mut self) {
        let mut table = lock_table(&self.table);
        if !self.generation.superseded.load(Ordering::Relaxed) {
            let key = self.generation.key;
            table.entries.remove(&key);
            table.full_warned = false;
            // After removing the registration, only this flow and the writer
            // can hold a strong reference. No new replies can be produced.
            if Arc::strong_count(&self.generation) > 1 {
                self.generation
                    .retired
                    .get_or_init(|| Arc::downgrade(&self.table));
                table.pending.insert(key, Arc::downgrade(&self.generation));
            }
        }
    }
}

impl ActiveFlow {
    fn metadata(&self) -> xudao_proxy::Result<UdpFlow> {
        let FlowKey { client, target } = self.generation.key;
        Ok(UdpFlow {
            target: Target::new(TargetHost::Ip(target.ip()), target.port())?,
            client,
            meta: ConnectionMeta {
                inbound: Arc::clone(&self.inbound),
                inbound_port: self.tcp_port,
                source: client,
                client_remote: Some(target),
                process: None,
            },
        })
    }

    async fn run(mut self, input: FlowInput) {
        let metadata = self.metadata();
        let ingress = IngressMetadata {
            dscp: self.dscp,
            ..InboundType::Tun.into()
        };
        let result = match input {
            FlowInput::Plain(handler, packets) => {
                self.drive(
                    async |replies| {
                        handler
                            .handle_udp_with_ingress(metadata?, packets, replies, ingress)
                            .await
                    },
                    UdpQueues::try_reply,
                )
                .await
            }
            FlowInput::Charged(target, packets) => {
                let queues = Arc::clone(&self.queues);
                self.drive(
                    async |replies| {
                        let packets = InboundPackets::Charged(packets);
                        let replies = OutboundReplies::Charged(replies, queues);
                        match target {
                            ChargedTarget::Handler(handler) => {
                                handler
                                    .handle_queued_udp_with_ingress(
                                        metadata?, packets, replies, ingress,
                                    )
                                    .await
                            }
                            ChargedTarget::Dns(dns) => {
                                let session = DnsForwardSession::connect(dns)?;
                                udp::run_queued(
                                    Box::new(session),
                                    packets,
                                    replies,
                                    UDP_IDLE_TIMEOUT,
                                    None,
                                    None,
                                )
                                .await
                            }
                        }
                    },
                    |_, payload| Some(payload),
                )
                .await
            }
        };
        let FlowKey { client, target } = self.generation.key;
        match result {
            Ok(()) => tracing::debug!(%client, %target, "UDP flow closed"),
            Err(ProxyError::Rejected) => {
                tracing::debug!(%client, %target, "UDP flow rejected")
            }
            Err(error) => tracing::debug!(%client, %target, %error, "UDP flow closed with error"),
        }
    }

    async fn drive<T>(
        &mut self,
        handle: impl AsyncFnOnce(mpsc::Sender<T>) -> xudao_proxy::Result<()>,
        charge: impl Fn(&UdpQueues, T) -> Option<Queued<Vec<u8>>>,
    ) -> xudao_proxy::Result<()> {
        // A ready handler could otherwise win select on the very first poll.
        if self.generation.superseded.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Plain handlers join the reply budget here. Charged handlers and DNS
        // move the existing reservation through both drains until writer dequeue.
        let forward = |payload| {
            if !self.generation.superseded.load(Ordering::Relaxed)
                && let Some(payload) = charge(&self.queues, payload)
                && let Err(TrySendError::Full(_)) = self.writer.try_send(QueuedReply {
                    generation: Arc::clone(&self.generation),
                    payload,
                })
            {
                self.queues.record_writer_slot_drop();
            }
        };
        let (sender, mut replies) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let future = handle(sender);
        let shutdown = self.writer.closed();
        tokio::pin!(future, shutdown);
        let result = loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = &mut self.stopped => return Ok(()),
                Some(payload) = replies.recv() => forward(payload),
                result = &mut future => break result,
            }
        };
        replies.close();
        while let Ok(payload) = replies.try_recv() {
            forward(payload);
        }
        result
    }
}

struct DnsForwardSession {
    socket: UdpSocket,
}

impl DnsForwardSession {
    fn connect(target: SocketAddr) -> std::io::Result<Self> {
        let domain = if target.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        tproxy::set_mark(socket.as_raw_fd(), OUTBOUND_MARK)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        socket.connect(&target.into())?;
        let socket: std::net::UdpSocket = socket.into();
        let socket = UdpSocket::from_std(socket)?;
        Ok(Self { socket })
    }
}

#[async_trait]
impl UdpSession for DnsForwardSession {
    async fn send(&mut self, payload: &[u8]) -> xudao_proxy::Result<()> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&mut self) -> xudao_proxy::Result<Vec<u8>> {
        udp::recv_connected(&self.socket).await
    }
}

struct Reply {
    key: FlowKey,
    payload: Vec<u8>,
}

impl Reply {
    /// Reuse one writer buffer for full IP packets, including the original
    /// target's source port even when the outbound used a different endpoint.
    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Option<&'a [u8]> {
        match (self.key.target, self.key.client) {
            (SocketAddr::V4(target), SocketAddr::V4(client)) => {
                let total = u16::try_from(28 + self.payload.len()).ok()?;
                let packet = buffer.get_mut(..usize::from(total))?;
                build_v4(packet, target, client, &self.payload);
                Some(packet)
            }
            (SocketAddr::V6(target), SocketAddr::V6(client)) => {
                let length = u16::try_from(8 + self.payload.len()).ok()?;
                let packet = buffer.get_mut(..40 + usize::from(length))?;
                build_v6(packet, target, client, &self.payload);
                Some(packet)
            }
            _ => None,
        }
    }
}

fn build_v4(packet: &mut [u8], source: SocketAddrV4, destination: SocketAddrV4, payload: &[u8]) {
    let total = packet.len();
    packet[..20].fill(0);
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.ip().octets());
    packet[16..20].copy_from_slice(&destination.ip().octets());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());

    let pseudo = pseudo_v4(
        *source.ip(),
        *destination.ip(),
        (8 + payload.len()) as u16,
        17,
    );
    build_udp(
        &mut packet[20..],
        source.port(),
        destination.port(),
        payload,
        &pseudo,
    );
}

fn build_v6(packet: &mut [u8], source: SocketAddrV6, destination: SocketAddrV6, payload: &[u8]) {
    let udp_length = 8 + payload.len();
    packet[..4].fill(0);
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.ip().octets());
    packet[24..40].copy_from_slice(&destination.ip().octets());

    let pseudo = pseudo_v6(*source.ip(), *destination.ip(), udp_length as u32, 17);
    build_udp(
        &mut packet[40..],
        source.port(),
        destination.port(),
        payload,
        &pseudo,
    );
}

fn build_udp(udp: &mut [u8], source: u16, destination: u16, payload: &[u8], pseudo: &[u8]) {
    let length = udp.len() as u16;
    udp[0..2].copy_from_slice(&source.to_be_bytes());
    udp[2..4].copy_from_slice(&destination.to_be_bytes());
    udp[4..6].copy_from_slice(&length.to_be_bytes());
    udp[6..8].fill(0);
    udp[8..].copy_from_slice(payload);
    // RFC 768 encodes a computed zero as all ones. A literal zero means
    // checksum omitted on IPv4 and causes ordinary IPv6 UDP to be dropped.
    let checksum = match checksum_parts(&[pseudo, udp]) {
        0 => u16::MAX,
        value => value,
    };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
}

struct UdpPacket<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    dscp: Option<u8>,
    payload: &'a [u8],
}

fn parse_udp(packet: &[u8]) -> Option<UdpPacket<'_>> {
    match packet.first()? >> 4 {
        4 => parse_v4(packet),
        6 => parse_v6(packet),
        _ => None,
    }
}

fn parse_v4(packet: &[u8]) -> Option<UdpPacket<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let header_length = usize::from(packet[0] & 0x0f) * 4;
    if header_length < 20 || packet.len() < header_length {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total < header_length + 8 || total > packet.len() {
        return None;
    }
    if packet[9] != 17 {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    if checksum(&packet[..header_length]) != 0 {
        return None;
    }

    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let udp = &packet[header_length..total];
    if udp.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if length < 8 || length > udp.len() {
        return None;
    }
    let segment = &udp[..length];
    let stored = u16::from_be_bytes([segment[6], segment[7]]);
    if stored != 0 {
        let pseudo = pseudo_v4(source, destination, length as u16, 17);
        if checksum_parts(&[&pseudo, segment]) != 0 {
            return None;
        }
    }

    Some(UdpPacket {
        src: SocketAddr::from((source, u16::from_be_bytes([segment[0], segment[1]]))),
        dst: SocketAddr::from((destination, u16::from_be_bytes([segment[2], segment[3]]))),
        dscp: Some(packet[1] >> 2),
        payload: &segment[8..],
    })
}

fn parse_v6(packet: &[u8]) -> Option<UdpPacket<'_>> {
    if packet.len() < 40 {
        return None;
    }
    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total = 40 + payload_length;
    if total > packet.len() || packet[6] != 17 {
        return None;
    }

    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    let udp = &packet[40..total];
    if udp.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if length < 8 || length > udp.len() {
        return None;
    }
    let segment = &udp[..length];
    let stored = u16::from_be_bytes([segment[6], segment[7]]);
    if stored == 0 {
        return None;
    }
    let pseudo = pseudo_v6(source, destination, length as u32, 17);
    if checksum_parts(&[&pseudo, segment]) != 0 {
        return None;
    }

    Some(UdpPacket {
        src: SocketAddr::from((source, u16::from_be_bytes([segment[0], segment[1]]))),
        dst: SocketAddr::from((destination, u16::from_be_bytes([segment[2], segment[3]]))),
        dscp: Some(((packet[0] & 0x0f) << 2) | (packet[1] >> 6)),
        payload: &segment[8..],
    })
}

fn pseudo_v4(source: Ipv4Addr, destination: Ipv4Addr, length: u16, protocol: u8) -> [u8; 12] {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&destination.octets());
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&length.to_be_bytes());
    pseudo
}

fn pseudo_v6(source: Ipv6Addr, destination: Ipv6Addr, length: u32, protocol: u8) -> [u8; 40] {
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&source.octets());
    pseudo[16..32].copy_from_slice(&destination.octets());
    pseudo[32..36].copy_from_slice(&length.to_be_bytes());
    pseudo[39] = protocol;
    pseudo
}

fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (words, remainder) = part.as_chunks::<2>();
        for &word in words {
            sum += u32::from(u16::from_be_bytes(word));
        }
        if let [last] = remainder {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum(data: &[u8]) -> u16 {
    checksum_parts(&[data])
}

struct TunDevice {
    name: String,
    mtu: u16,
    // Closing this nonpersistent TUN removes only the owned link, even when
    // an unrelated device has since taken its original name.
    fd: Arc<AsyncFd<File>>,
}

fn open_tun_file() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")
}

fn create_interface(file: &File, name: &str) -> io::Result<()> {
    let mut request = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short,
        padding: [0; 22],
    };
    for (slot, byte) in request.name.iter_mut().zip(name.as_bytes()) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `file` owns the TUN descriptor throughout the ioctl. Both the
    // fixed name and validated custom names fit in the zeroed ifreq name field
    // with a trailing NUL. The kernel can read and update the entire request.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create an exclusive, nonpersistent `xudao0` in the caller's private network
/// namespace. The caller configures the link and can pass this nonblocking,
/// close-on-exec descriptor to the supervisor. The last close removes the link.
pub fn open_isolated_tun() -> io::Result<File> {
    let file = open_tun_file()?;
    create_interface(&file, DEFAULT_DEVICE)?;
    Ok(file)
}

impl TunDevice {
    fn create(name: Option<&str>, mtu: u16) -> Result<Self, DataPathError> {
        let name = name.unwrap_or(DEFAULT_DEVICE);
        validate_device_name(name)?;

        let file = open_tun_file()?;
        create_interface(&file, name).map_err(|error| {
            DataPathError::Tun(format!("failed to create TUN device `{name}`: {error}"))
        })?;

        let mtu_text = mtu.to_string();
        nft::run_ip(&["link", "set", "dev", name, "up", "mtu", &mtu_text])?;
        tune_rp_filter(name)?;
        Self::register(name, mtu, file)
    }

    fn register(name: &str, mtu: u16, file: File) -> Result<Self, DataPathError> {
        // SAFETY: AsyncFd owns the newly opened nonblocking TUN descriptor
        // until deregistration and close.
        let fd = unsafe { AsyncFd::register(file) }
            .map_err(|error| DataPathError::Tun(format!("cannot register TUN fd: {error}")))?;
        Ok(Self {
            name: name.to_string(),
            mtu,
            fd: Arc::new(fd),
        })
    }
}

pub(crate) fn validate_device_name(name: &str) -> Result<(), DataPathError> {
    if matches!(name, "" | "." | "..")
        || name.len() >= libc::IFNAMSIZ
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(DataPathError::InvalidTunName(name.to_string()));
    }
    Ok(())
}

fn tune_rp_filter(name: &str) -> Result<(), DataPathError> {
    // Reverse-path filtering is evaluated when the userspace relay injects a
    // reply into the TUN. Disable it on our own interface (the sysctl entry is
    // removed with the device).
    //
    // A single write is not enough: udev's net-add rule (99-systemd.rules)
    // runs `systemd-sysctl --prefix=/net/ipv4/conf/$name` asynchronously, and
    // distributions commonly ship `net.ipv4.conf.*.rp_filter = 2` in
    // `sysctl.d`, so that job can overwrite the value seconds after the device
    // is created (observed ~2 s after TUN creation). Keep re-asserting it for a
    // bounded settle window. This is control-plane setup, not the packet path.
    //
    // Fail closed when the value cannot be kept at 0. Starting anyway would
    // silently drop every injected UDP reply (NTP, DNS, QUIC, ...), which is
    // much harder to diagnose than a failed startup.
    let path = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
    let deadline = Instant::now() + RP_FILTER_SETTLE;
    let mut last_error: Option<String>;
    let mut applied = false;

    loop {
        let needs_write = match std::fs::read_to_string(&path) {
            Ok(value) if value.trim() == "0" => {
                last_error = None;
                false
            }
            Ok(value) => {
                last_error = Some(format!("read back `{}`", value.trim()));
                true
            }
            Err(error) => {
                // The sysctl entry is registered with the netdevice; it can be
                // briefly absent right after creation.
                last_error = Some(format!("read failed: {error}"));
                true
            }
        };

        if needs_write {
            match std::fs::write(&path, "0") {
                Ok(()) => match std::fs::read_to_string(&path) {
                    Ok(value) if value.trim() == "0" => {
                        last_error = None;
                        if applied {
                            tracing::debug!(
                                %path,
                                "rp_filter was reset after being disabled; re-applied"
                            );
                        }
                        applied = true;
                    }
                    Ok(value) => {
                        last_error = Some(format!("read back `{}` after write", value.trim()));
                    }
                    Err(error) => {
                        last_error = Some(format!("read failed after write: {error}"));
                    }
                },
                Err(error) => {
                    last_error = Some(format!("write failed: {error}"));
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(RP_FILTER_POLL.min(deadline - now));
    }

    if let Some(error) = last_error {
        tracing::error!(
            %path,
            %error,
            "cannot keep rp_filter disabled on the TUN device; refusing to start \
             because injected UDP replies would be dropped"
        );
        return Err(DataPathError::Tun(format!(
            "cannot disable rp_filter on TUN device `{name}`: {error}"
        )));
    }

    if let Ok(value) = std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")
        && value.trim() == "1"
    {
        tracing::warn!(
            "net.ipv4.conf.all.rp_filter is strict; forwarded UDP replies may be dropped. \
             Set it to 0 (or loose mode) to forward replies to LAN clients"
        );
    }
    Ok(())
}

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    padding: [u8; 22],
}

#[cfg(test)]
mod tests {
    use super::*;

    mod relay;

    fn build_udp_packet(target: SocketAddr, client: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let reply = Reply {
            key: FlowKey { target, client },
            payload: payload.to_vec(),
        };
        let mut buffer = vec![0xaa; MAX_IP_PACKET];
        Some(reply.encode(&mut buffer)?.to_vec())
    }

    fn v4_client() -> SocketAddr {
        "192.0.2.10:40000".parse().expect("client")
    }

    fn v6_client() -> SocketAddr {
        "[2001:db8::10]:40000".parse().expect("client")
    }

    #[test]
    fn builds_and_parses_ipv4_udp() {
        let target: SocketAddr = "203.0.113.5:9999".parse().expect("target");
        let client = v4_client();
        let packet = build_udp_packet(target, client, b"hello").expect("packet");
        let parsed = parse_udp(&packet).expect("parse");
        assert_eq!(parsed.src, target);
        assert_eq!(parsed.dst, client);
        assert_eq!(parsed.payload, b"hello");
    }

    #[test]
    fn builds_and_parses_ipv6_udp() {
        let target: SocketAddr = "[2001:db8::5]:9999".parse().expect("target");
        let client = v6_client();
        let packet = build_udp_packet(target, client, b"hello").expect("packet");
        let parsed = parse_udp(&packet).expect("parse");
        assert_eq!(parsed.src, target);
        assert_eq!(parsed.dst, client);
        assert_eq!(parsed.payload, b"hello");
    }

    #[test]
    fn replies_encode_computed_zero_checksums_and_enforce_family_limits() {
        for (target, client, header, max) in [
            ("203.0.113.5:53", v4_client(), 20, 65_507),
            ("[2001:db8::5]:53", v6_client(), 40, 65_527),
        ] {
            let target = target.parse().expect("target");
            // Put the checksum for a payload of zero in that payload. The new
            // one's complement sum is all ones, so its complement is zero.
            let packet = build_udp_packet(target, client, &[0, 0]).expect("packet");
            let word = &packet[header + 6..header + 8];
            let packet = build_udp_packet(target, client, word).expect("packet");
            assert_eq!(&packet[header + 6..header + 8], &[0xff, 0xff]);
            assert_eq!(parse_udp(&packet).expect("valid checksum").payload, word);

            let packet = build_udp_packet(target, client, &vec![7; max]).expect("maximum");
            assert_eq!(
                parse_udp(&packet).expect("valid maximum").payload.len(),
                max
            );
            assert!(build_udp_packet(target, client, &vec![0; max + 1]).is_none());
        }
    }

    struct RecordFlow(mpsc::Sender<(UdpFlow, InboundType)>);

    #[async_trait]
    impl TrafficHandler for RecordFlow {
        async fn handle_tcp(
            &self,
            _: Target,
            _: xudao_proxy::BoxedPeekableStream,
            _: ConnectionMeta,
        ) -> xudao_proxy::Result<()> {
            unreachable!("UDP test")
        }

        async fn handle_udp_with_inbound_type(
            &self,
            flow: UdpFlow,
            mut packets: mpsc::Receiver<Vec<u8>>,
            replies: mpsc::Sender<Vec<u8>>,
            inbound_type: InboundType,
        ) -> xudao_proxy::Result<()> {
            self.0.send((flow, inbound_type)).await.expect("record");
            while let Some(payload) = packets.recv().await {
                replies.send(payload).await.expect("echo");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn pending_udp_tasks_release_tun_without_an_executor_turn() {
        use std::os::fd::OwnedFd;

        let (device, _peer) = tokio::net::UnixDatagram::pair().unwrap();
        let file = File::from(OwnedFd::from(device.into_std().unwrap()));
        let tun = TunDevice::register("fixture", DEFAULT_MTU, file).unwrap();
        let fd = Arc::downgrade(&tun.fd);
        let (record, _flows) = mpsc::channel(1);
        let (relay, replies) = UdpRelay::new(
            "transparent".into(),
            7893,
            None,
            Arc::new(RecordFlow(record)),
        );
        let (reader, writer) = spawn_udp(
            reader_loop(fd.clone(), relay),
            writer_loop(fd.clone(), replies),
        );
        tokio::task::yield_now().await;
        assert!(!reader.is_finished() && !writer.is_finished());
        reader.abort();
        writer.abort();
        drop(tun);
        assert!(fd.upgrade().is_none());
    }

    fn fill_flow_table(relay: &UdpRelay) -> mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = mpsc::channel(1);
        let mut table = lock_table(&relay.table);
        for port in 1..=(FLOW_CAPACITY - table.entries.len()) as u16 {
            let key = FlowKey {
                client: v6_client(),
                target: SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            };
            table.entries.insert(
                key,
                Registration::new(key, FlowEntry::Plain(sender.clone())).0,
            );
        }
        receiver
    }

    #[tokio::test]
    async fn relay_preserves_inbound_and_keeps_distinct_targets_under_one_cap() {
        let (record, mut flows) = mpsc::channel(2);
        let (relay, mut replies) = UdpRelay::new(
            "transparent".into(),
            7893,
            None,
            Arc::new(RecordFlow(record)),
        );
        let client = v4_client();
        let send = |port| {
            relay.dispatch(UdpPacket {
                src: client,
                dst: SocketAddr::from(([203, 0, 113, 5], port)),
                dscp: None,
                payload: b"data",
            })
        };
        for port in [53, 123] {
            send(port);
            let (flow, kind) = flows.recv().await.expect("flow");
            let target = SocketAddr::from(([203, 0, 113, 5], port));
            assert_eq!(kind, InboundType::Tun);
            assert_eq!(&*flow.meta.inbound, "transparent");
            assert_eq!(flow.meta.inbound_port, 7893);
            assert_eq!(flow.meta.client_remote, Some(target));
            assert_eq!(flow.meta.source, client);
            assert_eq!(flow.client, client);
            assert_eq!(flow.target.ip(), Some(target.ip()));
            assert_eq!(flow.target.port, port);
            let reply = replies.recv().await.expect("reply");
            assert_eq!(reply.key, FlowKey { client, target });
            assert_eq!(reply.payload, b"data");
        }
        let snapshot = relay.queues.snapshot();
        assert_eq!(snapshot.ingress.peak_bytes, 0);
        assert_eq!(snapshot.replies.peak_bytes, 64);
        assert_eq!(snapshot.replies.charged_bytes, 0);
        assert_eq!(lock_table(&relay.table).entries.len(), 2);
        let _rx = fill_flow_table(&relay);
        send(443);
        assert!(lock_table(&relay.table).full_warned);
        assert_eq!(relay.queues.snapshot().flow_drops, 1);
        send(53);
        assert_eq!(
            replies
                .recv()
                .await
                .expect("existing flow")
                .key
                .target
                .port(),
            53
        );
        assert!(flows.try_recv().is_err());
        drop(replies);
        tokio::time::timeout(Duration::from_secs(1), async {
            while lock_table(&relay.table).entries.len() != FLOW_CAPACITY - 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer shutdown releases active flows");
    }

    #[tokio::test]
    async fn listener_health_checks_each_task_and_uses_the_primary_tcp_family() {
        for index in 0..4 {
            let idle = || tokio::spawn(std::future::pending::<()>());
            let mut tasks = ListenerTasks {
                tcp: Some(idle()),
                tcp_v6: Some(idle()),
                reader: idle(),
                writer: Some(idle()),
            };
            tasks.check().expect("healthy listeners");
            assert!(tasks.ipv4_tcp_running(true));
            assert!(!tasks.ipv4_tcp_running(false));
            let stopped = match index {
                0 => tasks.tcp.as_mut().expect("TCP listener"),
                1 => tasks.tcp_v6.as_mut().expect("sibling"),
                2 => &mut tasks.reader,
                _ => tasks.writer.as_mut().expect("UDP writer"),
            };
            stopped.abort();
            assert!(stopped.await.expect_err("stopped").is_cancelled());
            assert!(tasks.check().is_err());
            assert_eq!(tasks.ipv4_tcp_running(true), index != 0);
            assert_eq!(tasks.udp_running(), index < 2);

            let remaining = [
                tasks.tcp.as_ref().expect("TCP listener").abort_handle(),
                tasks.tcp_v6.as_ref().expect("sibling").abort_handle(),
                tasks.reader.abort_handle(),
                tasks.writer.as_ref().expect("UDP writer").abort_handle(),
            ];
            drop(tasks);
            tokio::time::timeout(Duration::from_secs(1), async {
                while remaining.iter().any(|task| !task.is_finished()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dropping the guard stops every task");
        }
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn tcp_socket_required_returns_the_first_error_without_retry() {
        use CaptureMode::{BothSockets, TcpSocket};

        for (udp, requested) in [(false, TcpSocket), (true, BothSockets)] {
            let mut attempts = Vec::new();
            let result = start_tcp_socket(udp, true, |mode| {
                attempts.push(mode);
                Err::<(), _>(DataPathError::NftCapture("conflict"))
            });
            assert!(matches!(result, Err(DataPathError::NftCapture("conflict"))));
            assert_eq!(attempts, [requested]);
        }
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn tcp_socket_fallback_keeps_each_viable_scope_after_shared_conflicts() {
        use CaptureMode::{BothSockets, Hybrid, TcpSocket, UdpSocket};

        for (udp, viable, expected) in [
            (false, TcpSocket, vec![TcpSocket]),
            (false, Hybrid, vec![TcpSocket, Hybrid]),
            (true, BothSockets, vec![BothSockets]),
            (true, UdpSocket, vec![BothSockets, UdpSocket]),
            (true, TcpSocket, vec![BothSockets, UdpSocket, TcpSocket]),
            (
                true,
                Hybrid,
                vec![BothSockets, UdpSocket, TcpSocket, Hybrid],
            ),
        ] {
            let mut attempts = Vec::new();
            let selected = start_tcp_socket(udp, false, |mode| {
                attempts.push(mode);
                if mode == viable {
                    Ok(mode)
                } else {
                    Err(DataPathError::NftOwnership("conflict".into()))
                }
            });
            assert_eq!(selected.unwrap(), viable);
            assert_eq!(attempts, expected);
        }
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn tcp_socket_fallback_retries_udp_after_releasing_shared_resources() {
        use crate::ebpf::EbpfError;
        use CaptureMode::{BothSockets, Hybrid, TcpSocket, UdpSocket};

        for failure in [
            DataPathError::UdpSocketLink(EbpfError::AttachInterface {
                interface: "lo".into(),
                message: "TCP claimed the last TCX slot".into(),
            }),
            DataPathError::UdpSocketCapture(io::Error::from_raw_os_error(libc::EMFILE)),
        ] {
            let mut failure = Some(failure);
            let mut attempts = Vec::new();
            let selected = start_tcp_socket(true, false, |mode| {
                attempts.push(mode);
                match mode {
                    BothSockets => Err(failure.take().unwrap()),
                    UdpSocket | TcpSocket => Ok(mode),
                    Hybrid | CaptureMode::Routed { .. } => {
                        Err(DataPathError::Tun("unavailable".into()))
                    }
                }
            });
            assert_eq!(selected.unwrap(), UdpSocket);
            assert_eq!(attempts, [BothSockets, UdpSocket]);
        }
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn tcp_socket_fallback_skips_unavailable_scopes() {
        use crate::ebpf::EbpfError;
        use CaptureMode::{BothSockets, Hybrid, TcpSocket, UdpSocket};

        for (failure, retry) in [
            (
                DataPathError::TcpSocketCapture(io::Error::other("bind")),
                UdpSocket,
            ),
            (
                DataPathError::TcpSocketLink(EbpfError::UnavailableCap),
                UdpSocket,
            ),
            (
                DataPathError::UdpSocketCapture(io::ErrorKind::PermissionDenied.into()),
                TcpSocket,
            ),
        ] {
            let mut failure = Some(failure);
            let mut attempts = Vec::new();
            let result = start_tcp_socket(true, false, |mode| {
                attempts.push(mode);
                match mode {
                    BothSockets => Err(failure.take().unwrap()),
                    Hybrid => Err(DataPathError::Tun("unavailable".into())),
                    _ => Err::<(), _>(DataPathError::RouteCapture("conflict".into())),
                }
            });
            assert!(matches!(result, Err(DataPathError::Tun(_))));
            assert_eq!(attempts, [BothSockets, retry, Hybrid]);
        }
    }

    #[cfg(feature = "ebpf")]
    fn socket_options() -> HybridOptions {
        let (record, _flows) = mpsc::channel(1);
        HybridOptions {
            inbound: "transparent".into(),
            tcp_listen: "0.0.0.0:17893".parse().unwrap(),
            tcp_port_fallback: false,
            tun_device: None,
            tun_mtu: None,
            dns: None,
            block_quic: false,
            route_exclude: Vec::new(),
            route_address: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            strict_route: false,
            handler: Arc::new(RecordFlow(record)),
        }
    }

    #[cfg(feature = "ebpf")]
    #[tokio::test]
    #[ignore = "requires XUDAO_TCP_SOCKET_NETNS=1 in unshare -n with eBPF and nftables"]
    async fn netns_required_direct_failure_releases_live_tcp_handlers_before_restart() {
        use crate::ebpf::{EbpfError, LocalTcpServer};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;
        use xudao_common::FastPathPlan;

        struct HoldTcp(mpsc::Sender<u16>);

        #[async_trait]
        impl TrafficHandler for HoldTcp {
            async fn handle_tcp(
                &self,
                target: Target,
                mut stream: xudao_proxy::BoxedPeekableStream,
                _: ConnectionMeta,
            ) -> xudao_proxy::Result<()> {
                self.0.send(target.port).await.unwrap();
                stream.read_u8().await?;
                Ok(())
            }
        }

        assert_eq!(std::env::var("XUDAO_TCP_SOCKET_NETNS").as_deref(), Ok("1"));
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        for command in [
            "link set lo up",
            "link add name xu0 type veth peer name peer0",
            "link set xu0 up",
            "link set peer0 up",
            "addr add 192.0.2.1/24 dev peer0",
        ] {
            nft::run_ip(&command.split_ascii_whitespace().collect::<Vec<_>>()).unwrap();
        }

        let (tx, mut accepted) = mpsc::channel(1);
        let options = HybridOptions {
            handler: Arc::new(HoldTcp(tx)),
            ..socket_options()
        };
        let server = start_with_tcp_socket(options, (true, true), true, true)
            .await
            .unwrap();
        server.check_capture().unwrap();
        // A unicast destination uses the private listener. A local destination
        // misses socket selection and reaches the configured listener via REDIRECT.
        let (mut assigned, _redirected) = tokio::time::timeout(Duration::from_secs(2), async {
            let assigned = TcpStream::connect("192.0.2.2:19090").await.unwrap();
            assert_eq!(accepted.recv().await, Some(19090));
            let redirected = TcpStream::connect("192.0.2.1:19091").await.unwrap();
            assert_eq!(accepted.recv().await, Some(19091));
            (assigned, redirected)
        })
        .await
        .expect("live TCP handlers");

        // As in engine startup, only successful required admission retains capture.
        let result = LocalTcpServer::start(&FastPathPlan::default()).map(|local| (server, local));
        assert!(matches!(result, Err(EbpfError::LocalTcpPlan { .. })));
        tokio::time::timeout(Duration::from_secs(2), async {
            // The last handler reference proves both tasks released their streams.
            // Only the private socket's FIN is independent of the removed NAT hook.
            assert_eq!(accepted.recv().await, None);
            assert_eq!(assigned.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("rollback releases handlers on the live runtime");

        let restarted = start_with_tcp_socket(socket_options(), (true, true), true, true)
            .await
            .unwrap();
        restarted.check_capture().unwrap();
    }

    #[cfg(feature = "ebpf")]
    #[tokio::test]
    #[ignore = "requires XUDAO_TCP_SOCKET_NETNS=1 in unshare -n with setpriv --bounding-set=-net_raw"]
    async fn netns_required_udp_failure_releases_all_tcp_listeners() {
        assert_eq!(std::env::var("XUDAO_TCP_SOCKET_NETNS").as_deref(), Ok("1"));
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        nft::run_ip(&["link", "set", "lo", "up"]).unwrap();
        // CAP_NET_ADMIN allows the transparent TCP binds and marks, but the
        // UDP reply socket cannot open without CAP_NET_RAW.
        let listeners = || ["/proc/net/tcp", "/proc/net/tcp6"].map(|path| fs::read(path).unwrap());
        let before = listeners();
        let options = socket_options();
        let handler = Arc::clone(&options.handler);
        let result = start_with_tcp_socket(options, (true, true), true, true).await;
        assert!(matches!(result, Err(DataPathError::UdpSocketCapture(error))
            if error.kind() == io::ErrorKind::PermissionDenied));
        assert_eq!(Arc::strong_count(&handler), 1);
        assert_eq!(listeners(), before);
    }

    #[cfg(feature = "ebpf")]
    #[tokio::test]
    #[ignore = "requires XUDAO_UDP_SOCKET_NETNS=1 in unshare -n with setpriv --bounding-set=-bpf,-sys_admin"]
    async fn netns_udp_socket_conflicts_precede_attachment_and_link_failure_rolls_back() {
        assert_eq!(std::env::var("XUDAO_UDP_SOCKET_NETNS").as_deref(), Ok("1"));
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        nft::run_ip(&["link", "set", "lo", "up"]).unwrap();
        let options = socket_options();
        let start = || start_inner(&options, (true, true), CaptureMode::UdpSocket);
        // Without CAP_BPF or CAP_SYS_ADMIN even attempting attachment would
        // return UdpSocketLink, masking either of these conflicts.
        let owner = nft::apply(
            7891,
            None,
            false,
            nft::Families::DUAL,
            None,
            nft::CaptureSwitches::default(),
            &nft::CaptureScope::default(),
        )
        .unwrap();
        assert!(matches!(start(), Err(DataPathError::NftOwnership(_))));
        owner.check_capture().unwrap();
        drop(owner);
        let conflict = |op| {
            nft::run_ip(&[
                "rule", op, "pref", "200", "fwmark", "0x21", "lookup", "main",
            ])
            .unwrap()
        };
        conflict("add");
        assert!(matches!(start(), Err(DataPathError::RouteCapture(_))));
        conflict("del");
        // A retry can only reach attachment if the first attempt released
        // its table, listeners, policy rules and routes for both families.
        for _ in 0..2 {
            assert!(matches!(
                start(),
                Err(DataPathError::UdpSocketLink(
                    crate::ebpf::EbpfError::UnavailableCap
                ))
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires an isolated dual-stack network namespace with CAP_NET_RAW"]
    async fn socket_relay_checks_both_families_and_releases_listeners() {
        use socket2::SockRef;

        let sockets = Arc::new(socket::Sockets::bind(true).expect("transparent sockets"));
        let (port4, port6) = sockets.ports();
        assert_ne!(port4, 0);
        assert_ne!(port6.expect("IPv6"), 0);
        let (v4, v6) = sockets.listeners();
        let v4 = SockRef::from(&v4);
        let v6 = SockRef::from(v6.as_ref().expect("IPv6"));
        sockets.check().expect("healthy sockets");
        v4.set_reuse_address(true).expect("change reuse");
        assert!(sockets.check().is_err());
        v4.set_reuse_address(false).expect("reset reuse");
        v6.set_ip_transparent_v6(false).expect("change transparent");
        assert!(sockets.check().is_err());
        v6.set_ip_transparent_v6(true).expect("reset transparent");
        sockets.check().expect("restored sockets");

        let (record, _flows) = mpsc::channel(1);
        let (relay, replies) = UdpRelay::new(
            "transparent".into(),
            7893,
            None,
            Arc::new(RecordFlow(record)),
        );
        let reader = tokio::spawn(Arc::clone(&sockets).reader(relay));
        let writer = tokio::spawn(Arc::clone(&sockets).writer(replies));
        reader.abort();
        let _ = reader.await;
        writer.await.expect("writer shutdown");
        assert_eq!(Arc::strong_count(&sockets), 1);
    }

    #[test]
    fn rejects_corrupt_ipv4_udp_checksum() {
        let target: SocketAddr = "203.0.113.5:9999".parse().expect("target");
        let mut packet = build_udp_packet(target, v4_client(), b"hello").expect("packet");
        packet[28] ^= 0xff;
        assert!(parse_udp(&packet).is_none());
    }

    #[test]
    fn rejects_corrupt_ipv6_udp_checksum() {
        let target: SocketAddr = "[2001:db8::5]:9999".parse().expect("target");
        let mut packet = build_udp_packet(target, v6_client(), b"hello").expect("packet");
        packet[48] ^= 0xff;
        assert!(parse_udp(&packet).is_none());
    }

    #[test]
    fn rejects_ipv4_fragments() {
        let target: SocketAddr = "203.0.113.5:9999".parse().expect("target");
        let mut packet = build_udp_packet(target, v4_client(), b"hello").expect("packet");
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let header = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        assert!(parse_udp(&packet).is_none());
    }

    #[test]
    fn rejects_ipv6_extension_headers() {
        let target: SocketAddr = "[2001:db8::5]:9999".parse().expect("target");
        let mut packet = build_udp_packet(target, v6_client(), b"hello").expect("packet");
        packet[6] = 44;
        assert!(parse_udp(&packet).is_none());
    }

    #[test]
    fn rejects_mismatched_families() {
        let target: SocketAddr = "[2001:db8::5]:9999".parse().expect("target");
        assert!(build_udp_packet(target, v4_client(), b"hello").is_none());
    }

    #[test]
    fn validates_device_names() {
        assert!(validate_device_name("xudao0").is_ok());
        assert!(validate_device_name("Meta").is_ok());
        assert!(validate_device_name("").is_err());
        assert!(validate_device_name("bad/name").is_err());
        assert!(validate_device_name("abcdefghijklmnop").is_err());
    }
}
