//! Hybrid Linux datapath: nftables TPROXY for TCP plus a TUN device for UDP.
//!
//! UDP cannot use TPROXY for locally generated datagrams because the kernel
//! rejects `tproxy` in the output hook. REDIRECT loses the original destination
//! for UDP. The hybrid therefore marks UDP in a route-type nftables output
//! chain (and in prerouting for forwarded traffic), policy-routes it into a TUN
//! device, and reconstructs replies from the original destination in the IP
//! header. TCP keeps using the existing TPROXY/redirect backend.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use xudao_proxy::udp::{self, UDP_CHANNEL_CAPACITY, UDP_IDLE_TIMEOUT, UdpFlow, UdpSession};
use xudao_proxy::{ConnectionMeta, InboundType, ProxyError, Target, TargetHost, TrafficHandler};

use crate::nft::{self, UdpCapture};
use crate::tproxy;
use crate::{DataPathError, OUTBOUND_MARK};

/// Device name used when the hybrid TUN configuration omits one.
pub const DEFAULT_DEVICE: &str = "xudao0";
const DEFAULT_MTU: u16 = 1500;
/// Upper bound for the UDP flow table.
const FLOW_CAPACITY: usize = 8192;
/// Bounded queue between UDP flows and the TUN writer.
const WRITE_QUEUE_CAPACITY: usize = 1024;
const READ_BUFFER: usize = 65_536;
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
    pub handler: Arc<dyn TrafficHandler>,
}

pub struct HybridServer {
    local_addr: SocketAddr,
    device: String,
    handles: Vec<JoinHandle<()>>,
    kernel: nft::Guard,
    _tun: TunDevice,
}

impl HybridServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Blocking check of installed nftables rules and TCP/UDP capture policy routing.
    pub fn check_capture(&self) -> Result<(), DataPathError> {
        self.kernel.check_capture()
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn udp_relay_is_running(&self) -> bool {
        // Both the writer and reader are spawned before any TCP accept loops.
        self.handles
            .get(..2)
            .is_some_and(|tasks| tasks.iter().all(|task| !task.is_finished()))
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn ipv4_tcp_capture_is_running(&self) -> bool {
        // The primary accept loop follows the TUN writer and reader.
        self.local_addr.is_ipv4() && self.handles.get(2).is_some_and(|task| !task.is_finished())
    }

    pub fn device(&self) -> &str {
        &self.device
    }
}

impl Drop for HybridServer {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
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
    // A new TUN can inherit IPv6 settings different from all existing links.
    let ipv6_udp = ipv6_enabled()?;
    let mut tun = TunDevice::create(
        options.tun_device.as_deref(),
        options.tun_mtu.unwrap_or(DEFAULT_MTU),
    )?;
    let (listener, listener_v6) =
        tproxy::bind_transparent_pair(options.tcp_listen, options.tcp_port_fallback, ipv6_udp)?;
    let local_addr = listener.local_addr()?;
    let tcp_port = local_addr.port();
    let local_addr_v6 = match &listener_v6 {
        Some(listener) => Some(listener.local_addr()?),
        None => None,
    };
    // A second v6-only listener captures IPv6 alongside the IPv4 listener. An
    // explicit IPv6 listener is also treated as IPv6-capable.
    let ipv6_tcp = listener_v6.is_some() || local_addr.is_ipv6();

    let dns_listener = options
        .dns
        .map(|dns| nft::DnsListener::new(dns.listen, ipv6_only));
    let dns_redirect = dns_listener.map(nft::DnsListener::redirect);
    let dns_tcp_target = dns_listener
        .filter(|_| options.dns.is_some_and(|dns| dns.hijack_tcp))
        .map(|listener| listener.tcp_target().ok_or(DataPathError::DnsTcpListener))
        .transpose()?;
    if dns_tcp_target.is_some()
        && let Some(redirect) = dns_redirect
        && ((local_addr.is_ipv4() && !redirect.tcp_v4) || (ipv6_tcp && !redirect.tcp_v6))
    {
        tracing::warn!(
            redirect_ipv4 = redirect.tcp_v4,
            redirect_ipv6 = redirect.tcp_v6,
            "the DNS bind limits local TCP/53 redirects; forwarded TCP DNS hijack is active"
        );
    }
    let dns_targets = dns_listener
        .filter(|_| options.dns.is_some_and(|dns| dns.hijack_udp))
        .map(nft::DnsListener::udp_targets)
        .unwrap_or_default();

    let kernel = nft::apply(
        tcp_port,
        dns_redirect,
        options.block_quic,
        ipv6_tcp,
        Some(UdpCapture {
            device: &tun.name,
            ipv6: ipv6_udp,
            dns_targets,
            route_exclude: &options.route_exclude,
        }),
    )?;

    let file = tun
        .take_file()
        .ok_or_else(|| DataPathError::Tun("TUN descriptor is missing".to_string()))?;
    // SAFETY: `file` is a newly opened `/dev/net/tun` descriptor. Ownership is
    // transferred to `AsyncFd`, nothing else registers or closes it, and the
    // descriptor stays open until the `AsyncFd` is dropped.
    let tun_fd = Arc::new(
        unsafe { AsyncFd::register(file) }
            .map_err(|error| DataPathError::Tun(format!("cannot register TUN fd: {error}")))?,
    );

    let (writer_tx, writer_rx) = mpsc::channel(WRITE_QUEUE_CAPACITY);
    let mut handles = Vec::with_capacity(4);
    handles.push(tokio::spawn(writer_loop(Arc::clone(&tun_fd), writer_rx)));

    let table = Arc::new(Mutex::new(FlowTable::default()));
    let inbound: Arc<str> = Arc::from(options.inbound.as_str());
    handles.push(tokio::spawn(reader_loop(
        tun_fd,
        Arc::clone(&table),
        Arc::clone(&inbound),
        tcp_port,
        dns_targets,
        Arc::clone(&options.handler),
        writer_tx,
    )));
    handles.push(tokio::spawn(tproxy::accept_loop(
        listener,
        Arc::clone(&inbound),
        tcp_port,
        dns_tcp_target,
        Arc::clone(&options.handler),
    )));
    if let Some(listener) = listener_v6 {
        handles.push(tokio::spawn(tproxy::accept_loop(
            listener,
            inbound,
            tcp_port,
            dns_tcp_target,
            options.handler,
        )));
    }

    tracing::info!(
        device = %tun.name,
        tcp_port,
        ipv6_tcp,
        ipv6_udp,
        local_addr_v6 = ?local_addr_v6,
        dns_hijack_tcp = dns_tcp_target.is_some(),
        dns_hijack_udp = dns_targets.ipv4.is_some() || dns_targets.ipv6.is_some(),
        "hybrid TPROXY/TUN datapath started"
    );

    Ok(HybridServer {
        local_addr,
        device: tun.name.clone(),
        handles,
        kernel,
        _tun: tun,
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

struct FlowEntry {
    sender: mpsc::Sender<Vec<u8>>,
}

#[derive(Default)]
struct FlowTable {
    entries: HashMap<FlowKey, FlowEntry>,
    full_warned: bool,
}

fn lock_table(table: &Mutex<FlowTable>) -> MutexGuard<'_, FlowTable> {
    table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn writer_loop(tun: Arc<AsyncFd<File>>, mut packets: mpsc::Receiver<Vec<u8>>) {
    while let Some(packet) = packets.recv().await {
        let mut attempts = 0;
        loop {
            let mut readiness = match tun.writable().await {
                Ok(readiness) => readiness,
                Err(error) => {
                    tracing::debug!(%error, "TUN writer stopped");
                    return;
                }
            };
            match readiness.try_io(|inner| {
                let mut file = inner.get_ref();
                file.write(&packet)
            }) {
                Ok(Ok(written)) if written == packet.len() => break,
                Ok(Ok(written)) => {
                    tracing::debug!(written, expected = packet.len(), "TUN short write");
                    break;
                }
                Ok(Err(error)) => {
                    tracing::debug!(%error, "TUN write failed");
                    break;
                }
                Err(_) if attempts < READY_RETRIES => {
                    attempts += 1;
                    continue;
                }
                Err(_) => break,
            }
        }
    }
}

async fn reader_loop(
    tun: Arc<AsyncFd<File>>,
    table: Arc<Mutex<FlowTable>>,
    inbound: Arc<str>,
    tcp_port: u16,
    dns_targets: nft::DnsTargets,
    handler: Arc<dyn TrafficHandler>,
    writer: mpsc::Sender<Vec<u8>>,
) {
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut attempts = 0;
    loop {
        let mut readiness = match tun.readable().await {
            Ok(readiness) => readiness,
            Err(error) => {
                tracing::debug!(%error, "TUN reader stopped");
                return;
            }
        };
        match readiness.try_io(|inner| {
            let mut file = inner.get_ref();
            file.read(&mut buffer)
        }) {
            Ok(Ok(0)) => {
                tracing::debug!("TUN reader reached EOF");
                return;
            }
            Ok(Ok(length)) => {
                attempts = 0;
                dispatch(
                    &buffer[..length],
                    &table,
                    &inbound,
                    tcp_port,
                    dns_targets,
                    &handler,
                    &writer,
                );
            }
            Ok(Err(error)) => {
                tracing::debug!(%error, "TUN read failed");
                return;
            }
            Err(_) if attempts < READY_RETRIES => {
                attempts += 1;
                continue;
            }
            Err(_) => {
                attempts = 0;
                continue;
            }
        }
    }
}

fn dispatch(
    packet: &[u8],
    table: &Arc<Mutex<FlowTable>>,
    inbound: &Arc<str>,
    tcp_port: u16,
    dns_targets: nft::DnsTargets,
    handler: &Arc<dyn TrafficHandler>,
    writer: &mpsc::Sender<Vec<u8>>,
) {
    let Some(parsed) = parse_udp(packet) else {
        return;
    };
    let key = FlowKey {
        client: parsed.src,
        target: parsed.dst,
    };

    let mut new_flow = None;
    let mut full = false;
    let sender = {
        let mut table = lock_table(table);
        if let Some(entry) = table.entries.get(&key) {
            Some(entry.sender.clone())
        } else if table.entries.len() >= FLOW_CAPACITY {
            full = !table.full_warned;
            table.full_warned = true;
            None
        } else {
            let (sender, receiver) = mpsc::channel(UDP_CHANNEL_CAPACITY);
            table.entries.insert(
                key,
                FlowEntry {
                    sender: sender.clone(),
                },
            );
            table.full_warned = false;
            new_flow = Some(receiver);
            Some(sender)
        }
    };
    if full {
        tracing::warn!(
            capacity = FLOW_CAPACITY,
            "UDP flow table is full; dropping new flows"
        );
    }

    if let Some(receiver) = new_flow {
        spawn_flow(
            key,
            dns_targets
                .for_family(key.target.is_ipv6())
                .filter(|_| key.target.port() == 53),
            Arc::clone(inbound),
            tcp_port,
            Arc::clone(handler),
            Arc::clone(table),
            writer.clone(),
            receiver,
        );
    }

    let Some(sender) = sender else {
        return;
    };
    if sender.try_send(parsed.payload.to_vec()).is_err() {
        // The flow is closing or its bounded queue is full. UDP drops are
        // expected under overload and are not logged per packet.
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_flow(
    key: FlowKey,
    dns_target: Option<SocketAddr>,
    inbound: Arc<str>,
    tcp_port: u16,
    handler: Arc<dyn TrafficHandler>,
    table: Arc<Mutex<FlowTable>>,
    writer: mpsc::Sender<Vec<u8>>,
    packets: mpsc::Receiver<Vec<u8>>,
) {
    tokio::spawn(async move {
        let (replies_tx, mut replies_rx) = mpsc::channel::<Vec<u8>>(UDP_CHANNEL_CAPACITY);
        let handler_tx = replies_tx.clone();
        let future = async move {
            match dns_target {
                Some(dns) => match DnsForwardSession::connect(dns) {
                    Ok(session) => {
                        udp::run(
                            Box::new(session),
                            packets,
                            handler_tx,
                            UDP_IDLE_TIMEOUT,
                            None,
                        )
                        .await
                    }
                    Err(error) => Err(ProxyError::Io(error)),
                },
                None => {
                    let target = Target::new(TargetHost::Ip(key.target.ip()), key.target.port())?;
                    let flow = UdpFlow {
                        target,
                        client: key.client,
                        meta: ConnectionMeta {
                            inbound,
                            inbound_port: tcp_port,
                            source: key.client,
                            client_remote: Some(key.target),
                            process: None,
                        },
                    };
                    handler
                        .handle_udp_with_inbound_type(flow, packets, handler_tx, InboundType::Tun)
                        .await
                }
            }
        };
        tokio::pin!(future);

        let result = loop {
            tokio::select! {
                reply = replies_rx.recv() => {
                    if let Some(payload) = reply {
                        if let Some(packet) = build_udp_packet(key.target, key.client, &payload) {
                            let _ = writer.try_send(packet);
                        }
                    } else {
                        break Ok(());
                    }
                }
                result = &mut future => break result,
            }
        };
        while let Ok(payload) = replies_rx.try_recv() {
            if let Some(packet) = build_udp_packet(key.target, key.client, &payload) {
                let _ = writer.try_send(packet);
            }
        }
        drop(replies_tx);

        {
            let mut table = lock_table(&table);
            table.entries.remove(&key);
            table.full_warned = false;
        }
        match result {
            Ok(()) => tracing::debug!(
                client = %key.client,
                target = %key.target,
                "UDP flow closed"
            ),
            Err(error) => tracing::debug!(
                client = %key.client,
                target = %key.target,
                %error,
                "UDP flow closed with error"
            ),
        }
    });
}

struct DnsForwardSession {
    socket: UdpSocket,
    buffer: Vec<u8>,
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
        Ok(Self {
            socket,
            buffer: vec![0u8; READ_BUFFER],
        })
    }
}

#[async_trait]
impl UdpSession for DnsForwardSession {
    async fn send(&mut self, payload: &[u8]) -> xudao_proxy::Result<()> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&mut self) -> xudao_proxy::Result<Vec<u8>> {
        let length = self.socket.recv(&mut self.buffer).await?;
        Ok(self.buffer[..length].to_vec())
    }
}

/// Build an IPv4/IPv6 UDP packet that appears to come from `target` and is
/// delivered to `client`.
fn build_udp_packet(target: SocketAddr, client: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > 65_507 {
        return None;
    }
    match (target, client) {
        (SocketAddr::V4(target), SocketAddr::V4(client)) => Some(build_v4(
            *target.ip(),
            target.port(),
            *client.ip(),
            client.port(),
            payload,
        )),
        (SocketAddr::V6(target), SocketAddr::V6(client)) => Some(build_v6(
            *target.ip(),
            target.port(),
            *client.ip(),
            client.port(),
            payload,
        )),
        _ => None,
    }
}

fn build_v4(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let pseudo = pseudo_v4(source, destination, (8 + payload.len()) as u16, 17);
    let udp_checksum = checksum_parts(&[&pseudo, udp]);
    packet[26..28].copy_from_slice(&udp_checksum.to_be_bytes());
    packet
}

fn build_v6(
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_length = 8 + payload.len();
    let mut packet = vec![0u8; 40 + udp_length];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let udp = &mut packet[40..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let pseudo = pseudo_v6(source, destination, udp_length as u32, 17);
    let udp_checksum = checksum_parts(&[&pseudo, udp]);
    packet[46..48].copy_from_slice(&udp_checksum.to_be_bytes());
    packet
}

struct UdpPacket<'a> {
    src: SocketAddr,
    dst: SocketAddr,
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
    file: Option<File>,
}

impl TunDevice {
    fn create(name: Option<&str>, mtu: u16) -> Result<Self, DataPathError> {
        let name = name.unwrap_or(DEFAULT_DEVICE);
        validate_device_name(name)?;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")?;

        let mut request = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: 0,
            padding: [0; 22],
        };
        for (slot, byte) in request.name.iter_mut().zip(name.as_bytes()) {
            *slot = *byte as libc::c_char;
        }
        request.flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;

        // SAFETY: `file` owns a valid TUN character-device descriptor for the
        // duration of the call, and `request` points to an initialized `ifreq`
        // whose name is NUL-terminated because `validate_device_name` limits the
        // length to IFNAMSIZ - 1. The kernel copies the name and flags.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
        if result != 0 {
            return Err(DataPathError::Tun(format!(
                "failed to create TUN device `{name}`: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mtu = mtu.to_string();
        nft::run_ip(&["link", "set", "dev", name, "up", "mtu", &mtu])?;
        tune_rp_filter(name)?;

        Ok(Self {
            name: name.to_string(),
            file: Some(file),
        })
    }

    fn take_file(&mut self) -> Option<File> {
        self.file.take()
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        // Close the descriptor first; the link is non-persistent. The explicit
        // delete also covers setups where the descriptor was moved elsewhere.
        self.file.take();
        let _ = nft::run_ip(&["link", "del", "dev", &self.name]);
    }
}

pub(crate) fn validate_device_name(name: &str) -> Result<(), DataPathError> {
    if name.is_empty()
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
