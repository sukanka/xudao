#[cfg(feature = "ebpf")]
use std::ffi::OsStr;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(feature = "ebpf")]
use std::process::Output;
use std::process::{Command, Stdio};

use ipnet::IpNet;
use serde_json::Value;

use crate::{DIRECT_MARK, DataPathError, MARK, OUTBOUND_MARK, UDP_MARK};

const NFT_PROGRAM: &str = "nft";
const TABLE_NAME: &str = "xudao";
const PREROUTING_CHAIN: &str = "prerouting";
const DIRECT_CHAIN: &str = "direct";
const TCP_ROUTE_TABLE: &str = "2023";
const UDP_ROUTE_TABLE: &str = "2024";
const RULE_PRIORITY: &str = "100";
const UDP_RULE_PRIORITY: &str = "110";

const BYPASS4_SET: &str = "bypass4";
const ADMISSION_CHAIN: &str = "ebpf_admit";
const STRICT_OUTPUT_CHAIN: &str = "strict_output";
const STRICT_EGRESS_CHAIN: &str = "strict_egress";
const TABLE_OWNER: &str = "xudao-datapath";
const TCP_REDIRECT_COMMENT: &str = "xudao local tcp redirect";
// Reserve these label indices across restarts, including builds without
// eBPF. nft's unqualified list test matches ANY bit.
const TCP_LABELS: [u8; 12] = [47, 55, 63, 72, 79, 86, 93, 100, 104, 108, 115, 119];
const ROUTE_PROTOCOL: &str = "242";
const IPV6_ROUTE_METRIC: &str = "1024";

mod fake_ip;
#[cfg(feature = "ebpf")]
mod fast_path;
mod health;
mod local_dns;
#[cfg(feature = "ebpf")]
mod local_tcp;
mod policy;
#[cfg(feature = "ebpf")]
mod socket;
mod status;
#[cfg(feature = "ebpf")]
mod tcp_socket;
#[cfg(feature = "ebpf")]
mod udp_socket;
pub use fake_ip::validate_fake_ip_capture;
use fake_ip::{REAL4, REAL6};
#[cfg(feature = "ebpf")]
pub(crate) use fast_path::{
    FastPathHook, interface_indices, validate_redirect, validate_transport_admission,
};
use health::{Listing, table_listing};
#[cfg(feature = "ebpf")]
pub(crate) use local_tcp::LocalTcpHook;
pub use status::{CaptureStatus, capture_status};
#[cfg(feature = "ebpf")]
pub(crate) use tcp_socket::{TcpSocketCapture, TcpSocketUdp, prepare_tcp_socket};

const BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
];
const BYPASS_V6: &[&str] = &["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

/// The bound TCP and UDP DNS listener endpoints usable by the Linux datapath.
#[derive(Debug, Clone, Copy)]
pub struct DnsListener {
    port: u16,
    tcp: DnsTargets,
    udp: DnsTargets,
}

impl DnsListener {
    /// Use the actual bound address and the TCP and UDP IPV6_V6ONLY values.
    pub fn new(listen: SocketAddr, (tcp_ipv6_only, udp_ipv6_only): (bool, bool)) -> Self {
        let mut tcp = DnsTargets::from_bound_addr(listen, tcp_ipv6_only);
        let mut udp = DnsTargets::from_bound_addr(listen, udp_ipv6_only);
        // Wildcard sockets can bind even with IPv6 disabled on loopback.
        // Check the actual REDIRECT destinations before installing NAT rules.
        for localhost in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            if [tcp, udp].iter().any(|targets| targets.covers(localhost))
                && !loopback_reachable(localhost)
            {
                tcp.remove_loopback(localhost);
                udp.remove_loopback(localhost);
            }
        }
        let listener = Self {
            port: listen.port(),
            tcp,
            udp,
        };
        let DnsRedirect {
            udp_v4,
            udp_v6,
            tcp_v4,
            tcp_v6,
            ..
        } = listener.redirect();
        tracing::info!(
            udp_v4,
            udp_v6,
            tcp_v4,
            tcp_v6,
            "local DNS redirect coverage"
        );
        if !(udp_v4 && udp_v6 && tcp_v4 && tcp_v6) {
            tracing::warn!(
                code = "dns.redirect.unavailable",
                udp_v4,
                udp_v6,
                tcp_v4,
                tcp_v6,
                "local port 53 traffic will be dropped for uncovered families and transports"
            );
        }
        listener
    }

    pub(crate) fn redirect(self) -> DnsRedirect {
        DnsRedirect {
            port: self.port,
            tcp_v4: self.tcp.covers(Ipv4Addr::LOCALHOST.into()),
            tcp_v6: self.tcp.covers(Ipv6Addr::LOCALHOST.into()),
            udp_v4: self.udp.covers(Ipv4Addr::LOCALHOST.into()),
            udp_v6: self.udp.covers(Ipv6Addr::LOCALHOST.into()),
        }
    }

    pub(crate) fn tcp_target(self) -> Option<SocketAddr> {
        self.tcp
            .ipv4
            .or(self.tcp.ipv6)
            .filter(|target| target.port() != 0)
    }

    pub(crate) fn udp_targets(self) -> DnsTargets {
        self.udp
    }
}

fn loopback_reachable(localhost: IpAddr) -> bool {
    UdpSocket::bind((localhost, 0))
        .and_then(|socket| socket.connect(socket.local_addr()?))
        .is_ok()
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DnsTargets {
    pub ipv4: Option<SocketAddr>,
    pub ipv6: Option<SocketAddr>,
}

impl DnsTargets {
    fn from_bound_addr(listen: SocketAddr, ipv6_only: bool) -> Self {
        let port = listen.port();
        match listen.ip() {
            IpAddr::V4(ip) => Self::ipv4(ip, port),
            IpAddr::V6(ip) if ip.is_unspecified() => Self {
                ipv4: (!ipv6_only).then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
                ipv6: Some(SocketAddr::from((Ipv6Addr::LOCALHOST, port))),
            },
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(ip) if !ipv6_only => Self::ipv4(ip, port),
                Some(_) => Self::default(),
                None => Self {
                    ipv4: None,
                    ipv6: Some(listen),
                },
            },
        }
    }

    fn ipv4(ip: Ipv4Addr, port: u16) -> Self {
        let ip = if ip.is_unspecified() {
            Ipv4Addr::LOCALHOST
        } else {
            ip
        };
        Self {
            ipv4: Some(SocketAddr::from((ip, port))),
            ipv6: None,
        }
    }

    pub(crate) fn for_family(self, ipv6: bool) -> Option<SocketAddr> {
        if ipv6 { self.ipv6 } else { self.ipv4 }
    }

    fn covers(self, address: IpAddr) -> bool {
        self.for_family(address.is_ipv6())
            .is_some_and(|target| target.ip() == address)
    }

    fn remove_loopback(&mut self, address: IpAddr) {
        if self.covers(address) {
            if address.is_ipv6() {
                self.ipv6 = None;
            } else {
                self.ipv4 = None;
            }
        }
    }
}

/// DNS destinations eligible for local output REDIRECT, by protocol and family.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DnsRedirect {
    pub port: u16,
    pub tcp_v4: bool,
    pub tcp_v6: bool,
    pub udp_v4: bool,
    pub udp_v6: bool,
}

/// Forwarded TCP can relay across families. For UDP, `None` disables hijack;
/// a missing family inside `Some` must never fall back to ordinary forwarding.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ForwardedDns {
    pub tcp: Option<SocketAddr>,
    pub udp: Option<DnsTargets>,
}

/// Address families covered by bound listeners or their shared local routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Families {
    pub v4: bool,
    pub v6: bool,
}

impl Families {
    pub const V4: Self = Self {
        v4: true,
        v6: false,
    };
    pub const V6: Self = Self {
        v4: false,
        v6: true,
    };
    pub const DUAL: Self = Self { v4: true, v6: true };
}

/// Extra capture settings for the hybrid TCP-TPROXY plus UDP-TUN datapath.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UdpCapture<'a> {
    /// TUN device used as the policy-routing next hop.
    pub device: &'a str,
    /// Require IPv6 UDP policy routing and include IPv6 in the mark rules.
    pub ipv6: bool,
    pub dns_targets: ForwardedDns,
    /// Destinations that must not be captured.
    pub route_exclude: &'a [IpNet],
}

/// Ports of the transparent UDP listeners bound to 127.0.0.1 and optionally ::1.
#[cfg(feature = "ebpf")]
#[derive(Clone, Copy)]
pub(crate) struct SocketCapture<'a> {
    pub v4_port: u16,
    pub v6_port: Option<u16>,
    pub dns_targets: ForwardedDns,
    pub route_exclude: &'a [IpNet],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Routing {
    #[default]
    Hybrid,
    Tun,
    Manual {
        local_tcp: bool,
    },
}

impl Routing {
    pub(crate) fn auto_route(self) -> bool {
        !matches!(self, Self::Manual { .. })
    }

    pub(crate) fn redirect_local(self) -> bool {
        matches!(self, Self::Hybrid | Self::Manual { local_tcp: true })
    }
}

/// Effective `[tun]` switches that change the installed capture rules.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CaptureSwitches {
    pub routing: Routing,
    /// `tun.strict-route`: reject traffic that the installed capture cannot
    /// serve instead of letting it fall through to a direct route.
    pub strict_route: bool,
}

/// Effective `[tun]` include/exclude scopes for the installed capture.
#[derive(Debug, Clone, Default)]
pub(crate) struct CaptureScope {
    pub route_address: Vec<IpNet>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    /// Inclusive UID ranges.
    pub include_uid: Vec<(u32, u32)>,
    pub exclude_uid: Vec<(u32, u32)>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
}

#[derive(Clone, Copy)]
enum Capture<'a> {
    Tcp,
    Tun(UdpCapture<'a>),
    #[cfg(feature = "ebpf")]
    Socket(SocketCapture<'a>),
}

impl<'a> Capture<'a> {
    fn route_exclude(self) -> &'a [IpNet] {
        match self {
            Self::Tcp => &[],
            Self::Tun(udp) => udp.route_exclude,
            #[cfg(feature = "ebpf")]
            Self::Socket(udp) => udp.route_exclude,
        }
    }

    fn hijack_tcp_dns(self) -> bool {
        match self {
            Self::Tcp => false,
            Self::Tun(udp) => udp.dns_targets.tcp.is_some(),
            #[cfg(feature = "ebpf")]
            Self::Socket(udp) => udp.dns_targets.tcp.is_some(),
        }
    }

    fn local_routes(self, tcp: Families) -> Families {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Socket(udp) => Families {
                v4: true,
                v6: tcp.v6 || udp.v6_port.is_some(),
            },
            Self::Tcp | Self::Tun(_) => tcp,
        }
    }

    fn owner(self, routing: Routing) -> String {
        let tun = if let Self::Tun(udp) = self {
            udp.device
        } else {
            ""
        };
        // A stale owner may only remove the policy tables it actually used.
        let routes = match routing {
            Routing::Hybrid => "",
            Routing::Tun => " routes=tun",
            Routing::Manual { local_tcp: false } => " routes=manual",
            Routing::Manual { local_tcp: true } => " routes=manual-local",
        };
        format!("{TABLE_OWNER} pid={} tun={tun}{routes}", std::process::id())
    }
}

pub(crate) struct Guard {
    owner: String,
    handle: Option<u64>,
    fake_ranges: fake_ip::Ranges,
    rules: Vec<health::Rule>,
    local_dns: Option<local_dns::Reservation>,
    routes: Vec<PolicyRoute>,
    // Retain a dormant socket claim until both links and all routes are gone.
    hold_reservation: bool,
    #[cfg(feature = "ebpf")]
    sockets: socket::Mode,
    #[cfg(feature = "ebpf")]
    socket_rules: socket::BaseRules,
    #[cfg(feature = "ebpf")]
    tcp_link: Option<Box<crate::ebpf::TcpSocketLink>>,
    #[cfg(feature = "ebpf")]
    udp_link: Option<Box<crate::ebpf::UdpSocketLink>>,
}

impl Guard {
    #[cfg(feature = "ebpf")]
    pub(crate) fn activate_udp_socket(
        mut self,
        link: crate::ebpf::UdpSocketLink,
    ) -> Result<Self, DataPathError> {
        self.udp_link = Some(Box::new(link));
        self.activate_sockets()
    }

    #[cfg(feature = "ebpf")]
    pub(crate) fn activate_tcp_socket(
        mut self,
        tcp_link: crate::ebpf::TcpSocketLink,
        udp_link: Option<crate::ebpf::UdpSocketLink>,
    ) -> Result<Self, DataPathError> {
        self.tcp_link = Some(Box::new(tcp_link));
        self.udp_link = udp_link.map(Box::new);
        self.activate_sockets()
    }

    #[cfg(feature = "ebpf")]
    fn activate_sockets(self) -> Result<Self, DataPathError> {
        if !self.hold_reservation
            || self.sockets.tcp != self.tcp_link.is_some()
            || self.sockets.udp != self.udp_link.is_some()
        {
            return Err(DataPathError::NftCapture(
                "socket links do not match reserved capture",
            ));
        }
        self.activate()
    }

    fn activate(mut self) -> Result<Self, DataPathError> {
        if self.hold_reservation || self.local_dns.is_some() {
            // An administrator may have activated or replaced the reservation
            // during attachment. Stop potentially active hooks on every error.
            let sockets = self.hold_reservation;
            self.hold_reservation = false;
            let deadline = health::deadline();
            if sockets {
                policy::check(&self.routes, deadline)?;
                #[cfg(feature = "ebpf")]
                {
                    self.check_links()?;
                    self.sockets.recheck(&self, deadline)?;
                }
            }
            if let Some(dns) = &self.local_dns {
                dns.check(deadline)?;
            }
            current_table(deadline)?.check_dormant(&self.owner, self.handle, &self.rules)?;
        }
        run_nft(&format!("add table inet {TABLE_NAME}\n"))?;
        Ok(self)
    }

    pub(crate) fn check_capture(&self) -> Result<(), DataPathError> {
        let deadline = health::deadline();
        current_table(deadline)?.check(&self.owner, self.handle, &self.rules)?;
        if let Some(dns) = &self.local_dns {
            dns.check(deadline)?;
        }
        self.fake_ranges.check(deadline)?;
        policy::check(&self.routes, deadline)?;
        #[cfg(feature = "ebpf")]
        {
            self.check_links()?;
            self.sockets.recheck(self, deadline)?;
        }
        Ok(())
    }

    #[cfg(feature = "ebpf")]
    fn check_links(&self) -> Result<(), DataPathError> {
        if let Some(link) = &self.tcp_link {
            link.check().map_err(DataPathError::TcpSocketLink)?;
        }
        if let Some(link) = &self.udp_link {
            link.check().map_err(DataPathError::UdpSocketLink)?;
        }
        Ok(())
    }

    fn owned_handle(&self) -> Result<Option<u64>, DataPathError> {
        let Some(text) = table_listing(health::deadline())? else {
            return Ok(None);
        };
        let table = Listing::parse(&text)?.table;
        Ok(table
            .owned_by(&self.owner, self.handle)
            .then_some(table.handle))
    }

    #[cfg(feature = "ebpf")]
    fn stop_sockets(&mut self) -> Result<(), DataPathError> {
        let Some(handle) = self.owned_handle()? else {
            // The old hooks are already gone. Never toggle a replacement by name.
            self.hold_reservation = true;
            return Ok(());
        };
        // nft can delete by handle but can only change flags by name. Swap in
        // an empty reservation atomically so a concurrent restart cannot claim
        // the table while TCX and the policy routes are still being removed.
        let batch = format!(
            "delete table inet handle {handle}\n\
             create table inet {TABLE_NAME} {{ flags dormant; comment \"{}\"; }}\n",
            self.owner
        );
        let echo = health::listing(
            NFT_PROGRAM,
            &["-a", "-e", "-j", "-f", "-"],
            Some(&batch),
            16 * 1024,
            health::deadline(),
        )?;
        // Only the transaction echo can identify the new handle without a race.
        let response: Value = serde_json::from_slice(&echo)
            .map_err(|_| DataPathError::NftCapture("invalid nft reservation response"))?;
        let created = response["nftables"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find_map(|item| item["create"]["table"]["handle"].as_u64())
            })
            .ok_or(DataPathError::NftCapture("missing nft reservation handle"))?;
        self.handle = Some(created);
        self.hold_reservation = true;
        Ok(())
    }

    fn release_table(&self) {
        let result = self.owned_handle().and_then(|handle| {
            // A replacement between verification and deletion has a new handle.
            if let Some(handle) = handle {
                run_nft(&format!("delete table inet handle {handle}\n"))?;
            }
            Ok(())
        });
        if let Err(error) = result {
            tracing::warn!(%error, "could not verify or remove owned nftables table");
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(feature = "ebpf")]
        if !self.hold_reservation
            && (self.tcp_link.is_some() || self.udp_link.is_some())
            && let Err(error) = self.stop_sockets()
        {
            tracing::warn!(%error, "could not retain dormant socket reservation");
        }
        // Ordinary capture and a failed reservation swap still require an
        // immediate handle-checked delete before any consumers go away.
        if !self.hold_reservation {
            self.release_table();
        }
        #[cfg(feature = "ebpf")]
        drop((self.tcp_link.take(), self.udp_link.take()));
        policy::remove(&self.routes);
        if self.hold_reservation {
            self.release_table();
        }
    }
}

struct PolicyRoute {
    ipv6: bool,
    udp: bool,
    device: String,
}

impl PolicyRoute {
    fn run(&self, args: &[&str]) -> Result<(), DataPathError> {
        if self.ipv6 {
            run_ip6(args)
        } else {
            run_ip(args)
        }
    }

    fn selectors(&self) -> (u32, &'static str, &'static str) {
        if self.udp {
            (UDP_MARK, UDP_ROUTE_TABLE, UDP_RULE_PRIORITY)
        } else {
            (MARK, TCP_ROUTE_TABLE, RULE_PRIORITY)
        }
    }

    fn prefix(&self) -> &'static str {
        if self.ipv6 { "::/0" } else { "0.0.0.0/0" }
    }

    fn route(&self, command: &str) -> Result<(), DataPathError> {
        let (_, table, _) = self.selectors();
        let prefix = if self.udp { "default" } else { self.prefix() };
        let mut args = vec!["route", command];
        if !self.udp {
            args.push("local");
        }
        args.extend([
            prefix,
            "dev",
            &self.device,
            "table",
            table,
            "proto",
            ROUTE_PROTOCOL,
        ]);
        if self.ipv6 {
            // Pin the kernel default so deletion cannot take a lower-metric route.
            args.extend(["metric", IPV6_ROUTE_METRIC]);
        }
        self.run(&args)
    }

    fn rule(&self, command: &str) -> Result<(), DataPathError> {
        let (mark, table, priority) = self.selectors();
        self.run(&[
            "rule",
            command,
            "fwmark",
            &format!("{mark:#x}/{mark:#x}"),
            "table",
            table,
            "priority",
            priority,
            "protocol",
            ROUTE_PROTOCOL,
        ])
    }

    fn install(&self) -> Result<(), DataPathError> {
        self.route("add")?;
        if let Err(error) = self.rule("add") {
            let _ = self.route("del");
            return Err(error);
        }
        Ok(())
    }
}

fn current_table(deadline: std::time::Instant) -> Result<Listing, DataPathError> {
    let text =
        table_listing(deadline)?.ok_or(DataPathError::NftCapture("inet xudao is missing"))?;
    Listing::parse(&text)
}

#[cfg(feature = "ebpf")]
fn owned_table_handle() -> Result<u64, DataPathError> {
    let table = current_table(health::deadline())?.table;
    if table
        .owner()
        .is_some_and(|(pid, _)| pid == std::process::id())
    {
        Ok(table.handle)
    } else {
        Err(DataPathError::NftOwnership(
            "inet xudao ownership record is missing or has changed".into(),
        ))
    }
}

fn reconcile_table() -> Result<(), DataPathError> {
    let Some(listing) = table_listing(health::deadline())? else {
        return Ok(());
    };
    let table = Listing::parse(&listing)?.table;
    let Some((pid, tun)) = table.owner() else {
        return Err(DataPathError::NftOwnership(
            "inet xudao already exists without an ownership record".into(),
        ));
    };
    if std::path::Path::new(&format!("/proc/{pid}")).exists() {
        return Err(DataPathError::NftOwnership(format!(
            "inet xudao is owned by live PID {pid}"
        )));
    }
    #[cfg(feature = "ebpf")]
    crate::ebpf::reconcile_stale(&listing)
        .map_err(|error| DataPathError::NftOwnership(error.to_string()))?;
    #[cfg(not(feature = "ebpf"))]
    if listing.contains("xudao eBPF") {
        return Err(DataPathError::NftOwnership(
            "a stale eBPF instance requires an eBPF build for reconciliation".into(),
        ));
    }
    // Stop the stale hooks before removing their routes, while retaining the
    // exclusive table reservation until reconciliation finishes.
    run_nft(&format!(
        "add table inet {TABLE_NAME} {{ flags dormant; }}\n"
    ))?;
    // Match the exact routes and routing protocol from the stale owner's
    // record. Other routes in the reserved tables survive reconciliation.
    let routing = table.routing();
    let mut routes = Vec::new();
    for ipv6 in [false, true] {
        if routing == Routing::Hybrid {
            routes.push(PolicyRoute {
                ipv6,
                udp: false,
                device: "lo".into(),
            });
        }
        if routing.auto_route() && !tun.is_empty() {
            routes.push(PolicyRoute {
                ipv6,
                udp: true,
                device: tun.into(),
            });
        }
    }
    policy::remove(&routes);
    run_nft(&format!("delete table inet handle {}\n", table.handle))
}

pub(crate) fn apply(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    tcp: Families,
    udp: Option<UdpCapture<'_>>,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> Result<Guard, DataPathError> {
    prepare_capture(
        port,
        dns,
        block_quic,
        tcp,
        udp.map_or(Capture::Tcp, Capture::Tun),
        None,
        switches,
        scope,
    )?
    .activate()
}

#[cfg(all(feature = "ebpf", test))]
pub(crate) fn apply_udp_socket(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    tcp: Families,
    udp: SocketCapture<'_>,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> Result<Guard, DataPathError> {
    // Exercise nftables fallback delivery without attaching a classifier.
    prepare_udp_socket(port, dns, block_quic, tcp, udp, switches, scope)?.activate()
}

#[cfg(feature = "ebpf")]
pub(crate) fn prepare_udp_socket(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    tcp: Families,
    udp: SocketCapture<'_>,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> Result<Guard, DataPathError> {
    prepare_capture(
        port,
        dns,
        block_quic,
        tcp,
        Capture::Socket(udp),
        None,
        switches,
        scope,
    )
}

fn tcp_labels() -> String {
    TCP_LABELS.map(|bit| bit.to_string()).join(" | ")
}

fn tcp_owner_match() -> String {
    let bits = tcp_labels();
    format!("ct label & ({bits}) == ({bits})")
}

// A confirmed SYN can outlive the table and its listener. Its empty DNAT
// binding skips output_nat even on retransmission. Protect that connection
// on every legacy capture path, including optional socket fallback.
fn install_capture(
    mut batch: String,
    tcp_socket: bool,
    mut install: impl FnMut(&str) -> Result<(), DataPathError>,
) -> Result<bool, DataPathError> {
    if tcp_socket {
        install(&batch)?;
        return Ok(false);
    }
    let base = batch.len();
    let guard = format!(
        "add rule inet {TABLE_NAME} stale_tcp meta l4proto tcp ct direction original {} drop",
        tcp_owner_match()
    );
    batch.push_str(&format!(
        "add chain inet {TABLE_NAME} stale_tcp {{ type filter hook output priority -99; }}\n{guard}\n"
    ));
    match install(&batch) {
        Ok(()) => Ok(true),
        // Without connlabel support this kernel cannot have selected a flow.
        // Retry only a specific rejection of the read-only guard. nft rolls
        // back the entire first batch, including the exclusive table claim.
        Err(DataPathError::CommandFailed { stderr, .. })
            if stderr
                .lines()
                .zip(stderr.lines().skip(1))
                .any(|(message, line)| {
                    message.ends_with("Operation not supported") && line.trim() == guard
                }) =>
        {
            install(&batch[..base])?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_capture(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    families: Families,
    capture: Capture<'_>,
    tcp: Option<TcpRules>,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> Result<Guard, DataPathError> {
    if (port == 0 && switches.routing.redirect_local())
        || (switches.routing.auto_route() && dns.is_some_and(|dns| dns.port == 0))
    {
        return Err(DataPathError::ZeroPort);
    }
    #[cfg(feature = "ebpf")]
    if let Capture::Socket(udp) = capture
        && (udp.v4_port == 0 || udp.v6_port == Some(0))
    {
        return Err(DataPathError::ZeroPort);
    }

    reconcile_table()?;
    let local = if switches.routing == Routing::Hybrid {
        capture.local_routes(families)
    } else {
        Families {
            v4: false,
            v6: false,
        }
    };
    let tcp_socket = tcp.is_some();
    #[cfg(feature = "ebpf")]
    let sockets = socket::Mode {
        tcp: tcp_socket,
        udp: matches!(capture, Capture::Socket(_)),
    };
    #[cfg(feature = "ebpf")]
    let hold_reservation = sockets.tcp || sockets.udp;
    #[cfg(not(feature = "ebpf"))]
    let hold_reservation = false;
    #[cfg(feature = "ebpf")]
    if hold_reservation {
        sockets.check_reservation(local)?;
    }
    let owner = capture.owner(switches.routing);
    // Claim the table exclusively before touching routes. Activate its hooks
    // only once every family they can mark has a policy route and rule.
    let batch = capture_script(
        port,
        dns,
        block_quic,
        families,
        capture,
        tcp.unwrap_or_default(),
        switches,
        scope,
    );
    let mut receipt = Vec::new();
    let local_dns = dns.filter(|_| switches.routing.auto_route());
    let synthetic_only = matches!(switches.routing, Routing::Manual { local_tcp: false })
        && !switches.strict_route
        && !block_quic;
    let stale_guard = install_capture(batch, tcp_socket || synthetic_only, |batch| {
        // Capture the rules from our transaction. A later listing alone could
        // include foreign writes that raced with the dormant table setup.
        if hold_reservation || local_dns.is_some() {
            receipt = nft_batch_output(&["-a", "-e", "-s", "-j", "-f", "-"], batch)?;
            return Ok(());
        }
        run_nft(batch)
    })?;
    let mut guard = Guard {
        owner,
        handle: None,
        fake_ranges: fake_ip::Ranges::default(),
        rules: Vec::new(),
        local_dns: None,
        routes: Vec::new(),
        hold_reservation,
        #[cfg(feature = "ebpf")]
        sockets,
        #[cfg(feature = "ebpf")]
        socket_rules: socket::BaseRules::new(),
        #[cfg(feature = "ebpf")]
        tcp_link: None,
        #[cfg(feature = "ebpf")]
        udp_link: None,
    };

    // Record the dormant base rules before any eBPF scope can add its jumps.
    #[cfg(feature = "ebpf")]
    if hold_reservation {
        let (handle, rules) = socket::base_rules(&receipt, &guard.owner)?;
        guard.handle = Some(handle);
        guard.socket_rules = rules;
    }
    if let Some(dns) = local_dns {
        let (handle, reservation) = local_dns::Reservation::from_echo(
            &receipt,
            &guard.owner,
            dns,
            managed_dns(capture, switches),
        )?;
        guard.handle = Some(handle);
        guard.local_dns = Some(reservation);
    }
    let installed = current_table(health::deadline())?;
    if !installed.table.owned_by(&guard.owner, guard.handle) {
        return Err(DataPathError::NftOwnership(
            "inet xudao changed during setup".into(),
        ));
    }
    guard.handle = Some(installed.table.handle);
    guard.rules = installed.capture_rules(
        capture,
        block_quic,
        switches.strict_route,
        tcp_socket,
        stale_guard,
    )?;
    for (ipv6, needed) in [(false, local.v4), (true, local.v6)] {
        if !needed {
            continue;
        }
        let route = PolicyRoute {
            ipv6,
            udp: false,
            device: "lo".into(),
        };
        route.install()?;
        guard.routes.push(route);
    }
    if switches.routing.auto_route()
        && let Capture::Tun(udp) = capture
    {
        for ipv6 in [false, true] {
            if ipv6 && !udp.ipv6 {
                continue;
            }
            if ipv6 {
                check_ipv6_udp_routing_slot()?;
            }
            let route = PolicyRoute {
                ipv6,
                udp: true,
                device: udp.device.into(),
            };
            route.install()?;
            guard.routes.push(route);
        }
    }
    if hold_reservation {
        // TCX starts consuming requests as soon as a link is attached.
        current_table(health::deadline())?.check_dormant(
            &guard.owner,
            guard.handle,
            &guard.rules,
        )?;
    }
    Ok(guard)
}

fn check_ipv6_udp_routing_slot() -> Result<(), DataPathError> {
    // Foreign routes can take precedence even when adding our default would
    // succeed, for example via a more specific prefix or a lower metric.
    match run_ip_program(Some("-6"), &["route", "show", "table", UDP_ROUTE_TABLE]) {
        Ok(routes) if routes.trim().is_empty() => {}
        Ok(_) => {
            return Err(DataPathError::Ipv6UdpRoutingConflict(format!(
                "table {UDP_ROUTE_TABLE} already contains routes"
            )));
        }
        Err(DataPathError::CommandFailed { stderr, .. })
            if stderr.contains("FIB table does not exist") => {}
        Err(error) => return Err(error),
    }
    let rules = run_ip_program(
        Some("-6"),
        &["-j", "rule", "show", "pref", UDP_RULE_PRIORITY],
    )?;
    let rules: Vec<Value> = serde_json::from_str(&rules).map_err(|error| {
        DataPathError::Ipv6UdpRoutingConflict(format!(
            "cannot inspect rules at priority {UDP_RULE_PRIORITY}: {error}"
        ))
    })?;
    if rules.iter().any(|rule| !rule_excludes_mark(rule, UDP_MARK)) {
        return Err(DataPathError::Ipv6UdpRoutingConflict(format!(
            "a rule at priority {UDP_RULE_PRIORITY} may match mark {UDP_MARK:#x}"
        )));
    }
    Ok(())
}

fn rule_excludes_mark(rule: &Value, candidate: u32) -> bool {
    let Some(rule) = rule.as_object() else {
        return false;
    };
    let matches_mark = match (rule.get("fwmark"), rule.get("fwmask")) {
        (None, None) => true,
        (Some(mark), mask) => {
            let (Some(mark), Some(mask)) =
                (mark_number(mark), mask.map_or(Some(u32::MAX), mark_number))
            else {
                return false;
            };
            ((candidate ^ mark) & mask) == 0
        }
        (None, Some(_)) => return false,
    };
    match rule.get("not") {
        None | Some(Value::Bool(false)) => !matches_mark,
        // iproute2 emits `not: null`. Inversion applies to the whole selector,
        // so a matching mark is sufficient only when no other selector can fail.
        Some(Value::Null | Value::Bool(true)) => {
            matches_mark
                && rule.iter().all(|(field, value)| match field.as_str() {
                    "src" | "dst" => value == "all",
                    "priority" | "fwmark" | "fwmask" | "not" | "table" | "action" | "protocol" => {
                        true
                    }
                    _ => false,
                })
        }
        _ => false,
    }
}

fn mark_number(value: &Value) -> Option<u32> {
    if let Some(text) = value.as_str() {
        return if let Some(hex) = text.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()
        } else {
            text.parse().ok()
        };
    }
    value.as_u64().and_then(|value| value.try_into().ok())
}

#[derive(Default)]
struct TcpRules {
    direct_guard: &'static str,
    loopback: String,
    selection: String,
    extra_chains: String,
}

#[derive(Default)]
struct UdpRules {
    direct_guard: &'static str,
    loopback: String,
    ingress_bypass: String,
    forwarded: String,
    extra_chains: String,
}

#[cfg(test)]
fn script(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    ipv6_tcp: bool,
    capture: Capture<'_>,
) -> String {
    capture_script(
        port,
        dns,
        block_quic,
        Families {
            v4: true,
            v6: ipv6_tcp,
        },
        capture,
        TcpRules::default(),
        CaptureSwitches::default(),
        &CaptureScope::default(),
    )
}

fn managed_dns(capture: Capture<'_>, switches: CaptureSwitches) -> bool {
    switches.routing == Routing::Tun
        && matches!(capture, Capture::Tun(tun) if tun.dns_targets.udp.is_some())
}

#[allow(clippy::too_many_arguments)]
fn capture_script(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    families: Families,
    capture: Capture<'_>,
    tcp: TcpRules,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> String {
    let mut dns_nat = dns_nat_rules(dns);
    let dns_bypass = dns_udp_bypass(dns);
    let tproxy = if switches.routing == Routing::Hybrid {
        tproxy_rules(port, families, capture.hijack_tcp_dns())
    } else {
        String::new()
    };
    let tcp_redirect = if switches.routing.redirect_local() {
        format!("        meta l4proto tcp redirect to :{port} comment \"{TCP_REDIRECT_COMMENT}\"\n")
    } else {
        String::new()
    };
    let direct = direct_rules();
    let owner = capture.owner(switches.routing);
    let v4 = bypass_v4(capture.route_exclude());
    let v6 = bypass_v6(capture.route_exclude());
    let uid_scope = uid_scope_rules(scope);
    let (route_v4, route_v6) = route_scope_rules(scope);
    let local_scope = format!("{uid_scope}{route_v4}{route_v6}");
    let mut forwarded_scope = format!(
        "{}{}{route_v4}{route_v6}",
        interface_scope_rules(scope),
        mac_scope_rules(scope)
    );
    if let (Routing::Manual { local_tcp }, Capture::Tun(tun)) = (switches.routing, capture) {
        return manual_script(
            &owner,
            tun,
            families,
            &v4,
            &v6,
            &local_scope,
            &forwarded_scope,
            switches.strict_route,
            block_quic,
            local_tcp,
            &tcp_redirect,
        );
    }
    let local_dns = dns
        .map(|dns| local_dns::chains(dns, managed_dns(capture, switches)))
        .unwrap_or_default();
    // Built-in LAN bypasses also have replies to non-LAN clients. Keep the
    // original direction eligible for capture, even on established UDP tuples.
    forwarded_scope.push_str("        ct state established ct direction reply return\n");
    let strict_output = if switches.strict_route {
        // With the DNS service absent, plain DNS must keep working or the host
        // loses name resolution entirely. With it present, both output NAT and
        // the UDP route hook handle local DNS before this chain.
        strict_output_chain(&v4, &v6, dns.is_none(), &local_scope, capture, &tcp)
    } else if let (Routing::Tun, Capture::Tun(tun)) = (switches.routing, capture) {
        // A policy lookup can fall through to main even before supervision
        // detects a lost route. Never forward an intercepted stream this way.
        format!(
            "\n    chain {STRICT_EGRESS_CHAIN} {{\n        type filter hook postrouting priority filter; policy accept;\n        meta mark {UDP_MARK:#x} oifname != {{ \"lo\", \"{}\" }} drop\n    }}\n",
            tun.device
        )
    } else {
        String::new()
    };
    let strict_forwarded = if switches.strict_route {
        STRICT_FORWARDED
    } else {
        ""
    };
    let unsupported = fake_ip::unsupported(families, capture);
    let family_return = if !families.v4 {
        "        meta nfproto ipv4 return\n"
    } else if !families.v6 {
        "        meta nfproto ipv6 return\n"
    } else {
        ""
    };

    let quic_prerouting = if block_quic {
        "        meta l4proto udp udp dport 443 drop\n"
    } else {
        ""
    };
    let output_filter = if block_quic {
        format!(
            "\n    chain output_filter {{\n        type filter hook output priority mangle; policy accept;\n        meta mark {MARK:#x} return\n        meta mark {OUTBOUND_MARK:#x} return\n        {REAL4} ip daddr {{ {v4} }} return\n        {REAL6} ip6 daddr {{ {v6} }} return\n{local_scope}        meta l4proto udp udp dport 443 drop\n    }}\n",
        )
    } else {
        String::new()
    };

    let mut udp = UdpRules::default();
    let udp_output = match capture {
        Capture::Tcp => String::new(),
        Capture::Tun(tun) => {
            udp.ingress_bypass = format!("        iifname \"{}\" return\n", tun.device);
            udp.forwarded = dns_prerouting_rules(tun.dns_targets.udp, tun.ipv6, true);
            let mut mark = udp_mark_rule(tun.ipv6, UDP_MARK);
            udp.forwarded.push_str(&format!("        {mark} accept\n"));
            let mut dns_bypass = dns_bypass;
            let mut dns_route = String::new();
            if switches.routing == Routing::Tun {
                // Mark every original segment, including retransmissions and
                // established flows. A reply to an outbound must never loop.
                let family = if tun.ipv6 { "" } else { "meta nfproto ipv4 " };
                let tcp = format!("{family}meta l4proto tcp meta mark set {UDP_MARK:#x}");
                udp.forwarded.push_str(&format!(
                    "        meta l4proto tcp ct direction reply return\n        {tcp} accept\n"
                ));
                dns_bypass.push_str("        meta l4proto tcp tcp dport 53 return\n        meta l4proto tcp ct direction reply return\n");
                mark.push_str(&format!("\n        {tcp}"));
                if let Some(dns) = dns {
                    // NAT sees only the first packet of a tuple. Route each
                    // hijacked query through the TUN even after a restart.
                    for (proto, hijack, v4, v6) in [
                        ("udp", tun.dns_targets.udp.is_some(), dns.udp_v4, dns.udp_v6),
                        ("tcp", tun.dns_targets.tcp.is_some(), dns.tcp_v4, dns.tcp_v6),
                    ] {
                        if !hijack {
                            continue;
                        }
                        for (family, covered) in [("ipv4", v4), ("ipv6", tun.ipv6 && v6)] {
                            let action = if covered {
                                format!("meta mark set {UDP_MARK:#x} return")
                            } else {
                                "drop".into()
                            };
                            dns_route.push_str(&format!("        meta nfproto {family} meta l4proto {proto} th dport 53 ct direction original fib daddr type != local {action}\n"));
                        }
                    }
                    dns_nat.insert_str(0, &format!("        meta mark {UDP_MARK:#x} return\n"));
                }
            }
            udp_output_chain(
                &mark,
                &v4,
                &v6,
                &dns_bypass,
                &local_scope,
                "mangle",
                &dns_route,
            )
        }
        #[cfg(feature = "ebpf")]
        Capture::Socket(socket) => {
            udp = socket.rules();
            // The QUIC drop at mangle must precede rerouting to loopback.
            let mark = udp_mark_rule(socket.v6_port.is_some(), udp_socket::REQUEST);
            let reserved = format!(
                "        meta l4proto udp meta mark {:#x} drop\n",
                udp_socket::REQUEST
            );
            let bypass = format!("{dns_bypass}{}", udp_socket::BYPASS_LOCAL);
            udp_output_chain(
                &mark,
                &v4,
                &v6,
                &bypass,
                &local_scope,
                "mangle + 1",
                &reserved,
            )
        }
    };

    format!(
        r#"create table inet {TABLE_NAME} {{
    flags dormant
    comment "{owner}"

    set {BYPASS4_SET} {{
        type ipv4_addr; flags interval; auto-merge;
        elements = {{ {v4} }}
    }}
{fake_sets}

    chain {ADMISSION_CHAIN} {{
    }}

    chain {DIRECT_CHAIN} {{
{tcp_guard}{direct_guard}{direct}    }}

    chain {PREROUTING_CHAIN} {{
        type filter hook prerouting priority mangle; policy accept;
{tcp_loopback}{loopback}        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{ingress_bypass}        {REAL4} ip daddr @{BYPASS4_SET} return
        {REAL6} ip6 daddr {{ {v6} }} return
{forwarded_scope}{unsupported}{quic_prerouting}{udp_prerouting}{tproxy}{strict_forwarded}    }}

    chain output_nat {{
        type nat hook output priority -100; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{dns_nat}        {REAL4} ip daddr {{ {v4} }} return
        {REAL6} ip6 daddr {{ {v6} }} return
{local_scope}{unsupported}{family_return}{tcp_selection}{tcp_redirect}    }}
{local_dns}{udp_output}{output_filter}{strict_output}{extra_chains}{tcp_chains}}}
"#,
        fake_sets = fake_ip::SETS,
        tcp_guard = tcp.direct_guard,
        tcp_loopback = tcp.loopback,
        tcp_selection = tcp.selection,
        tcp_chains = tcp.extra_chains,
        direct_guard = udp.direct_guard,
        loopback = udp.loopback,
        ingress_bypass = udp.ingress_bypass,
        udp_prerouting = udp.forwarded,
        extra_chains = udp.extra_chains,
    )
}

// Operator routing never creates policy rules or marks packets. When strict
// routing is requested, verify the chosen device after the route lookup.
#[allow(clippy::too_many_arguments)]
fn manual_script(
    owner: &str,
    tun: UdpCapture<'_>,
    families: Families,
    v4: &str,
    v6: &str,
    local_scope: &str,
    forwarded_scope: &str,
    strict: bool,
    block_quic: bool,
    local_tcp: bool,
    tcp_redirect: &str,
) -> String {
    let device = tun.device;
    let unsupported = fake_ip::unsupported(
        Families {
            v4: true,
            v6: tun.ipv6,
        },
        Capture::Tun(tun),
    );
    let bypass = format!(
        r#"        meta mark {OUTBOUND_MARK:#x} return
        {REAL4} ip daddr {{ {v4} }} return
        {REAL6} ip6 daddr {{ {v6} }} return
        ct direction reply return
"#
    );
    let mut script =
        format!("create table inet {TABLE_NAME} {{\n    flags dormant\n    comment \"{owner}\"\n");
    script.push_str(fake_ip::SETS);
    if local_tcp {
        let unavailable = fake_ip::unsupported(families, Capture::Tun(tun));
        // ADR 0039 is an independent local opt-in. Only its misses outside
        // the operator's TUN routes need the local REDIRECT listener.
        script.push_str(&format!(
            r#"
    chain output_nat {{
        type nat hook output priority -100; policy accept;
        oifname "{device}" return
        meta l4proto tcp tcp dport 53 return
{bypass}{local_scope}{unavailable}{tcp_redirect}    }}
"#
        ));
    }
    let quic = if block_quic {
        "        meta l4proto udp udp dport 443 drop\n"
    } else {
        ""
    };
    if block_quic {
        script.push_str(&format!(
            r#"
    chain output_filter {{
        type filter hook output priority mangle; policy accept;
{bypass}{local_scope}{quic}    }}
"#
        ));
    }
    // In non-strict mode only the selected synthetic destinations require
    // the operator's TUN route. Do not change routing for ordinary traffic.
    let ordinary = if strict {
        String::new()
    } else {
        format!("        {REAL4} return\n        {REAL6} return\n")
    };
    let reject = if strict { "reject" } else { "drop" };
    script.push_str(&format!(
        r#"
    chain {STRICT_EGRESS_CHAIN} {{
        type filter hook forward priority filter; policy accept;
        iifname "{device}" return
{bypass}{forwarded_scope}{quic}{ordinary}{unsupported}        oifname "{device}" return
        {reject}
    }}
"#
    ));
    // OUTPUT can still report the original interface after an operator's
    // route hook changes the mark. POSTROUTING sees the final device.
    // Forwarded traffic has already passed the ingress scope above.
    script.push_str(&format!(r#"
    chain {STRICT_OUTPUT_CHAIN} {{
        type filter hook postrouting priority filter; policy accept;
        oifname {{ "lo", "{device}" }} return
        ip daddr 255.255.255.255 return
{bypass}{local_scope}{ordinary}        icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} return
        icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect }} return
        meta skuid >= 0 drop
        fib saddr type local drop
    }}
"#));
    script.push_str("}\n");
    script
}

fn udp_mark_rule(ipv6: bool, mark: u32) -> String {
    let family = if ipv6 { "" } else { "meta nfproto ipv4 " };
    format!("{family}meta l4proto udp meta mark set {mark:#x}")
}

fn udp_output_chain(
    mark: &str,
    v4: &str,
    v6: &str,
    bypass: &str,
    scope: &str,
    priority: &str,
    reserved: &str,
) -> String {
    format!(
        r#"
    chain output_udp {{
        type route hook output priority {priority}; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{reserved}        {REAL4} ip daddr {{ {v4} }} return
        {REAL6} ip6 daddr {{ {v6} }} return
{bypass}{scope}        {mark}
    }}
"#,
    )
}

/// Preserve established DIRECT in either direction before checking new
/// admissions. An unadmitted mark is cleared before ordinary capture.
fn direct_rules() -> String {
    format!(
        "        ct mark & {DIRECT_MARK:#x} == {DIRECT_MARK:#x} accept\n        meta mark {DIRECT_MARK:#x} ct state new jump {ADMISSION_CHAIN}\n        meta mark {DIRECT_MARK:#x} meta mark set 0\n"
    )
}

/// DNS needs a terminal action before the generic local TCP redirect.
fn dns_nat_rules(dns: Option<DnsRedirect>) -> String {
    let Some(dns) = dns else {
        return "        meta l4proto tcp th dport 53 return\n".to_string();
    };

    let redirect = format!("redirect to :{}", dns.port);
    let mut rules = String::new();
    for (family, protocol, eligible) in [
        ("ipv4", "udp", dns.udp_v4),
        ("ipv4", "tcp", dns.tcp_v4),
        ("ipv6", "udp", dns.udp_v6),
        ("ipv6", "tcp", dns.tcp_v6),
    ] {
        let action = if eligible { &redirect } else { "drop" };
        rules.push_str(&format!(
            "        meta nfproto {family} meta l4proto {protocol} th dport 53 {action}\n"
        ));
    }
    rules
}

/// Local UDP/53 must leave the route-output chain before the generic UDP mark
/// so output NAT or the main route can handle it. DNS replies also use the
/// main route.
fn dns_udp_bypass(dns: Option<DnsRedirect>) -> String {
    match dns {
        Some(dns) => format!(
            "        meta nfproto ipv4 meta l4proto udp udp dport 53 return\n        meta nfproto ipv6 meta l4proto udp udp dport 53 return\n        meta l4proto udp udp dport {dns_port} fib daddr type local return\n        meta l4proto udp ct direction reply udp sport 53 return\n",
            dns_port = dns.port
        ),
        None => "        meta l4proto udp udp dport 53 return\n        meta l4proto udp ct direction reply udp sport 53 return\n".to_string(),
    }
}

/// An established UDP tuple can carry more original-direction queries. Only
/// conntrack's reply direction distinguishes the two legs of a 53-to-53 flow.
fn dns_prerouting_rules(targets: Option<DnsTargets>, ipv6: bool, tun: bool) -> String {
    let mut rules =
        "        meta l4proto udp ct direction reply udp sport 53 udp dport != 53 return\n"
            .to_string();
    let Some(targets) = targets else {
        rules.push_str("        meta l4proto udp udp dport 53 return\n");
        return rules;
    };
    rules.push_str("        meta l4proto udp udp dport 53 ct direction reply return\n");
    let capture = format!("meta mark set {UDP_MARK:#x} accept");
    for (family, eligible) in [
        ("ipv4", targets.ipv4.is_some()),
        ("ipv6", ipv6 && targets.ipv6.is_some()),
    ] {
        if eligible && !tun {
            // The family's ordinary UDP TPROXY rule also handles these queries.
            continue;
        }
        let action = if eligible { &capture } else { "drop" };
        rules.push_str(&format!(
            "        meta nfproto {family} meta l4proto udp udp dport 53 {action}\n"
        ));
    }
    rules
}

/// TPROXY rules in an `inet` table need an explicit address family; a bare
/// `tproxy to` is IPv4-only and silently leaves IPv6 traffic uncaptured.
fn tproxy_rules(port: u16, families: Families, hijack_dns: bool) -> String {
    let mut rules = String::new();
    if hijack_dns {
        rules.push_str("        meta l4proto tcp tcp dport 53 ct direction reply return\n");
    }
    if families.v4 {
        rules.push_str(&format!(
            "        meta nfproto ipv4 meta l4proto tcp meta mark set {MARK:#x} tproxy ip to :{port} accept\n"
        ));
    }
    if families.v6 {
        rules.push_str(&format!(
            "        meta nfproto ipv6 meta l4proto tcp meta mark set {MARK:#x} tproxy ip6 to :{port} accept\n"
        ));
    }
    if hijack_dns {
        // A missing family or a failed TPROXY lookup falls through instead of accepting.
        rules.push_str("        meta l4proto tcp tcp dport 53 drop\n");
    }
    rules
}

/// `tun.strict-route` tail for forwarded traffic.
///
/// Capture rules accept every flow they serve before this point, and the
/// deliberate bypasses (marks, the TUN ingress, and excluded destinations)
/// return first. Established and related replies keep their path; any other
/// packet would leave through a foreign route, so it fails closed.
const STRICT_FORWARDED: &str = concat!(
    "        fib daddr type local return\n",
    "        ip daddr 255.255.255.255 return\n",
    "        ct state established,related return\n",
    "        reject\n",
);

/// Locally generated traffic the capture could not redirect or mark.
///
/// Runs after output NAT and the UDP route hook, so redirected TCP and marked
/// UDP already belong to the hybrid. Loopback and local delivery, LAN,
/// multicast, DNS, excluded destinations, proxy egress and established or
/// related replies keep their path. Everything else (ICMP echo, other
/// protocols, and new TCP/UDP in an uncaptured family) is rejected instead of
/// leaking out of the main routing table.
fn strict_output_chain(
    v4: &str,
    v6: &str,
    allow_dns: bool,
    scope: &str,
    capture: Capture<'_>,
    _tcp: &TcpRules,
) -> String {
    let dns = if allow_dns {
        "        meta l4proto { tcp, udp } th dport 53 return\n"
    } else {
        ""
    };
    // Postrouting sees the actual device for both local and forwarded packets.
    // Match only exact capture marks. Socket request marks have their own
    // postrouting guards, and unrelated marks can share the policy mask.
    let mut requests = String::new();
    let tun_guard = match capture {
        Capture::Tun(tun) => {
            requests.push_str(&format!("        meta mark {UDP_MARK:#x} return\n"));
            format!(
                "        meta mark {UDP_MARK:#x} oifname != \"{}\" drop\n",
                tun.device
            )
        }
        #[cfg(feature = "ebpf")]
        Capture::Socket(_) => {
            requests.push_str(&format!(
                "        meta l4proto udp meta mark {:#x} return\n",
                udp_socket::REQUEST
            ));
            String::new()
        }
        Capture::Tcp => String::new(),
    };
    #[cfg(feature = "ebpf")]
    if !_tcp.selection.is_empty() {
        requests.push_str(&format!(
            "        meta l4proto tcp meta mark {:#x} return\n",
            tcp_socket::REQUEST_MARK
        ));
    }
    format!(
        r#"
    chain {STRICT_OUTPUT_CHAIN} {{
        type filter hook output priority 0; policy accept;
        meta mark {MARK:#x} return
{requests}        meta mark {OUTBOUND_MARK:#x} return
        ct mark & {DIRECT_MARK:#x} == {DIRECT_MARK:#x} return
        oifname "lo" return
        fib daddr type local return
        ip daddr 255.255.255.255 return
        {REAL4} ip daddr {{ {v4} }} return
        {REAL6} ip6 daddr {{ {v6} }} return
{scope}{dns}        icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} return
        icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect }} return
        ct state established,related return
        reject
    }}

    chain {STRICT_EGRESS_CHAIN} {{
        type filter hook postrouting priority filter; policy accept;
        oifname "lo" return
        meta mark {MARK:#x} drop
{tun_guard}    }}
"#
    )
}

fn uid_set(ranges: &[(u32, u32)]) -> String {
    ranges
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// UID selection for locally generated traffic. An include list bypasses every
/// UID outside it; an exclude list bypasses its members. Include is applied
/// first, matching the reference order.
fn uid_scope_rules(scope: &CaptureScope) -> String {
    let mut rules = String::new();
    if !scope.include_uid.is_empty() {
        rules.push_str(&format!(
            "        meta skuid != {{ {} }} return\n",
            uid_set(&scope.include_uid)
        ));
    }
    if !scope.exclude_uid.is_empty() {
        rules.push_str(&format!(
            "        meta skuid {{ {} }} return\n",
            uid_set(&scope.exclude_uid)
        ));
    }
    rules
}

fn interface_set(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Ingress interface selection for forwarded traffic. Local output has no
/// input interface and is governed by the UID scope instead.
fn interface_scope_rules(scope: &CaptureScope) -> String {
    let mut rules = String::new();
    if !scope.include_interface.is_empty() {
        rules.push_str(&format!(
            "        iifname != {{ {} }} return\n",
            interface_set(&scope.include_interface)
        ));
    }
    if !scope.exclude_interface.is_empty() {
        rules.push_str(&format!(
            "        iifname {{ {} }} return\n",
            interface_set(&scope.exclude_interface)
        ));
    }
    rules
}

fn mac_set(addresses: &[[u8; 6]]) -> String {
    addresses
        .iter()
        .map(|address| {
            address
                .iter()
                .map(|octet| format!("{octet:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Source MAC selection for forwarded Ethernet traffic. Non-Ethernet ingress is
/// left to the other gates when an include list is configured.
fn mac_scope_rules(scope: &CaptureScope) -> String {
    let mut rules = String::new();
    if !scope.include_mac_address.is_empty() {
        rules.push_str("        meta iiftype != ether return\n");
        rules.push_str(&format!(
            "        ether saddr != {{ {} }} return\n",
            mac_set(&scope.include_mac_address)
        ));
    }
    if !scope.exclude_mac_address.is_empty() {
        rules.push_str(&format!(
            "        ether saddr {{ {} }} return\n",
            mac_set(&scope.exclude_mac_address)
        ));
    }
    rules
}

/// Destination inclusion. Families without entries stay unrestricted.
fn route_scope_rules(scope: &CaptureScope) -> (String, String) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for network in &scope.route_address {
        match network {
            IpNet::V4(network) => v4.push(network.to_string()),
            IpNet::V6(network) => v6.push(network.to_string()),
        }
    }
    let lines = |networks: &[String]| {
        if networks.is_empty() {
            String::new()
        } else {
            format!("        ip daddr != {{ {} }} return\n", networks.join(", "))
        }
    };
    let lines6 = |networks: &[String]| {
        if networks.is_empty() {
            String::new()
        } else {
            format!(
                "        ip6 daddr != {{ {} }} return\n",
                networks.join(", ")
            )
        }
    };
    (lines(&v4), lines6(&v6))
}

fn bypass_v4(exclude: &[IpNet]) -> String {
    let mut set: Vec<String> = BYPASS_V4.iter().map(|net| (*net).to_string()).collect();
    for network in exclude {
        if let IpNet::V4(network) = network {
            set.push(network.to_string());
        }
    }
    set.join(", ")
}

fn bypass_v6(exclude: &[IpNet]) -> String {
    let mut set: Vec<String> = BYPASS_V6.iter().map(|net| (*net).to_string()).collect();
    for network in exclude {
        if let IpNet::V6(network) = network {
            set.push(network.to_string());
        }
    }
    set.join(", ")
}

fn run_nft(script: &str) -> Result<(), DataPathError> {
    run_nft_batch(&["-f", "-"], script)
}

fn run_nft_batch(args: &[&str], script: &str) -> Result<(), DataPathError> {
    nft_batch_output(args, script).map(drop)
}

fn nft_batch_output(args: &[&str], script: &str) -> Result<Vec<u8>, DataPathError> {
    let mut child = Command::new(NFT_PROGRAM)
        .env("LC_ALL", "C")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| DataPathError::Command {
            program: "nft",
            args: args.join(" "),
            source,
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program: "nft",
            args: args.join(" "),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output.stdout)
}

/// nft reports missing tables or chains with this message. Under `LC_ALL=C` it
/// is stable and lets cleanup treat "already gone" as success.
fn is_missing_object(stderr: &str) -> bool {
    stderr.contains("No such file or directory")
}

#[cfg(feature = "ebpf")]
fn nft_command<S: AsRef<OsStr>>(args: &[S]) -> Result<Output, DataPathError> {
    Command::new(NFT_PROGRAM)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|source| DataPathError::Command {
            program: NFT_PROGRAM,
            args: display_nft_args(args),
            source,
        })
}

#[cfg(feature = "ebpf")]
fn display_nft_args<S: AsRef<OsStr>>(args: &[S]) -> String {
    let mut display = String::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            display.push(' ');
        }
        display.push_str(&arg.as_ref().to_string_lossy());
    }
    display
}

pub(crate) fn run_ip(args: &[&str]) -> Result<(), DataPathError> {
    run_ip_program(None, args).map(|_| ())
}

fn run_ip6(args: &[&str]) -> Result<(), DataPathError> {
    run_ip_program(Some("-6"), args).map(|_| ())
}

fn run_ip_program(family: Option<&str>, args: &[&str]) -> Result<String, DataPathError> {
    let mut command = Command::new("ip");
    command.env("LC_ALL", "C");
    if let Some(family) = family {
        command.arg(family);
    }
    let output = command
        .args(args)
        .output()
        .map_err(|source| DataPathError::Command {
            program: "ip",
            args: display_args(family, args),
            source,
        })?;

    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program: "ip",
            args: display_args(family, args),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn display_args(family: Option<&str>, args: &[&str]) -> String {
    let mut display = String::new();
    if let Some(family) = family {
        display.push_str(family);
        display.push(' ');
    }
    display.push_str(&args.join(" "));
    display
}

#[cfg(test)]
mod tests {
    use super::Capture::{Tcp, Tun};
    use super::*;

    fn capture() -> UdpCapture<'static> {
        UdpCapture {
            device: "xudao0",
            ipv6: true,
            dns_targets: ForwardedDns {
                tcp: None,
                udp: Some(DnsTargets::from_bound_addr(
                    "127.0.0.1:1053".parse().expect("DNS"),
                    false,
                )),
            },
            route_exclude: &[],
        }
    }

    pub(super) fn dns(port: u16, ipv6: bool) -> DnsRedirect {
        DnsRedirect {
            port,
            tcp_v4: true,
            udp_v4: true,
            tcp_v6: ipv6,
            udp_v6: ipv6,
        }
    }

    #[cfg(feature = "ebpf")]
    pub(super) fn packets(comment: &str) -> u64 {
        let listing = nft_command(&["-j", "list", "ruleset"]).unwrap();
        assert!(listing.status.success());
        let nft: Value = serde_json::from_slice(&listing.stdout).unwrap();
        let counts: Vec<_> = nft["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| &item["rule"])
            .filter(|rule| rule["comment"] == comment)
            .map(|rule| {
                rule["expr"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|stmt| stmt["counter"]["packets"].as_u64())
                    .unwrap()
            })
            .collect();
        assert!(!counts.is_empty(), "{comment}");
        counts.iter().sum()
    }

    pub(super) fn chain_body<'a>(script: &'a str, chain: &str) -> &'a str {
        let needle = format!("chain {chain} ");
        let start = script.find(&needle).expect("chain present");
        let rest = &script[start..];
        let end = rest.find("\n    }").expect("chain end");
        &rest[..end]
    }

    #[cfg(feature = "ebpf")]
    #[test]
    #[ignore = "requires sudo -n unshare -n with XUDAO_UDP_SOCKET_NETNS=1"]
    fn netns_udp_socket_reservation_lifetime() {
        assert_eq!(std::env::var("XUDAO_UDP_SOCKET_NETNS").as_deref(), Ok("1"));
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        run_ip(&["link", "set", "lo", "up"]).unwrap();
        let prepare = || {
            prepare_udp_socket(
                7891,
                None,
                false,
                Families::V4,
                SocketCapture {
                    v4_port: 34567,
                    v6_port: Some(34568),
                    dns_targets: ForwardedDns::default(),
                    route_exclude: &[],
                },
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
        };
        let listing = || table_listing(health::deadline()).unwrap();
        let dormant = |guard: &Guard| {
            assert_eq!(guard.owned_handle().unwrap(), guard.handle);
            assert!(matches!(
                guard.check_capture(),
                Err(DataPathError::NftCapture("table is dormant"))
            ));
            assert_eq!(guard.routes.len(), 2);
            policy::check(&guard.routes, health::deadline()).unwrap();
        };
        let prepared = prepare();
        dormant(&prepared);
        drop(prepared);
        assert!(listing().is_none());
        let mode = socket::Mode {
            tcp: false,
            udp: true,
        };
        mode.check_reservation(Families::DUAL).unwrap();

        let mut active = prepare().activate().unwrap();
        active.check_capture().unwrap();
        let original = active.handle;
        active.stop_sockets().unwrap();
        assert_ne!(active.handle, original);
        dormant(&active);
        drop(active);
        assert!(listing().is_none());
        mode.check_reservation(Families::DUAL).unwrap();

        // A restored table can copy our exact comment, but not our handle.
        for shutdown in [false, true] {
            let guard = prepare();
            let mut guard = if shutdown {
                guard.activate().unwrap()
            } else {
                guard
            };
            let flags = if shutdown { "" } else { "flags dormant;" };
            run_nft(&format!(
                "delete table inet xudao\ncreate table inet xudao {{ {flags} comment \"{}\"; }}\n",
                guard.owner
            ))
            .unwrap();
            let replacement = listing().unwrap();
            if shutdown {
                guard.stop_sockets().unwrap();
                drop(guard);
            } else {
                assert!(matches!(
                    guard.activate(),
                    Err(DataPathError::NftOwnership(_))
                ));
            }
            assert_eq!(listing().unwrap(), replacement);
            run_nft("delete table inet xudao\n").unwrap();
            mode.check_reservation(Families::DUAL).unwrap();
        }
    }

    #[test]
    fn disjoint_ipv6_priority_rules_use_the_exact_udp_mark() {
        use serde_json::json;

        for (rule, disjoint) in [
            (json!({"fwmark": "0x4"}), true),
            (
                json!({"fwmark": "0x4", "fwmask": "0x6", "iif": "wan"}),
                true,
            ),
            (json!({"fwmark": "0x6", "fwmask": "0x2"}), false),
            (json!({"fwmark": "0x4", "fwmask": "0"}), false),
            (json!({"fwmark": 4, "fwmask": 6, "not": null}), false),
            (
                json!({"fwmark": 2, "fwmask": 2, "not": null, "src": "all", "table": "main"}),
                true,
            ),
            (
                json!({"fwmark": 2, "fwmask": 2, "not": true, "src": "2001:db8::", "srclen": 64}),
                false,
            ),
            (
                json!({"fwmark": 2, "fwmask": 2, "not": null, "iif": "wan"}),
                false,
            ),
            (json!({"fwmark": 4, "fwmask": "invalid"}), false),
            (json!({"fwmark": 4, "not": "unknown"}), false),
            (json!({"src": "all", "table": "main"}), false),
        ] {
            assert_eq!(rule_excludes_mark(&rule, UDP_MARK), disjoint, "{rule}");
        }
    }

    #[test]
    fn only_unsupported_connlabels_can_omit_the_legacy_guard() {
        let base = script(7891, None, false, true, Tcp);
        for (socket, reason, expected_retry) in [
            (false, "Operation not supported", true),
            (false, "Operation not permitted", false),
            (false, "No buffer space available", false),
            (true, "Operation not supported", false),
        ] {
            let mut calls = 0;
            let result = install_capture(base.clone(), socket, |batch| {
                calls += 1;
                if calls > 1 {
                    assert_eq!(batch, base);
                    return Ok(());
                }
                let line = batch.lines().last().unwrap();
                if !socket {
                    assert!(line.contains(&tcp_owner_match()));
                    assert!(!line.contains("ct mark"));
                }
                Err(DataPathError::CommandFailed {
                    program: NFT_PROGRAM,
                    args: "-f -".into(),
                    stderr: format!("Error: Could not process rule: {reason}\n{line}\n^^^^"),
                })
            });
            assert_eq!(matches!(result, Ok(false)), expected_retry);
            assert_eq!(calls, if expected_retry { 2 } else { 1 });
        }
    }

    #[test]
    fn mark_values_do_not_collide() {
        let marks = [MARK, UDP_MARK, OUTBOUND_MARK, DIRECT_MARK];
        for (index, mark) in marks.iter().enumerate() {
            assert!(mark.is_power_of_two(), "{mark:#x} must be one bit");
            for other in &marks[index + 1..] {
                assert_eq!(mark & other, 0, "{mark:#x} overlaps {other:#x}");
            }
        }
    }

    #[test]
    fn direct_mark_has_no_policy_route() {
        // `apply` installs fwmark policy routes only for these marks. A direct
        // packet must use the normal routing table, so DIRECT_MARK must stay
        // out of this list. Keep it in sync with the `ip rule add fwmark`
        // calls in `apply`.
        let policy_route_marks = [MARK, UDP_MARK];
        assert!(!policy_route_marks.contains(&DIRECT_MARK));
    }

    #[test]
    fn direct_chain_matches_adr_semantics_and_is_unreachable() {
        let script = script(7891, Some(dns(1053, false)), true, true, Tun(capture()));
        let direct = chain_body(&script, "direct");

        let existing = direct
            .find("ct mark & 0x8 == 0x8 accept")
            .expect("existing direct conntrack bypass");
        let activation = direct
            .find("meta mark 0x8 ct state new jump ebpf_admit")
            .expect("new-flow direct activation");
        assert!(existing < activation);
        assert!(direct.contains("meta mark 0x8 meta mark set 0"));
        // `return` would only resume the caller chain and fall through to the
        // TPROXY/UDP capture rules after the jump.
        assert!(!direct.contains("return"));

        // The loader owns activation: the generated table must not jump to
        // the direct chain before eBPF attached successfully.
        assert!(!script.contains("jump direct"));

        // Chains must be defined before any rule can reference them, and the
        // existing prerouting rule order must not change.
        let direct_pos = script.find("chain direct {").expect("direct chain defined");
        let prerouting_pos = script
            .find("chain prerouting {")
            .expect("prerouting chain defined");
        assert!(direct_pos < prerouting_pos);

        let prerouting = chain_body(&script, "prerouting");
        let rules = prerouting
            .split_once("policy accept;")
            .expect("prerouting hook")
            .1;
        let first_rule = rules
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .expect("prerouting rule");
        assert_eq!(first_rule, "meta mark 0x1 return");
    }

    #[test]
    fn missing_nft_tables_are_treated_as_absent() {
        assert!(is_missing_object(
            "Error: No such file or directory; did you mean table 'xudao' in family inet?"
        ));
        assert!(!is_missing_object("Error: Permission denied"));
        assert!(!is_missing_object(""));
    }

    #[test]
    fn outbound_mark_bypasses_every_capture_chain() {
        let script = script(7891, Some(dns(1053, false)), true, true, Tun(capture()));
        for chain in ["prerouting", "output_nat", "output_filter", "output_udp"] {
            let body = chain_body(&script, chain);
            assert!(
                body.contains("meta mark 0x4 return"),
                "chain {chain} must bypass outbound traffic: {body}"
            );
        }

        let prerouting = chain_body(&script, "prerouting");
        let bypass = prerouting
            .find("meta mark 0x4 return")
            .expect("outbound bypass");
        let v6_tproxy = prerouting
            .find("tproxy ip6 to :7891")
            .expect("IPv6 TPROXY rule");
        assert!(bypass < v6_tproxy);

        let output_udp = chain_body(&script, "output_udp");
        let bypass = output_udp
            .find("meta mark 0x4 return")
            .expect("outbound bypass");
        let udp_mark = output_udp
            .find("meta mark set 0x2")
            .expect("UDP capture mark");
        assert!(bypass < udp_mark);
    }

    #[test]
    fn script_contains_expected_tcp_rules() {
        let script = script(7891, Some(dns(1053, false)), true, true, Tcp);
        assert!(script.contains("tproxy ip to :7891"));
        assert!(script.contains("tproxy ip6 to :7891"));
        assert!(script.contains("redirect to :7891"));
        assert!(script.contains("redirect to :1053"));
        assert!(script.contains("meta mark 0x1 return"));
        assert!(script.contains("meta mark 0x4 return"));
        assert!(script.contains("udp dport 443 drop"));
        assert!(!script.contains("meta mark set 0x2"));
    }

    #[test]
    fn ipv6_tcp_capture_applies_bypass_sets_before_capture() {
        let script = script(7891, Some(dns(1053, false)), false, true, Tun(capture()));
        let prerouting = chain_body(&script, "prerouting");
        let output_nat = chain_body(&script, "output_nat");

        assert!(prerouting.contains("meta nfproto ipv4 meta l4proto tcp"));
        assert!(prerouting.contains("tproxy ip6 to :7891 accept"));
        assert!(!output_nat.contains("meta nfproto ipv6 return"));
        assert!(output_nat.contains("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return"));

        let bypass = prerouting
            .find("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return")
            .expect("IPv6 bypass set");
        let tproxy = prerouting
            .find("tproxy ip6 to :7891")
            .expect("IPv6 TPROXY rule");
        assert!(bypass < tproxy);

        let bypass = output_nat
            .find("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return")
            .expect("IPv6 bypass set");
        let redirect = output_nat
            .find("meta l4proto tcp redirect to :7891")
            .expect("TCP redirect");
        assert!(bypass < redirect);
    }

    #[test]
    fn ipv4_only_capture_keeps_ipv6_uncaptured() {
        let script = script(7891, Some(dns(1053, false)), false, false, Tun(capture()));
        let prerouting = chain_body(&script, "prerouting");
        let output_nat = chain_body(&script, "output_nat");

        assert!(prerouting.contains("tproxy ip to :7891"));
        assert!(!prerouting.contains("tproxy ip6"));
        assert!(output_nat.contains("meta nfproto ipv6 return"));
    }

    #[test]
    fn ipv6_only_tcp_keeps_dns_and_udp_capture_independent() {
        let tun = Tun(UdpCapture {
            dns_targets: ForwardedDns {
                tcp: Some("127.0.0.1:1053".parse().unwrap()),
                ..capture().dns_targets
            },
            ..capture()
        });
        for backend in [Tcp, tun] {
            let rules = capture_script(
                7891,
                Some(dns(1053, true)),
                false,
                Families::V6,
                backend,
                TcpRules::default(),
                CaptureSwitches::default(),
                &CaptureScope::default(),
            );
            let pre = chain_body(&rules, "prerouting");
            let nat = chain_body(&rules, "output_nat");
            assert!(!pre.contains("tproxy ip to :7891"));
            assert!(pre.contains("tproxy ip6 to :7891"));
            let (before, after) = nat.split_once("meta nfproto ipv4 return").unwrap();
            for protocol in ["tcp", "udp"] {
                assert!(before.contains(&format!(
                    "meta nfproto ipv4 meta l4proto {protocol} th dport 53 redirect to :1053"
                )));
            }
            assert!(after.contains("meta l4proto tcp redirect to :7891"));
            assert_eq!(backend.local_routes(Families::V6), Families::V6);
            if matches!(backend, Tun(_)) {
                assert!(pre.contains("tcp dport 53 drop"));
                assert!(
                    chain_body(&rules, "output_udp").contains("meta l4proto udp meta mark set 0x2")
                );
            }
        }
    }

    #[test]
    fn ipv6_dns_without_a_local_listener_drops_before_generic_capture() {
        let script = script(7891, Some(dns(1053, false)), false, true, Tun(capture()));
        let output_nat = chain_body(&script, "output_nat");
        let output_udp = chain_body(&script, "output_udp");

        assert!(!output_nat.contains("meta nfproto ipv6 meta l4proto tcp th dport 53 redirect"));
        assert!(output_nat.contains("meta nfproto ipv6 meta l4proto udp th dport 53 drop"));
        let dns_drop = output_nat
            .find("meta nfproto ipv6 meta l4proto tcp th dport 53 drop")
            .expect("IPv6 TCP DNS drop");
        let redirect = output_nat
            .find("meta l4proto tcp redirect to :7891")
            .expect("TCP redirect");
        assert!(dns_drop < redirect);

        let dns_bypass = output_udp
            .find("meta nfproto ipv6 meta l4proto udp udp dport 53 return")
            .expect("local IPv6 DNS bypass");
        let udp_mark = output_udp
            .find("meta l4proto udp meta mark set 0x2")
            .expect("UDP mark");
        assert!(dns_bypass < udp_mark);
    }

    #[test]
    fn forwarded_dns_preserves_exclusions_and_only_exempts_replies_on_port_53() {
        let excludes = [
            "203.0.113.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let dns_targets = ForwardedDns {
            tcp: Some("127.0.0.1:1053".parse().unwrap()),
            ..capture().dns_targets
        };
        let tun = Tun(UdpCapture {
            dns_targets,
            route_exclude: &excludes,
            ..capture()
        });
        let rules = script(7891, Some(dns(1053, false)), false, false, tun);
        let pre = chain_body(&rules, "prerouting");
        let (before, queries) = pre
            .split_once("udp dport 53 ct direction reply return")
            .unwrap();
        assert!(before.contains("meta mark 0x1 return"));
        assert!(before.contains("meta mark 0x4 return"));
        assert!(before.contains("ip daddr @bypass4 return"));
        assert!(rules.contains("203.0.113.0/24"));
        assert!(before.contains("2001:db8::/32"));
        assert!(before.contains("ct direction reply udp sport 53 udp dport != 53 return"));
        assert!(!pre.contains("udp sport 53 return"));
        assert!(!pre.contains("udp dport 53 return"));
        assert!(!pre.contains("ct state established return"));
        let (dns, _) = queries
            .split_once("meta l4proto udp meta mark set 0x2 accept")
            .unwrap();
        assert!(
            dns.contains(
                "meta nfproto ipv4 meta l4proto udp udp dport 53 meta mark set 0x2 accept"
            )
        );
        assert!(dns.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 drop"));
        let (replies, missed) = queries.split_once("tproxy ip to :7891 accept").unwrap();
        assert!(replies.contains("tcp dport 53 ct direction reply return"));
        assert!(!missed.contains("tproxy ip6 to :7891"));
        assert!(missed.contains("tcp dport 53 drop"));
    }

    #[test]
    fn udp_hijack_distinguishes_disabled_from_missing_targets_and_routes() {
        let dual = DnsTargets::from_bound_addr("[::]:1053".parse().unwrap(), false);
        for tun in [true, false] {
            let disabled = dns_prerouting_rules(None, true, tun);
            assert!(disabled.contains("udp dport 53 return"));
            assert!(!disabled.contains("drop"));
            let missing = dns_prerouting_rules(Some(DnsTargets::default()), true, tun);
            assert_eq!(missing.matches("udp dport 53 drop").count(), 2);
            let no_v6 = dns_prerouting_rules(Some(dual), false, tun);
            assert!(no_v6.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 drop"));
            let covered = dns_prerouting_rules(Some(dual), true, tun);
            assert!(!covered.contains("drop"));
            assert!(!covered.contains("udp dport 53 return"));
        }
    }

    #[test]
    fn ipv6_dns_is_redirected_only_with_an_ipv6_listener() {
        let capture = UdpCapture {
            dns_targets: ForwardedDns {
                tcp: None,
                udp: Some(DnsTargets::from_bound_addr(
                    "[::]:1053".parse().expect("DNS"),
                    false,
                )),
            },
            ..capture()
        };
        let script = script(7891, Some(dns(1053, true)), false, true, Tun(capture));
        let output_nat = chain_body(&script, "output_nat");
        let prerouting = chain_body(&script, "prerouting");

        assert!(
            output_nat.contains("meta nfproto ipv6 meta l4proto udp th dport 53 redirect to :1053")
        );
        assert!(
            output_nat.contains("meta nfproto ipv6 meta l4proto tcp th dport 53 redirect to :1053")
        );
        assert!(
            prerouting.contains(
                "meta nfproto ipv6 meta l4proto udp udp dport 53 meta mark set 0x2 accept"
            )
        );
        assert!(!prerouting.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 return"));
    }

    #[test]
    fn dns_targets_follow_bound_address_and_socket_mode() {
        for (listen, ipv6_only, v4, v6) in [
            ("0.0.0.0:1053", false, Some("127.0.0.1:1053"), None),
            ("127.0.0.2:1053", false, Some("127.0.0.2:1053"), None),
            ("[::1]:1053", false, None, Some("[::1]:1053")),
            ("[::]:1053", true, None, Some("[::1]:1053")),
            (
                "[::]:1053",
                false,
                Some("127.0.0.1:1053"),
                Some("[::1]:1053"),
            ),
            (
                "[::ffff:127.0.0.1]:1053",
                false,
                Some("127.0.0.1:1053"),
                None,
            ),
            (
                "[2001:db8::1]:1053",
                false,
                None,
                Some("[2001:db8::1]:1053"),
            ),
        ] {
            let targets = DnsTargets::from_bound_addr(listen.parse().expect("listener"), ipv6_only);
            assert_eq!(
                targets.ipv4,
                v4.map(|addr| addr.parse().expect("v4")),
                "{listen}"
            );
            assert_eq!(
                targets.ipv6,
                v6.map(|addr| addr.parse().expect("v6")),
                "{listen}"
            );
        }
    }

    #[test]
    fn local_dns_uses_each_transport_and_precedes_generic_tcp_capture() {
        let dns = DnsRedirect {
            port: 43210,
            tcp_v4: false,
            tcp_v6: true,
            udp_v4: true,
            udp_v6: false,
        };
        let script = script(7891, Some(dns), false, false, Tcp);
        let output_nat = chain_body(&script, "output_nat");
        let delivery_bypass = output_nat
            .find("meta mark 0x1 return")
            .expect("delivery mark bypass");
        let outbound_bypass = output_nat
            .find("meta mark 0x4 return")
            .expect("outbound mark bypass");
        let generic = output_nat
            .find("meta nfproto ipv6 return")
            .expect("generic IPv6 bypass");
        for rule in [
            "meta nfproto ipv4 meta l4proto tcp th dport 53 drop",
            "meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :43210",
            "meta nfproto ipv6 meta l4proto tcp th dport 53 redirect to :43210",
            "meta nfproto ipv6 meta l4proto udp th dport 53 drop",
        ] {
            let pos = output_nat.find(rule).expect(rule);
            assert!(delivery_bypass < pos && outbound_bypass < pos && pos < generic);
        }
    }

    #[test]
    fn hybrid_hijack_accepts_specific_binds_without_local_redirect() {
        let listener = DnsListener::new("[2001:db8::1]:1053".parse().expect("DNS"), (false, false));
        let capture = UdpCapture {
            dns_targets: ForwardedDns {
                tcp: listener.tcp_target(),
                udp: Some(listener.udp_targets()),
            },
            ..capture()
        };
        let script = script(7891, Some(listener.redirect()), false, true, Tun(capture));
        let output_nat = chain_body(&script, "output_nat");
        assert!(!output_nat.contains("redirect to :1053"));
        let prerouting = chain_body(&script, "prerouting");
        assert!(
            prerouting.contains(
                "meta nfproto ipv6 meta l4proto udp udp dport 53 meta mark set 0x2 accept"
            )
        );
        assert!(prerouting.contains("meta nfproto ipv4 meta l4proto udp udp dport 53 drop"));
        let (_, missed) = prerouting.split_once("tproxy ip6 to :7891 accept").unwrap();
        assert!(missed.contains("tcp dport 53 drop"));
    }

    #[test]
    fn script_bypasses_tcp_dns_without_dns_service() {
        let script = script(7891, None, false, true, Tcp);
        assert!(script.contains("tcp th dport 53 return"));
        assert!(!script.contains("redirect to :1053"));
        assert!(!script.contains("udp dport 443 drop"));
    }

    #[test]
    fn hybrid_script_marks_and_routes_udp() {
        let hybrid = script(7891, Some(dns(1053, false)), true, true, Tun(capture()));
        assert!(hybrid.contains("type route hook output priority mangle"));
        assert!(hybrid.contains("meta mark set 0x2"));
        assert!(hybrid.contains("iifname \"xudao0\" return"));
        assert!(hybrid.contains("udp dport 53 meta mark set 0x2 accept"));
        let output = chain_body(&hybrid, "output_udp");
        assert!(output.contains("udp dport 1053 fib daddr type local return"));
        assert!(!output.contains("udp dport 1053 return"));
        let tun_return = hybrid
            .find("iifname \"xudao0\" return")
            .expect("tun return");
        let quic_drop = hybrid.find("udp dport 443 drop").expect("quic drop");
        let udp_mark = hybrid
            .find("meta l4proto udp meta mark set 0x2")
            .expect("udp mark");
        assert!(tun_return < quic_drop);
        assert!(quic_drop < udp_mark);

        // Strict routing rejects whatever the capture cannot take over, while
        // loopback, excluded destinations, replies and control traffic return.
        let strict = capture_script(
            7891,
            Some(dns(1053, false)),
            false,
            Families::DUAL,
            Tun(capture()),
            TcpRules::default(),
            CaptureSwitches {
                strict_route: true,
                ..Default::default()
            },
            &CaptureScope::default(),
        );
        let output = chain_body(&strict, STRICT_OUTPUT_CHAIN);
        assert!(
            output.contains("type filter hook output priority 0"),
            "{output}"
        );
        assert!(output.contains("meta mark 0x2 return"));
        assert!(output.contains("ct mark & 0x8 == 0x8 return"));
        assert!(output.contains("oifname \"lo\" return"));
        assert!(output.contains("ct state established,related return"));
        assert!(output.ends_with("        reject"));
        let forwarded = chain_body(&strict, "prerouting");
        assert!(forwarded.contains("ct state established,related return"));
        assert!(forwarded.ends_with("        reject"));
        let ordered = [
            "meta mark 0x1 return",
            "ct direction reply udp sport 53 udp dport != 53 return",
            "tproxy ip to :7891 accept",
            "reject",
        ]
        .map(|line| forwarded.find(line).expect(line));
        assert!(ordered.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!script(7891, None, false, true, Tun(capture())).contains(STRICT_OUTPUT_CHAIN));

        // Interface, MAC, UID and destination scopes bypass capture without
        // changing the existing DNS and reply ordering.
        let scope = CaptureScope {
            route_address: Vec::new(),
            include_interface: vec!["lan0".into()],
            exclude_interface: Vec::new(),
            include_uid: vec![(1000, 1999), (42, 42)],
            exclude_uid: Vec::new(),
            include_mac_address: vec![[0x02, 0, 0, 0, 0, 1]],
            exclude_mac_address: Vec::new(),
        };
        let scoped = capture_script(
            7891,
            Some(dns(1053, false)),
            false,
            Families::DUAL,
            Tun(capture()),
            TcpRules::default(),
            CaptureSwitches::default(),
            &scope,
        );
        let pre = chain_body(&scoped, "prerouting");
        assert!(pre.contains("iifname != { \"lan0\" } return"));
        assert!(pre.contains("meta iiftype != ether return"));
        assert!(pre.contains("ether saddr != { 02:00:00:00:00:01 } return"));
        let nat = chain_body(&scoped, "output_nat");
        assert!(nat.contains("meta skuid != { 1000-1999, 42 } return"));
        assert!(
            chain_body(&scoped, "output_udp").contains("meta skuid != { 1000-1999, 42 } return")
        );

        let scope = CaptureScope {
            route_address: vec![
                "198.51.100.0/24".parse().expect("v4"),
                "2001:db8::/32".parse().expect("v6"),
            ],
            include_interface: Vec::new(),
            exclude_interface: vec!["wan0".into()],
            include_uid: Vec::new(),
            exclude_uid: vec![(0, 50)],
            include_mac_address: Vec::new(),
            exclude_mac_address: vec![[0x02, 0, 0, 0, 0, 2]],
        };
        let scoped = capture_script(
            7891,
            Some(dns(1053, false)),
            false,
            Families::DUAL,
            Tun(capture()),
            TcpRules::default(),
            CaptureSwitches {
                strict_route: true,
                ..Default::default()
            },
            &scope,
        );
        let pre = chain_body(&scoped, "prerouting");
        assert!(pre.contains("iifname { \"wan0\" } return"));
        assert!(pre.contains("ether saddr { 02:00:00:00:00:02 } return"));
        assert!(pre.contains("ip daddr != { 198.51.100.0/24 } return"));
        assert!(pre.contains("ip6 daddr != { 2001:db8::/32 } return"));
        let nat = chain_body(&scoped, "output_nat");
        assert!(nat.contains("meta skuid { 0-50 } return"));
        assert!(nat.contains("ip daddr != { 198.51.100.0/24 } return"));
        let strict = chain_body(&scoped, STRICT_OUTPUT_CHAIN);
        let scope_return = strict
            .find("meta skuid { 0-50 } return")
            .expect("uid scope");
        let reject = strict.rfind("        reject").expect("strict reject");
        assert!(scope_return < reject);
    }

    #[test]
    fn local_dns_precedes_route_excludes_for_both_families() {
        let excludes: Vec<IpNet> = vec![
            "0.0.0.0/0".parse().expect("v4"),
            "::/0".parse().expect("v6"),
        ];
        let udp = UdpCapture {
            device: "xudao0",
            ipv6: true,
            dns_targets: ForwardedDns::default(),
            route_exclude: &excludes,
        };
        let script = script(7891, Some(dns(1053, false)), false, true, Tun(udp));
        let nat = chain_body(&script, "output_nat");
        let (dns, generic) = nat.rsplit_once("th dport 53").unwrap();
        assert!(!dns.contains("daddr"));
        assert!(generic.contains("0.0.0.0/0"));
        assert!(generic.contains("::/0"));
        assert!(generic.contains("192.168.0.0/16"));
        assert!(generic.contains("fc00::/7"));
        let pre = chain_body(&script, "prerouting");
        assert!(pre.contains("udp dport 53 return"));
        assert!(!pre.contains("dport 53 drop"));
    }

    #[test]
    fn bypass_sets_include_private_ranges() {
        let v4 = bypass_v4(&[]);
        assert!(v4.contains("10.0.0.0/8"));
        assert!(v4.contains("192.168.0.0/16"));
        let v6 = bypass_v6(&[]);
        assert!(v6.contains("fc00::/7"));
    }
}
