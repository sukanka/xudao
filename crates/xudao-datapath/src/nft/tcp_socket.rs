//! Local TCP socket delivery (ADR 0049). NAT selects a connection once. Route
//! OUTPUT repeats the request for its original direction, including teardown.

use std::fmt::Write;

pub(super) use xudao_ebpf::abi::tcp_socket::{ASSIGNED_MARK, CONNTRACK_MARK, REQUEST_MARK};

use super::{
    Capture, CaptureScope, CaptureSwitches, DataPathError, DnsRedirect, Families, Guard, MARK,
    OUTBOUND_MARK, SocketCapture, TcpRules, UdpCapture, prepare_capture, tcp_labels,
    tcp_owner_match,
};

#[cfg(test)]
mod tests;

pub(super) const SELECT_V4: &str = "xudao tcp socket select v4";
pub(super) const SELECT_V6: &str = "xudao tcp socket select v6";
const SYN: &str = "tcp flags & (syn | ack | fin | rst) == syn";
const DROP: &str = "counter drop comment \"xudao tcp socket drop\"";
const _: () = assert!(ASSIGNED_MARK == MARK && REQUEST_MARK == CONNTRACK_MARK | MARK);

#[derive(Clone, Copy)]
pub(crate) struct TcpSocketCapture {
    pub v4_port: Option<u16>,
    pub v6_port: Option<u16>,
}

#[derive(Clone, Copy)]
pub(crate) enum TcpSocketUdp<'a> {
    Tun(UdpCapture<'a>),
    Socket(SocketCapture<'a>),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_tcp_socket(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    families: Families,
    udp: TcpSocketUdp<'_>,
    tcp: TcpSocketCapture,
    switches: CaptureSwitches,
    scope: &CaptureScope,
) -> Result<Guard, DataPathError> {
    if tcp.v4_port == Some(0) || tcp.v6_port == Some(0) {
        return Err(DataPathError::ZeroPort);
    }
    if (tcp.v4_port.is_none() && tcp.v6_port.is_none())
        || (!families.v4 && tcp.v4_port.is_some())
        || (!families.v6 && tcp.v6_port.is_some())
    {
        return Err(DataPathError::NftCapture(
            "invalid TCP socket listener families",
        ));
    }
    for (private, dns_enabled) in [
        (tcp.v4_port, dns.is_some_and(|d| d.tcp_v4)),
        (tcp.v6_port, dns.is_some_and(|d| d.tcp_v6)),
    ] {
        if private == Some(port) || (dns_enabled && private == dns.map(|d| d.port)) {
            return Err(DataPathError::NftCapture(
                "TCP socket listener conflicts with a redirect",
            ));
        }
    }
    let capture = match udp {
        TcpSocketUdp::Tun(tun) => Capture::Tun(tun),
        TcpSocketUdp::Socket(socket) => Capture::Socket(socket),
    };
    prepare_capture(
        port,
        dns,
        block_quic,
        families,
        capture,
        Some(tcp.rules()),
        switches,
        scope,
    )
}

impl TcpSocketCapture {
    pub(super) fn rules(self) -> TcpRules {
        let uid = rustix::process::geteuid().as_raw();
        let mut selection = String::new();
        let mut input = String::new();
        // The mark remains observable, but can be inherited from a removed
        // firewall or cleared on a reply. Only the connection labels persist
        // as our proof that this flow deliberately skipped REDIRECT.
        let labels = tcp_labels();
        let owned = tcp_owner_match();
        let verified = format!(
            "iifname \"lo\" meta l4proto tcp ct direction original {owned} ct status & (dnat | snat) == 0"
        );
        let mut loopback = format!(
            "        {verified} meta mark {ASSIGNED_MARK:#x} ct state new {SYN} meta skuid {uid} counter accept comment \"xudao tcp socket assigned\"\n"
        );
        for (port, family, header, tag, proto, address, target) in [
            (
                self.v4_port,
                "ipv4",
                "ip hdrlength 5 ip frag-off & 0xbfff == 0",
                SELECT_V4,
                "ip",
                "127.0.0.1",
                "127.0.0.1",
            ),
            (
                self.v6_port,
                "ipv6",
                "ip6 nexthdr tcp ip6 saddr != ::ffff:0:0/96 ip6 daddr != ::ffff:0:0/96",
                SELECT_V6,
                "ip6",
                "::1",
                "[::1]",
            ),
        ] {
            let Some(port) = port else { continue };
            // Read back the full signature before committing. If conntrack
            // couldn't allocate labels the rule breaks and REDIRECT still runs.
            let _ = writeln!(
                selection,
                "        meta nfproto {family} {header} meta l4proto tcp meta mark 0 ct state new \
                 ct direction original ct status & (confirmed | dnat | snat) == 0 fib daddr type unicast \
                 tcp sport != {{ 0, 53 }} tcp dport != {{ 0, 53 }} ct original protocol tcp \
                 ct original proto-src != 53 ct original proto-dst != 53 {SYN} \
                 ct mark 0 ct label set {labels} {owned} ct mark set {CONNTRACK_MARK:#x} return comment \"{tag}\""
            );
            // NFT_BREAK on lookup failure skips the jump. Only a successful
            // lookup can ever reach the owner checks, even for TIME_WAIT.
            let _ = writeln!(
                loopback,
                "        {verified} meta mark {REQUEST_MARK:#x} ct state {{ new, established }} meta nfproto {family} \
                 tproxy {proto} to {target}:{port} jump tcp_socket_owner"
            );
            let _ = writeln!(
                input,
                "        {proto} daddr {address} tcp dport {port} drop"
            );
        }
        let _ = writeln!(
            loopback,
            "        meta l4proto tcp meta mark {REQUEST_MARK:#x} {DROP}\n        iifname \"lo\" meta l4proto tcp meta mark {ASSIGNED_MARK:#x} {DROP}\n        iifname \"lo\" meta l4proto tcp return"
        );
        // An unaccepted child or TIME_WAIT socket may have no file credentials.
        // A known foreign UID always fails. Only a verified established non-SYN
        // can succeed when skuid is unavailable. A return falls into the drop.
        let extra_chains = format!(
            r#"
    chain tcp_socket_owner {{
        meta skuid != {uid} return
        {SYN} meta skuid {uid} counter meta mark set {ASSIGNED_MARK:#x} accept comment "xudao tcp socket fallback"
        tcp flags & syn == 0 ct state established counter meta mark set {ASSIGNED_MARK:#x} accept comment "xudao tcp socket established"
    }}

    chain output_tcp {{
        type route hook output priority -99; policy accept;
        meta mark {OUTBOUND_MARK:#x} return
        meta l4proto tcp meta mark {REQUEST_MARK:#x} drop
        meta l4proto tcp ct direction original {owned} meta mark set {REQUEST_MARK:#x}
    }}

    chain input_tcp {{
        type filter hook input priority filter; policy accept;
{input}    }}

    chain postrouting_tcp {{
        type filter hook postrouting priority filter; policy accept;
        oifname != "lo" meta l4proto tcp meta mark {{ {ASSIGNED_MARK:#x}, {REQUEST_MARK:#x} }} drop
        oifname != "lo" meta l4proto tcp ct direction original {owned} drop
    }}
"#,
        );
        TcpRules {
            // FastPathHook prepends a DIRECT jump to prerouting.
            direct_guard: "        iifname \"lo\" meta l4proto tcp return\n",
            loopback,
            selection,
            extra_chains,
        }
    }
}
