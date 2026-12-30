use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

use super::*;
use crate::nft::tests::{chain_body, dns, packets};
use crate::nft::{
    TCP_LABELS, apply, apply_udp_socket, capture_script, health, run_ip, run_nft, script,
};

const TCP: TcpSocketCapture = TcpSocketCapture {
    v4_port: Some(34567),
    v6_port: Some(34568),
};

fn tun() -> UdpCapture<'static> {
    UdpCapture {
        device: "xu0",
        ipv6: true,
        dns_targets: Default::default(),
        route_exclude: &[],
    }
}

fn sockets() -> SocketCapture<'static> {
    SocketCapture {
        v4_port: 34569,
        v6_port: Some(34570),
        dns_targets: Default::default(),
        route_exclude: &[],
    }
}

#[test]
fn socket_selection_preserves_exemptions_and_both_udp_backends() {
    let exclude = [
        "198.51.100.0/24".parse().unwrap(),
        "2001:db8:1::/48".parse().unwrap(),
    ];
    for capture in [
        Capture::Tun(UdpCapture {
            route_exclude: &exclude,
            ..tun()
        }),
        Capture::Socket(SocketCapture {
            route_exclude: &exclude,
            ..sockets()
        }),
    ] {
        let dns = Some(dns(1053, true));
        let legacy = script(7891, dns, true, true, capture);
        assert!(!legacy.contains("tcp socket"));
        assert!(!legacy.contains("0x41"));
        let rules = capture_script(
            7891,
            dns,
            true,
            Families::DUAL,
            capture,
            TCP.rules(),
            CaptureSwitches::default(),
            &CaptureScope::default(),
        );
        let nat = chain_body(&rules, "output_nat");
        let (before, after) = nat.split_once(SELECT_V4).unwrap();
        for exemption in [
            "meta mark 0x1 return",
            "meta mark 0x4 return",
            "th dport 53 redirect to :1053",
            "198.51.100.0/24",
            "2001:db8:1::/48",
        ] {
            assert!(before.contains(exemption), "{exemption}");
        }
        assert!(
            after
                .split_once(SELECT_V6)
                .unwrap()
                .1
                .contains("meta l4proto tcp redirect to :7891")
        );
        for gate in [
            "meta mark 0 ct state new",
            "ct direction original",
            "ct status & (confirmed | dnat | snat) == 0",
            "fib daddr type unicast",
            "tcp sport != { 0, 53 }",
            "tcp dport != { 0, 53 }",
            SYN,
            &format!(
                "ct mark 0 ct label set {} {} ct mark set 0x40 return",
                tcp_labels(),
                tcp_owner_match()
            ),
        ] {
            assert_eq!(nat.matches(gate).count(), 2, "{gate}");
        }
        assert!(nat.contains("ip hdrlength 5 ip frag-off & 0xbfff == 0"));
        assert!(nat.contains("ip6 nexthdr tcp"));
        for chain in ["output_udp", "output_filter"] {
            assert_eq!(chain_body(&rules, chain), chain_body(&legacy, chain));
        }
        let pre = chain_body(&rules, "prerouting");
        assert!(
            pre.ends_with(
                chain_body(&legacy, "prerouting")
                    .split_once("policy accept;\n")
                    .unwrap()
                    .1
            )
        );
        let direct = chain_body(&rules, "direct");
        assert!(
            direct
                .split_once("ct mark & 0x8")
                .unwrap()
                .0
                .contains("iifname \"lo\" meta l4proto tcp return")
        );
    }
}

#[test]
fn only_verified_original_tcp_can_reach_the_owner_exception() {
    let rules = capture_script(
        7891,
        None,
        false,
        Families::DUAL,
        Capture::Tun(tun()),
        TCP.rules(),
        CaptureSwitches::default(),
        &CaptureScope::default(),
    );
    let route = chain_body(&rules, "output_tcp");
    assert!(route.contains("type route hook output priority -99;"));
    assert!(route.contains("meta mark 0x4 return"));
    let owned = tcp_owner_match();
    assert!(route.contains(&format!(
        "meta l4proto tcp ct direction original {owned} meta mark set 0x41"
    )));
    assert!(!route.contains("ct mark"));
    assert!(!route.contains("flags"));
    let pre = chain_body(&rules, "prerouting");
    let uid = rustix::process::geteuid().as_raw();
    let (local, _) = pre.split_once("meta mark 0x1 return").unwrap();
    assert!(local.contains(&format!("meta mark 0x1 ct state new {SYN} meta skuid {uid} counter accept comment \"xudao tcp socket assigned\"")));
    for target in ["ip to 127.0.0.1:34567", "ip6 to [::1]:34568"] {
        let delivery = local.lines().find(|line| line.contains(target)).unwrap();
        assert!(delivery.contains(&format!("iifname \"lo\" meta l4proto tcp ct direction original {owned} ct status & (dnat | snat) == 0 meta mark 0x41")));
        assert!(delivery.ends_with(&format!("tproxy {target} jump tcp_socket_owner")));
    }
    assert!(local.contains("meta mark 0x41 counter drop comment \"xudao tcp socket drop\""));
    let owner = chain_body(&rules, "tcp_socket_owner");
    let (checks, established) = owner
        .split_once("tcp flags & syn == 0 ct state established")
        .unwrap();
    assert!(checks.contains(&format!("meta skuid != {uid} return")));
    assert!(checks.contains(&format!("{SYN} meta skuid {uid} counter meta mark set 0x1 accept comment \"xudao tcp socket fallback\"")));
    assert!(
        established
            .contains("counter meta mark set 0x1 accept comment \"xudao tcp socket established\"")
    );
    let input = chain_body(&rules, "input_tcp");
    assert!(input.contains("ip daddr 127.0.0.1 tcp dport 34567 drop"));
    assert!(input.contains("ip6 daddr ::1 tcp dport 34568 drop"));
    let post = chain_body(&rules, "postrouting_tcp");
    assert!(post.contains("oifname != \"lo\" meta l4proto tcp meta mark { 0x1, 0x41 } drop"));
    assert!(post.contains(&format!(
        "oifname != \"lo\" meta l4proto tcp ct direction original {owned} drop"
    )));
    assert!(!post.contains("ct mark"));
}

#[test]
fn absent_families_preserve_redirect_and_invalid_ports_fail_without_setup() {
    for (tcp, present, absent) in [
        (
            TcpSocketCapture {
                v6_port: None,
                ..TCP
            },
            SELECT_V4,
            SELECT_V6,
        ),
        (
            TcpSocketCapture {
                v4_port: None,
                ..TCP
            },
            SELECT_V6,
            SELECT_V4,
        ),
    ] {
        let rules = capture_script(
            7891,
            None,
            false,
            Families::DUAL,
            Capture::Socket(sockets()),
            tcp.rules(),
            CaptureSwitches::default(),
            &CaptureScope::default(),
        );
        assert!(rules.contains(present));
        assert!(!rules.contains(absent));
        assert!(rules.contains("tcp redirect to :7891"));
        assert_eq!(rules.matches("jump tcp_socket_owner").count(), 1);
    }
    for (v4_port, v6_port, ipv6) in [
        (None, None, true),
        (Some(0), None, false),
        (None, Some(0), true),
        (Some(7891), None, false),
        (Some(1000), Some(1053), true),
        (None, Some(1234), false),
    ] {
        let tcp = TcpSocketCapture { v4_port, v6_port };
        assert!(
            prepare_tcp_socket(
                7891,
                Some(dns(1053, true)),
                false,
                Families { v4: true, v6: ipv6 },
                TcpSocketUdp::Tun(tun()),
                tcp,
                CaptureSwitches::default(),
                &CaptureScope::default()
            )
            .is_err()
        );
    }
    let invalid = SocketCapture {
        v4_port: 0,
        ..sockets()
    };
    assert!(matches!(
        prepare_tcp_socket(
            7891,
            None,
            false,
            Families::DUAL,
            TcpSocketUdp::Socket(invalid),
            TCP,
            CaptureSwitches::default(),
            &CaptureScope::default()
        ),
        Err(DataPathError::ZeroPort)
    ));
}

fn ip(command: &str) {
    run_ip(&command.split_ascii_whitespace().collect::<Vec<_>>()).unwrap();
}

fn namespace() {
    assert_eq!(std::env::var("XUDAO_TCP_SOCKET_NETNS").as_deref(), Ok("1"));
    // A service-capability child cannot read PID 1's namespace symlink.
    // Its privileged launcher may pass an already-open init netns fd.
    let init = std::fs::read_link("/proc/1/ns/net").unwrap_or_else(|error| {
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let fd: u32 = std::env::var("XUDAO_INIT_NETNS_FD")
            .unwrap()
            .parse()
            .unwrap();
        let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        assert!(link.as_os_str().as_encoded_bytes().starts_with(b"net:["));
        link
    });
    assert_ne!(std::fs::read_link("/proc/self/ns/net").unwrap(), init);
    for command in [
        "link set lo up",
        "link add name xu0 type veth peer name peer0",
        "link set xu0 up",
        "link set peer0 up",
        "addr add 192.0.2.1/24 dev peer0",
        "addr add 2001:db8::1/64 dev peer0 nodad",
    ] {
        ip(command);
    }
}

fn listener(address: &str) -> TcpListener {
    let addr: SocketAddr = address.parse().unwrap();
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None).unwrap();
    if addr.is_ipv4() {
        socket.set_ip_transparent_v4(true).unwrap();
    } else {
        socket.set_only_v6(true).unwrap();
        socket.set_ip_transparent_v6(true).unwrap();
    }
    socket.set_mark(OUTBOUND_MARK).unwrap();
    socket.bind(&addr.into()).unwrap();
    socket.listen(8).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.into()
}

fn exchange(listener: &TcpListener, remote: &str) {
    let private = listener.local_addr().unwrap();
    assert!(TcpStream::connect_timeout(&private, Duration::from_millis(80)).is_err());
    // Matching the private port at a remote destination must still work.
    let destination = SocketAddr::new(remote.parse().unwrap(), private.port());
    let timeout = Duration::from_secs(2);
    let mut client = TcpStream::connect_timeout(&destination, timeout).unwrap();
    client.set_read_timeout(Some(timeout)).unwrap();
    client.write_all(b"before accept").unwrap();
    let (mut server, peer) = listener.accept().unwrap();
    assert_eq!(server.local_addr().unwrap(), destination);
    assert_eq!(peer, client.local_addr().unwrap());
    server.set_read_timeout(Some(timeout)).unwrap();
    let mut bytes = [0; 13];
    server.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"before accept");
    server.write_all(b"reply").unwrap();
    client.read_exact(&mut bytes[..5]).unwrap();
    assert_eq!(&bytes[..5], b"reply");
    client.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(server.read(&mut bytes).unwrap(), 0);
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_existing_foreign_connections_keep_their_mark_and_path() {
    namespace();
    // One connection with just the mark and one missing each signature bit.
    // The foreign writer is gone before either capture mode starts.
    let mut batch = String::from(
        "add table inet old_fw\n\
         add chain inet old_fw out { type filter hook output priority -150; }\n\
         add table inet observe\n\
         add chain inet observe out { type filter hook output priority 10; }\n\
         add rule inet observe out ct direction original ct mark 0x40 meta mark 0 counter comment \"foreign\"\n\
         add rule inet observe out meta mark 0x41 counter comment \"stolen\"\n",
    );
    let mut listeners = Vec::new();
    for missing in std::iter::once(None).chain(TCP_LABELS.map(Some)) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _ = write!(
            batch,
            "add rule inet old_fw out tcp dport {port} ct mark set 0x40"
        );
        if let Some(missing) = missing {
            let partial = TCP_LABELS
                .iter()
                .filter(|bit| **bit != missing)
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(" | ");
            let _ = write!(batch, " ct label set {partial}");
        }
        batch.push('\n');
        listeners.push(listener);
    }
    run_nft(&batch).unwrap();
    let mut connections = Vec::new();
    for listener in listeners {
        let client =
            TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(2))
                .unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        connections.push((client, server));
    }
    run_nft("delete table inet old_fw\n").unwrap();
    for socket in [true, false] {
        let guard = if socket {
            prepare_tcp_socket(
                7891,
                None,
                false,
                Families::DUAL,
                TcpSocketUdp::Tun(tun()),
                TCP,
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
            .activate()
            .unwrap()
        } else {
            apply(
                7891,
                None,
                false,
                Families::DUAL,
                None,
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
        };
        guard.check_capture().unwrap();
        let before = packets("foreign");
        for (client, server) in &mut connections {
            client.write_all(b"live").unwrap();
            let mut data = [0; 4];
            server.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"live");
        }
        assert!(packets("foreign") >= before + connections.len() as u64);
        assert_eq!(packets("stolen"), 0);
    }
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_clearing_the_mark_on_syn_ack_preserves_delivery() {
    namespace();
    let v4 = listener("127.0.0.1:0");
    let v6 = listener("[::1]:0");
    let tcp = TcpSocketCapture {
        v4_port: Some(v4.local_addr().unwrap().port()),
        v6_port: Some(v6.local_addr().unwrap().port()),
    };
    let guard = prepare_tcp_socket(
        7891,
        None,
        false,
        Families::DUAL,
        TcpSocketUdp::Tun(tun()),
        tcp,
        CaptureSwitches::default(),
        &CaptureScope::default(),
    )
    .unwrap()
    .activate()
    .unwrap();
    run_nft(
        "add table inet late\n\
         add chain inet late out { type filter hook output priority 10; }\n\
         add rule inet late out ct direction reply tcp flags & (syn | ack) == (syn | ack) ct mark 0x40 ct mark set 0 counter comment \"cleared\"\n\
         add rule inet late out ct direction original ct mark 0 meta mark 0x41 counter comment \"still owned\"\n\
         add chain inet late wire { type filter hook postrouting priority 10; }\n\
         add rule inet late wire oifname != \"lo\" meta l4proto tcp counter drop comment \"escaped\"\n",
    ).unwrap();
    exchange(&v4, "192.0.2.2");
    exchange(&v6, "2001:db8::2");
    assert_eq!(packets("cleared"), 2);
    assert!(packets("still owned") >= 4);
    assert_eq!(packets("escaped"), 0);
    assert!(
        matches!(guard.check_capture(), Err(DataPathError::NftOwnership(reason)) if reason.contains("conntrack mark"))
    );
    run_nft("delete table inet late\n").unwrap();
    guard.check_capture().unwrap();
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_pending_syn_cannot_escape_on_legacy_restart() {
    namespace();
    let private = listener("127.0.0.1:0");
    let tcp = TcpSocketCapture {
        v4_port: Some(private.local_addr().unwrap().port()),
        v6_port: None,
    };
    // Keep the real client in SYN_SENT. Only a later INPUT hook drops the
    // selected SYN, after conntrack confirmation and the empty NAT binding.
    run_nft(
        "add table inet observe\n\
         add chain inet observe later { type filter hook input priority 11; }\n\
         add rule inet observe later iifname \"lo\" tcp dport 19090 ct status confirmed meta mark 0x1 counter drop comment \"pending\"\n\
         add chain inet observe before { type filter hook output priority -110; }\n\
         add rule inet observe before tcp dport 19090 ct status confirmed ct mark 0x40 counter comment \"retry\"\n\
         add chain inet observe after { type filter hook output priority 10; }\n\
         add rule inet observe after tcp dport 19090 ct status confirmed counter comment \"uncaught retry\"\n\
         add chain inet observe wire { type filter hook postrouting priority 10; }\n\
         add rule inet observe wire oifname != \"lo\" tcp dport 19090 counter comment \"escaped\"\n",
    ).unwrap();
    let prepared = prepare_tcp_socket(
        7891,
        None,
        false,
        Families::DUAL,
        TcpSocketUdp::Tun(tun()),
        tcp,
        CaptureSwitches::default(),
        &CaptureScope::default(),
    )
    .unwrap();
    let link = crate::ebpf::TcpSocketLink::attach(Some(private.as_fd()), None).unwrap();
    let guard = prepared.activate_tcp_socket(link, None).unwrap();
    let client = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    client.set_nonblocking(true).unwrap();
    let remote: SocketAddr = "192.0.2.2:19090".parse().unwrap();
    assert_eq!(
        client.connect(&remote.into()).unwrap_err().raw_os_error(),
        Some(libc::EINPROGRESS)
    );
    assert_eq!(packets("pending"), 1);
    assert_eq!(packets("xudao tcp socket assigned"), 1);
    assert_eq!(packets("escaped"), 0);
    assert_eq!(packets("uncaught retry"), 0);
    drop((guard, private));
    assert!(health::table_listing(health::deadline()).unwrap().is_none());
    run_nft("flush chain inet observe later\n").unwrap();
    for udp_socket in [false, true] {
        let legacy = if udp_socket {
            apply_udp_socket(
                7891,
                None,
                false,
                Families::DUAL,
                sockets(),
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
        } else {
            apply(
                7891,
                None,
                false,
                Families::DUAL,
                Some(tun()),
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
        };
        legacy.check_capture().unwrap();
        let before = packets("retry");
        let deadline = Instant::now() + Duration::from_secs(5);
        while packets("retry") == before {
            assert!(
                Instant::now() < deadline,
                "pending client never retransmitted"
            );
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(packets("escaped"), 0);
        assert_eq!(packets("uncaught retry"), 0);
        assert!(client.take_error().unwrap().is_none());
        run_nft("flush chain inet xudao stale_tcp\n").unwrap();
        assert!(matches!(
            legacy.check_capture(),
            Err(DataPathError::NftCapture(_))
        ));
        drop(legacy);
    }
    // The next confirmed retry can be reclaimed by a different listener.
    let retries = packets("retry");
    let replacement = listener("127.0.0.1:0");
    let resumed = prepare_tcp_socket(
        7891,
        None,
        false,
        Families::DUAL,
        TcpSocketUdp::Tun(tun()),
        TcpSocketCapture {
            v4_port: Some(replacement.local_addr().unwrap().port()),
            v6_port: None,
        },
        CaptureSwitches::default(),
        &CaptureScope::default(),
    )
    .unwrap()
    .activate()
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let (mut server, peer) = loop {
        match replacement.accept() {
            Ok(pair) => break pair,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(30))
            }
            Err(error) => panic!("could not reclaim pending client: {error}"),
        }
    };
    assert!(packets("retry") > retries);
    let mut client = TcpStream::from(client);
    assert_eq!(peer, client.local_addr().unwrap());
    assert_eq!(server.local_addr().unwrap(), remote);
    client.write_all(b"back").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut payload = [0; 4];
    server.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"back");
    assert_eq!(packets("escaped"), 0);
    drop((client, server, resumed));
    assert!(health::table_listing(health::deadline()).unwrap().is_none());
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_tcp_socket_conflicts_and_rollback() {
    namespace();
    let prepare = || {
        prepare_tcp_socket(
            7891,
            None,
            false,
            Families::DUAL,
            TcpSocketUdp::Tun(tun()),
            TCP,
            CaptureSwitches::default(),
            &CaptureScope::default(),
        )
    };
    let clean = || {
        assert!(health::table_listing(health::deadline()).unwrap().is_none());
        for family in ["-4", "-6"] {
            let rules = crate::nft::run_ip_program(Some(family), &["-N", "rule", "show"]).unwrap();
            assert!(
                !rules.contains("2023") && !rules.contains("2024"),
                "{rules}"
            );
        }
    };
    for family in ["-4", "-6"] {
        ip(&format!("{family} rule add pref 80 fwmark 0x41 blackhole"));
        assert!(
            matches!(prepare(), Err(DataPathError::RouteCapture(reason)) if reason.contains("0x41"))
        );
        clean();
        ip(&format!("{family} rule del pref 80 fwmark 0x41 blackhole"));
    }
    for body in [
        "type filter hook output priority -150; ct mark set 0x40",
        "type filter hook input priority 10; ct label set 47 | 63",
        "type filter hook prerouting priority 10; meta mark set ct mark",
        "type nat hook output priority -101; tcp dport 443 redirect to :8000",
        "type filter hook postrouting priority 0; tcp dport 443 tcp dport set 8443",
    ] {
        run_nft(&format!(
            "table inet foreign {{\n chain check {{\n {body}\n }}\n}}\n"
        ))
        .unwrap();
        assert!(
            matches!(prepare(), Err(DataPathError::NftOwnership(_))),
            "{body}"
        );
        clean();
        run_nft("delete table inet foreign\n").unwrap();
    }
    let guard = prepare().unwrap();
    run_nft(
        "add table inet late\n\
         add chain inet late input { type filter hook input priority 11; }\n\
         add rule inet late input ct label set 119\n",
    )
    .unwrap();
    assert!(
        matches!(guard.activate(), Err(DataPathError::NftOwnership(reason)) if reason.contains("label"))
    );
    clean();
    run_nft("delete table inet late\n").unwrap();
    let guard = prepare().unwrap();
    ip("-4 rule add pref 90 fwmark 0x41 blackhole");
    assert!(matches!(
        guard.activate(),
        Err(DataPathError::RouteCapture(_))
    ));
    clean();
    ip("-4 rule del pref 90 fwmark 0x41 blackhole");
    // A failure after the TCP defaults were installed must unwind both families.
    ip("-6 route add blackhole 2001:db8:1::/48 table 2024");
    assert!(matches!(
        prepare(),
        Err(DataPathError::Ipv6UdpRoutingConflict(_))
    ));
    clean();
    ip("-6 route del blackhole 2001:db8:1::/48 table 2024");
    let guard = prepare().unwrap();
    run_nft("flush chain inet xudao input_tcp\n").unwrap();
    assert!(matches!(
        guard.activate(),
        Err(DataPathError::NftCapture(_))
    ));
    clean();
    let guard = prepare().unwrap();
    ip("-4 rule del pref 100 fwmark 1/1 table 2023 protocol 242");
    assert!(matches!(
        guard.activate(),
        Err(DataPathError::RouteCapture(_))
    ));
    clean();
    drop(prepare().unwrap());
    clean();
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_health_tracks_foreign_reservations_during_lan_reload() {
    use crate::nft::{FastPathHook, interface_indices};
    use xudao_common::{FastPathAction, FastPathPlan, FastPathPrefix, FastPathRule};

    namespace();
    let ingress = interface_indices(&["peer0".into()]).unwrap();
    let plan = FastPathPlan::new(
        vec![FastPathRule {
            prefix: FastPathPrefix::v4([203, 0, 113, 0], 24).unwrap(),
            action: FastPathAction::Direct,
            rule_id: 0,
        }],
        vec![],
    );
    run_nft(
        "add table inet watch\n\
         add chain inet watch out { type filter hook output priority 10; }\n\
         add rule inet watch out ct mark 0x40 meta mark 0x41 ct label 47 counter\n\
         add chain inet watch input { type filter hook input priority 10; }\n\
         add rule inet watch input meta mark 0x1 tcp dport 19091 counter drop\n",
    )
    .unwrap();
    let route_exclude = [
        "198.51.100.42/32".parse().unwrap(),
        "2001:db8:1::2/128".parse().unwrap(),
    ];
    for udp in [
        TcpSocketUdp::Tun(UdpCapture {
            route_exclude: &route_exclude,
            ..tun()
        }),
        TcpSocketUdp::Socket(SocketCapture {
            route_exclude: &route_exclude,
            ..sockets()
        }),
    ] {
        let guard = prepare_tcp_socket(
            7891,
            None,
            false,
            Families::DUAL,
            udp,
            TCP,
            CaptureSwitches::default(),
            &CaptureScope::default(),
        )
        .unwrap()
        .activate()
        .unwrap();
        let tun = matches!(udp, TcpSocketUdp::Tun(_));
        let mut lan = FastPathHook::install(tun.then_some(ingress.as_slice())).unwrap();
        lan.set_admissions(&plan, &ingress, true).unwrap();
        guard.check_capture().unwrap();
        lan.suspend_admissions().unwrap();
        guard.check_capture().unwrap();
        lan.set_admissions(&plan, &ingress, false).unwrap();
        guard.check_capture().unwrap();
        lan.shutdown(true).unwrap();
        guard.check_capture().unwrap();

        ip("-6 route add blackhole 2001:db8:2::/48 table 2023");
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::RouteCapture(_))
        ));
        ip("-6 route del blackhole 2001:db8:2::/48 table 2023");
        ip("-4 rule add pref 90 fwmark 4 blackhole");
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::RouteCapture(_))
        ));
        ip("-4 rule del pref 90 fwmark 4 blackhole");
        for mutation in [
            "ct label set 119",
            "meta mark set 0x41",
            "tcp dport 443 tcp dport set 8443",
        ] {
            run_nft(&format!(
                "add table ip xudao\n\
                add chain ip xudao out {{ type filter hook output priority 20; }}\n\
                add rule ip xudao out {mutation}\n"
            ))
            .unwrap();
            assert!(
                matches!(guard.check_capture(), Err(DataPathError::NftOwnership(_))),
                "{mutation}"
            );
            run_nft("delete table ip xudao\n").unwrap();
        }
        run_nft(
            "add rule inet xudao ebpf_admit ct mark set 0x40 comment \"xudao eBPF admission\"\n",
        )
        .unwrap();
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::NftOwnership(_))
        ));
        run_nft("flush chain inet xudao ebpf_admit\n").unwrap();
        guard.check_capture().unwrap();
        let rule = guard
            .socket_rules
            .values()
            .find(|rule| rule["chain"] == "output_tcp")
            .unwrap();
        run_nft(&format!(
            "replace rule inet xudao output_tcp handle {} counter\n",
            rule["handle"]
        ))
        .unwrap();
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::NftCapture(_))
        ));
    }
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_foreign_socket_and_policy_loss_fail_closed() {
    namespace();
    // File credentials belong to the socket creator. Confine the alternate
    // fsuid to one short-lived thread in this disposable namespace.
    let foreign = std::thread::spawn(|| {
        // SAFETY: setfsuid takes a numeric UID and affects only this thread.
        unsafe { libc::setfsuid(65534) };
        listener("127.0.0.1:0")
    })
    .join()
    .unwrap();
    let tcp = TcpSocketCapture {
        v4_port: Some(foreign.local_addr().unwrap().port()),
        v6_port: None,
    };
    run_nft(
        "add table inet observe\n\
        add chain inet observe late { type filter hook postrouting priority 10; }\n\
        add rule inet observe late oifname != \"lo\" tcp dport 19091 counter comment \"escaped\"\n",
    )
    .unwrap();
    let guard = prepare_tcp_socket(
        7891,
        None,
        false,
        Families::V4,
        TcpSocketUdp::Socket(sockets()),
        tcp,
        CaptureSwitches::default(),
        &CaptureScope::default(),
    )
    .unwrap()
    .activate()
    .unwrap();
    let blocked = |address: &str| {
        assert!(
            TcpStream::connect_timeout(&address.parse().unwrap(), Duration::from_millis(100))
                .is_err()
        )
    };
    blocked("192.0.2.2:19090");
    assert_eq!(packets("xudao tcp socket fallback"), 0);
    assert_eq!(packets("xudao tcp socket drop"), 1);
    assert_eq!(
        foreign.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    ip("-4 rule del pref 100 fwmark 1/1 table 2023 protocol 242");
    blocked("192.0.2.2:19091");
    assert_eq!(packets("escaped"), 0);
    assert!(matches!(
        guard.check_capture(),
        Err(DataPathError::RouteCapture(_))
    ));
    drop(guard);
    assert_eq!(packets("escaped"), 0);
}

#[test]
#[ignore = "requires sudo -n unshare -n with XUDAO_TCP_SOCKET_NETNS=1"]
fn netns_tcp_socket_fallback_and_cleanup() {
    namespace();
    for udp in [TcpSocketUdp::Tun(tun()), TcpSocketUdp::Socket(sockets())] {
        let v4 = listener("127.0.0.1:0");
        let v6 = listener("[::1]:0");
        let tcp = TcpSocketCapture {
            v4_port: Some(v4.local_addr().unwrap().port()),
            v6_port: Some(v6.local_addr().unwrap().port()),
        };
        let prepared = prepare_tcp_socket(
            7891,
            Some(dns(1053, true)),
            true,
            Families::DUAL,
            udp,
            tcp,
            CaptureSwitches::default(),
            &CaptureScope::default(),
        )
        .unwrap();
        assert_eq!(
            prepared.routes.len(),
            if matches!(udp, TcpSocketUdp::Tun(_)) {
                4
            } else {
                2
            }
        );
        assert!(matches!(
            prepared.check_capture(),
            Err(DataPathError::NftCapture("table is dormant"))
        ));
        // No classifier is attached here. Every SYN must use the TPROXY path.
        let mut guard = prepared.activate().unwrap();
        guard.check_capture().unwrap();
        exchange(&v4, "192.0.2.2");
        exchange(&v6, "2001:db8::2");
        assert_eq!(packets("xudao tcp socket assigned"), 0);
        assert_eq!(packets("xudao tcp socket fallback"), 2);
        assert!(packets("xudao tcp socket established") >= 4);
        assert_eq!(packets("xudao tcp socket drop"), 0);
        drop((v4, v6));
        assert!(
            TcpStream::connect_timeout(
                &"192.0.2.2:19090".parse().unwrap(),
                Duration::from_millis(100)
            )
            .is_err()
        );
        assert!(packets("xudao tcp socket drop") > 0);
        run_nft("flush chain inet xudao tcp_socket_owner\n").unwrap();
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::NftCapture(_))
        ));
        guard.stop_sockets().unwrap();
        drop(guard);
        assert!(health::table_listing(health::deadline()).unwrap().is_none());
    }
}
