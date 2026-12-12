use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use socket2::{Domain, Socket, Type};

use super::*;
use crate::nft::tests::{chain_body, dns, packets};
use crate::nft::{DnsTargets, capture_script, health, run_ip, run_nft, script};

const TCP: TcpSocketCapture = TcpSocketCapture {
    v4_port: Some(34567),
    v6_port: Some(34568),
};

fn tun() -> UdpCapture<'static> {
    UdpCapture {
        device: "xu0",
        ipv6: true,
        dns_targets: DnsTargets::default(),
        route_exclude: &[],
    }
}

fn sockets() -> SocketCapture<'static> {
    SocketCapture {
        v4_port: 34569,
        v6_port: Some(34570),
        dns_targets: DnsTargets::default(),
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
        let rules = capture_script(7891, dns, true, true, capture, TCP.rules());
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
            "ct mark 0 ct mark set 0x40 return",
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
    let rules = capture_script(7891, None, false, true, Capture::Tun(tun()), TCP.rules());
    let route = chain_body(&rules, "output_tcp");
    assert!(route.contains("type route hook output priority -99;"));
    assert!(route.contains("meta mark 0x4 return"));
    assert!(
        route.contains("meta l4proto tcp ct direction original ct mark 0x40 meta mark set 0x41")
    );
    assert!(!route.contains("flags"));
    let pre = chain_body(&rules, "prerouting");
    let uid = rustix::process::geteuid().as_raw();
    let (local, _) = pre.split_once("meta mark 0x1 return").unwrap();
    assert!(local.contains(&format!("meta mark 0x1 ct state new {SYN} meta skuid {uid} counter accept comment \"xudao tcp socket assigned\"")));
    for target in ["ip to 127.0.0.1:34567", "ip6 to [::1]:34568"] {
        let delivery = local.lines().find(|line| line.contains(target)).unwrap();
        assert!(delivery.contains("iifname \"lo\" meta l4proto tcp ct direction original ct mark 0x40 ct status & (dnat | snat) == 0 meta mark 0x41"));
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
    assert!(
        post.contains("oifname != \"lo\" meta l4proto tcp ct direction original ct mark 0x40 drop")
    );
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
            true,
            Capture::Socket(sockets()),
            tcp.rules(),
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
                ipv6,
                TcpSocketUdp::Tun(tun()),
                tcp
            )
            .is_err()
        );
    }
    let invalid = SocketCapture {
        v4_port: 0,
        ..sockets()
    };
    assert!(matches!(
        prepare_tcp_socket(7891, None, false, true, TcpSocketUdp::Socket(invalid), TCP),
        Err(DataPathError::ZeroPort)
    ));
}

fn ip(command: &str) {
    run_ip(&command.split_ascii_whitespace().collect::<Vec<_>>()).unwrap();
}

fn namespace() {
    assert_eq!(std::env::var("XUDAO_TCP_SOCKET_NETNS").as_deref(), Ok("1"));
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap()
    );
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
fn netns_tcp_socket_conflicts_and_rollback() {
    namespace();
    let prepare = || prepare_tcp_socket(7891, None, false, true, TcpSocketUdp::Tun(tun()), TCP);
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
        false,
        TcpSocketUdp::Socket(sockets()),
        tcp,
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
        let prepared =
            prepare_tcp_socket(7891, Some(dns(1053, true)), true, true, udp, tcp).unwrap();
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
