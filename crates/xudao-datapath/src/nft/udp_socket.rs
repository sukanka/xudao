//! Loopback delivery for ADR 0048. Only the route-output hook produces a
//! request. TCX consumes it on success, and prerouting consumes every miss.

use std::fmt::Write;
pub(super) use xudao_ebpf::abi::udp_socket::REQUEST_MARK as REQUEST;

use super::{MARK, SocketCapture, UdpRules, dns_prerouting_rules};

// The hybrid's priority-zero local table wins before its TUN policy. Socket
// assignment happens earlier, so explicitly spare local services and replies
// to outbound sockets, including on globally routable interface addresses.
pub(super) const BYPASS_LOCAL: &str =
    "        meta l4proto udp fib daddr type { local, broadcast, multicast } return\n";

impl SocketCapture<'_> {
    pub(super) fn rules(self) -> UdpRules {
        let ipv6 = self.v6_port.is_some();
        let uid = rustix::process::geteuid().as_raw();
        let mut loopback = format!(
            "        iifname \"lo\" meta l4proto udp meta mark {MARK:#x} counter return comment \"xudao udp socket assigned\"\n"
        );
        let mut forwarded = dns_prerouting_rules(self.dns_targets.udp, ipv6, false);
        forwarded.push_str(BYPASS_LOCAL);
        let mut input = String::new();
        for (family, proto, address, target, port) in [
            ("ipv4", "ip", "127.0.0.1", "127.0.0.1", Some(self.v4_port)),
            ("ipv6", "ip6", "::1", "[::1]", self.v6_port),
        ] {
            let Some(port) = port else { continue };
            // TPROXY prefers a connected transparent socket for the original
            // tuple. Check the selected owner before counting or marking. A
            // lookup miss or a foreign UID falls through to the drop below.
            let deliver = format!(
                "meta nfproto {family} meta l4proto udp tproxy {proto} to {target}:{port} meta skuid {uid} counter meta mark set {MARK:#x} accept"
            );
            let _ = writeln!(
                loopback,
                "        iifname \"lo\" meta mark {REQUEST:#x} {deliver} comment \"xudao udp socket fallback\""
            );
            let _ = writeln!(
                forwarded,
                "        {deliver} comment \"xudao udp socket forwarded\""
            );
            // INPUT sees the final destination even for packets DNATed after
            // prerouting. Transparent delivery retains the original tuple.
            let _ = writeln!(
                input,
                "        {proto} daddr {address} udp dport {port} drop"
            );
        }
        // A missing listener must not fall through to a bypass or forwarding.
        let _ = writeln!(
            loopback,
            "        meta l4proto udp meta mark {REQUEST:#x} drop"
        );
        let family = if ipv6 { "" } else { "meta nfproto ipv4 " };
        let _ = writeln!(forwarded, "        {family}meta l4proto udp drop");

        UdpRules {
            // FastPathHook inserts its DIRECT jump at the head of prerouting.
            // A conntrack mark must not steal a local handoff from this chain.
            direct_guard: "        iifname \"lo\" meta l4proto udp return\n",
            loopback,
            ingress_bypass: "        iifname \"lo\" meta l4proto udp return\n".into(),
            forwarded,
            extra_chains: format!(
                r#"
    chain input_udp {{
        type filter hook input priority filter; policy accept;
{input}    }}

    chain postrouting_udp {{
        type filter hook postrouting priority filter; policy accept;
        oifname != "lo" meta l4proto udp meta mark {{ {MARK:#x}, {REQUEST:#x} }} drop
    }}
"#,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::time::Duration;

    use socket2::{Domain, Socket, Type};

    use super::super::tests::{chain_body, dns, packets};
    use super::super::{
        Capture, CaptureScope, CaptureSwitches, DataPathError, DnsTargets, Families, ForwardedDns,
        apply_udp_socket, health, run_ip, run_ip_program, run_nft, script,
    };
    use super::*;

    fn sockets() -> SocketCapture<'static> {
        SocketCapture {
            v4_port: 34567,
            v6_port: Some(34568),
            dns_targets: ForwardedDns::default(),
            route_exclude: &[],
        }
    }

    #[test]
    fn socket_capture_keeps_tcp_and_redirects_only_dns() {
        let excludes = [
            "203.0.113.0/24".parse().unwrap(),
            "2001:db8:1::/48".parse().unwrap(),
        ];
        let socket = SocketCapture {
            route_exclude: &excludes,
            dns_targets: ForwardedDns {
                tcp: Some("127.0.0.1:1053".parse().unwrap()),
                udp: Some(DnsTargets::from_bound_addr(
                    "127.0.0.1:1053".parse().unwrap(),
                    false,
                )),
            },
            ..sockets()
        };
        let rules = script(
            7891,
            Some(dns(1053, false)),
            true,
            false,
            Capture::Socket(socket),
        );
        let output = chain_body(&rules, "output_udp");
        let filter = chain_body(&rules, "output_filter");
        let nat = chain_body(&rules, "output_nat");
        let pre = chain_body(&rules, "prerouting");
        assert!(rules.contains("tun=\""));
        assert!(!rules.split_ascii_whitespace().any(|word| word == "0x2"));
        assert!(filter.contains("priority mangle;"));
        assert!(filter.contains("udp dport 443 drop"));
        assert!(output.contains("type route hook output priority mangle + 1;"));
        let before_mark = output
            .split_once("meta l4proto udp meta mark set 0x21")
            .unwrap()
            .0;
        for rule in [
            "meta mark 0x1 return",
            "meta mark 0x4 return",
            "meta mark 0x21 drop",
            "udp dport 53 return",
            "udp sport 53 return",
            "udp dport 1053 fib daddr type local return",
            "203.0.113.0/24",
            "2001:db8:1::/48",
        ] {
            assert!(before_mark.contains(rule), "{rule}");
        }
        assert!(!output.contains("udp dport 1053 return"));
        assert!(nat.contains("meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :1053"));
        assert!(nat.contains("meta nfproto ipv6 meta l4proto udp th dport 53 drop"));
        assert!(nat.contains("meta nfproto ipv6 return"));
        assert!(nat.contains("meta l4proto tcp redirect to :7891"));
        assert!(pre.contains("tproxy ip to :7891 accept"));
        assert!(!pre.contains("tproxy ip6 to :7891"));
        assert!(pre.contains("tcp dport 53 drop"));
        let (dns, _) = pre.split_once("xudao udp socket forwarded").unwrap();
        let (exempt, queries) = dns
            .split_once("udp dport 53 ct direction reply return")
            .unwrap();
        assert!(exempt.contains("ip daddr @bypass4 return"));
        assert!(exempt.contains("2001:db8:1::/48"));
        assert!(exempt.contains("udp sport 53 udp dport != 53 return"));
        assert!(!dns.contains("udp sport 53 return"));
        assert!(!dns.contains("udp dport 53 return"));
        assert!(queries.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 drop"));
        assert!(!queries.contains("meta nfproto ipv4 meta l4proto udp udp dport 53 drop"));
        assert!(before_mark.contains(BYPASS_LOCAL));
        assert!(queries.contains(BYPASS_LOCAL));
    }

    #[test]
    fn handoff_and_forwarding_commit_after_tproxy_and_fail_closed() {
        let rules = script(7891, None, true, true, Capture::Socket(sockets()));
        let pre = chain_body(&rules, "prerouting");
        let (local, lan) = pre.split_once("meta mark 0x1 return").unwrap();
        assert!(local.contains("iifname \"lo\" meta l4proto udp meta mark 0x1 counter return comment \"xudao udp socket assigned\""));
        assert_eq!(local.matches("iifname \"lo\" meta mark 0x21 ").count(), 2);
        assert_eq!(
            local
                .matches("comment \"xudao udp socket fallback\"")
                .count(),
            2
        );
        assert!(local.trim_end().ends_with("meta mark 0x21 drop"));
        assert_eq!(
            lan.matches("comment \"xudao udp socket forwarded\"")
                .count(),
            2
        );
        let uid = rustix::process::geteuid().as_raw();
        for target in ["ip to 127.0.0.1:34567", "ip6 to [::1]:34568"] {
            let deliver =
                format!("tproxy {target} meta skuid {uid} counter meta mark set 0x1 accept");
            assert!(local.contains(&deliver));
            assert!(lan.contains(&deliver));
        }
        let (before, after) = lan.split_once("udp tproxy").unwrap();
        for rule in [
            "meta mark 0x4 return",
            "iifname \"lo\" meta l4proto udp return",
            "ip daddr @bypass4 return",
            "udp dport 443 drop",
            "udp dport 53 return",
        ] {
            assert!(before.contains(rule), "{rule}");
        }
        assert!(after.contains("meta l4proto udp drop"));
        let input = chain_body(&rules, "input_udp");
        assert!(input.contains("ip daddr 127.0.0.1 udp dport 34567 drop"));
        assert!(input.contains("ip6 daddr ::1 udp dport 34568 drop"));
        assert!(
            chain_body(&rules, "postrouting_udp")
                .contains("oifname != \"lo\" meta l4proto udp meta mark { 0x1, 0x21 } drop")
        );
    }

    #[test]
    fn tcp_and_udp_share_only_the_required_local_routes() {
        for tcp6 in [false, true] {
            for udp6 in [false, true] {
                let capture = Capture::Socket(SocketCapture {
                    v6_port: udp6.then_some(34568),
                    ..sockets()
                });
                assert_eq!(
                    capture.local_routes(Families { v4: true, v6: tcp6 }).v6,
                    tcp6 || udp6
                );
                assert_eq!(capture.local_routes(Families::V6), Families::DUAL);
                let rules = script(7891, None, false, tcp6, capture);
                assert_eq!(rules.contains("tproxy ip6 to :7891"), tcp6);
                assert_eq!(rules.contains("tproxy ip6 to [::1]:34568"), udp6);
                assert_eq!(
                    rules.contains("meta nfproto ipv4 meta l4proto udp meta mark set 0x21"),
                    !udp6
                );
                assert_eq!(rules.contains("ip6 daddr ::1 udp dport 34568 drop"), udp6);
                assert_eq!(
                    rules.contains("meta nfproto ipv4 meta l4proto udp drop"),
                    !udp6
                );
            }
        }
    }

    #[test]
    fn invalid_listener_ports_fail_before_any_kernel_operation() {
        for (port, v4_port, v6_port) in [(0, 1, None), (1, 0, None), (1, 1, Some(0))] {
            let udp = SocketCapture {
                v4_port,
                v6_port,
                ..sockets()
            };
            assert!(matches!(
                apply_udp_socket(
                    port,
                    None,
                    false,
                    Families::V4,
                    udp,
                    CaptureSwitches::default(),
                    &CaptureScope::default()
                ),
                Err(DataPathError::ZeroPort)
            ));
        }
    }

    fn transparent_listener(address: IpAddr) -> UdpSocket {
        let addr = SocketAddr::new(address, 0);
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None).unwrap();
        if address.is_ipv4() {
            socket.set_ip_transparent_v4(true).unwrap();
        } else {
            socket.set_ip_transparent_v6(true).unwrap();
        }
        socket.bind(&addr.into()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket.into()
    }

    fn check_competing_socket(sender: &UdpSocket, destination: &str, port: u16) {
        let target = SocketAddr::new(destination.parse().unwrap(), port);
        // meta skuid uses the credentials at socket creation. Confine the
        // foreign file credentials to a short-lived thread in this netns.
        let socket = std::thread::spawn(move || {
            // SAFETY: setfsuid takes a numeric UID and affects only this thread.
            // Passing the invalid UID reads back the current value without changing it.
            let fsuid = unsafe {
                libc::setfsuid(65534);
                libc::setfsuid(libc::uid_t::MAX)
            };
            assert_eq!(fsuid, 65534, "the fixture needs a mapped foreign UID");
            assert_ne!(rustix::process::geteuid().as_raw(), 65534);
            Socket::new(Domain::for_address(target), Type::DGRAM, None)
        })
        .join()
        .unwrap()
        .unwrap();
        if target.is_ipv4() {
            socket.set_ip_transparent_v4(true).unwrap();
        } else {
            socket.set_ip_transparent_v6(true).unwrap();
        }
        socket.bind(&target.into()).unwrap();
        socket
            .connect(&sender.local_addr().unwrap().into())
            .unwrap();
        let competing = UdpSocket::from(socket);
        competing
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        sender.send_to(b"foreign", target).unwrap();
        assert_eq!(
            competing.recv(&mut [0; 16]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "{target}"
        );
    }

    fn ip(command: &str) {
        run_ip(&command.split_ascii_whitespace().collect::<Vec<_>>()).unwrap();
    }

    #[test]
    #[ignore = "requires sudo -n unshare -n with XUDAO_UDP_SOCKET_NETNS=1"]
    fn netns_socket_fallback_and_cleanup() {
        if std::env::var("XUDAO_UDP_SOCKET_NETNS").as_deref() != Ok("1") {
            return;
        }
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        ip("link set lo up");
        ip("link add name vtx type veth peer name vrx address 02:00:00:00:01:02");
        ip("link set vtx up");
        ip("link set vrx up");
        ip("addr add 192.0.2.1/24 dev vtx");
        ip("addr add 2001:db8::1/64 dev vtx nodad");
        ip("addr add 198.51.100.1/24 dev vrx");
        ip("addr add 2001:db8:1::1/64 dev vrx nodad");
        ip("neigh add 192.0.2.2 dev vtx lladdr 02:00:00:00:01:02 nud permanent");
        ip("-6 neigh add 2001:db8::2 dev vtx lladdr 02:00:00:00:01:02 nud permanent");
        let v4 = transparent_listener(Ipv4Addr::LOCALHOST.into());
        let v6 = transparent_listener(Ipv6Addr::LOCALHOST.into());
        let udp = SocketCapture {
            v4_port: v4.local_addr().unwrap().port(),
            v6_port: Some(v6.local_addr().unwrap().port()),
            ..sockets()
        };
        let start = || {
            apply_udp_socket(
                7891,
                Some(dns(1053, true)),
                true,
                Families::V4,
                udp,
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
        };
        for family in ["-4", "-6"] {
            for selector in [
                "pref 90 fwmark 0x4",
                "pref 200 fwmark 0x4/0xff",
                "pref 200",
                "pref 200 fwmark 0x80/0x80",
                "pref 200 not fwmark 0/2",
            ] {
                ip(&format!("{family} rule add {selector} blackhole"));
                assert!(
                    matches!(start(), Err(DataPathError::RouteCapture(reason))
                    if reason.contains(family) && reason.contains("0x4")),
                    "{family} {selector}"
                );
                ip(&format!("{family} rule del {selector} blackhole"));
            }
        }
        ip("-6 rule add pref 200 fwmark 0x21 lookup main");
        assert!(matches!(start(), Err(DataPathError::RouteCapture(_))));
        assert!(health::table_listing(health::deadline()).unwrap().is_none());
        ip("-6 rule del pref 200 fwmark 0x21 lookup main");
        ip("route add blackhole 198.51.100.0/24 table 2023");
        assert!(matches!(start(), Err(DataPathError::RouteCapture(_))));
        ip("route del blackhole 198.51.100.0/24 table 2023");
        ip("rule add pref 100 fwmark 0x80 lookup main");
        for (family, chain, reason) in [
            (
                "ip",
                "type filter hook forward priority filter; policy drop;",
                "FORWARD",
            ),
            (
                "ip6",
                "type filter hook forward priority filter; udp dport 19000 drop",
                "FORWARD",
            ),
            (
                "inet",
                "type filter hook forward priority filter; drop",
                "FORWARD",
            ),
            (
                "ip",
                "type nat hook prerouting priority dstnat; udp dport 19000 dnat to 127.0.0.1",
                "DNAT",
            ),
            (
                "inet",
                "type nat hook output priority dstnat; udp dport 19000 redirect to :9000",
                "redirect",
            ),
            (
                "inet",
                "type filter hook prerouting priority filter; udp dport 19000 ip6 daddr set ::1",
                "DNAT",
            ),
        ] {
            run_nft(&format!(
                "table {family} conflict {{\n chain test {{\n {chain}\n }}\n}}\n"
            ))
            .unwrap();
            assert!(
                matches!(start(), Err(DataPathError::NftOwnership(message)) if message.contains(reason)),
                "{family} {chain}"
            );
            assert!(health::table_listing(health::deadline()).unwrap().is_none());
            run_nft(&format!("delete table {family} conflict\n")).unwrap();
        }
        run_nft(
            "add table inet probe\n\
             add chain inet probe late { type filter hook prerouting priority filter; }\n\
             add rule inet probe late meta mark set 0x21\n",
        )
        .unwrap();
        assert!(matches!(start(), Err(DataPathError::NftOwnership(_))));
        run_nft(
            "flush chain inet probe late\n\
             add chain inet probe input { type filter hook input priority filter; }\n\
             add chain inet probe output { type filter hook output priority filter; }\n\
             add chain inet probe forward { type filter hook forward priority filter; }\n\
             add rule inet probe input udp dport 19003 drop\n\
             add rule inet probe output udp dport 19003 drop\n\
             add rule inet probe forward counter\n\
             add rule inet probe late iifname \"lo\" udp dport 19003 counter drop\n\
             add rule inet probe late udp dport 19001 counter comment \"leaked\"\n\
             add rule inet probe late iifname \"vrx\" udp dport 1053 counter comment \"lan\"\n\
             add rule inet probe late iifname \"vrx\" udp dport 19002 meta mark 0x4 counter comment \"bypass\"\n",
        ).unwrap();
        let rules = || run_ip_program(None, &["rule", "show"]).unwrap();
        let foreign = rules();
        let peers = [
            (&v4, "192.0.2.1", "192.0.2.2", "198.51.100.77"),
            (&v6, "2001:db8::1", "2001:db8::2", "2001:db8:1::77"),
        ];
        // The resolver-port exemption is local only. Prove that remote 1053
        // takes the ordinary loopback fallback before simulating LAN traffic.
        {
            let _control = start().unwrap();
            for (listener, source, dest, _) in peers {
                let client = UdpSocket::bind((source, 0)).unwrap();
                client.send_to(b"remote", (dest, 1053)).unwrap();
                let mut bytes = [0; 16];
                let (len, peer) = listener.recv_from(&mut bytes).unwrap();
                assert_eq!(&bytes[..len], b"remote");
                assert_eq!(peer, client.local_addr().unwrap());
            }
            assert_eq!(packets("xudao udp socket fallback"), 2);
            assert_eq!(packets("xudao udp socket forwarded"), 0);
            assert_eq!(packets("lan"), 0);
        }
        let guard = start().unwrap();
        // Both veth ends live in this namespace. Let only the synthetic LAN
        // tuples leave vtx unmarked and count vrx ingress before TPROXY.
        run_nft(
            "add chain inet probe early { type filter hook prerouting priority mangle - 1; }\n",
        )
        .unwrap();
        for (listener, _, dest, remote) in peers {
            let proto = if listener.local_addr().unwrap().is_ipv4() {
                "ip"
            } else {
                "ip6"
            };
            let tuple = format!("{proto} saddr {remote} {proto} daddr {dest} udp dport 1053");
            run_nft(&format!(
                "insert rule inet xudao output_udp oifname \"vtx\" meta mark 0 {tuple} return\n\
                 add rule inet probe early iifname \"vrx\" meta mark 0 {tuple} counter comment \"lan {proto}\"\n"
            )).unwrap();
        }
        guard.check_capture().unwrap();
        assert_eq!(guard.routes.len(), 2);
        assert!(
            guard
                .routes
                .iter()
                .all(|route| !route.udp && route.device == "lo")
        );
        for (listener, source, dest, remote) in peers {
            let client = UdpSocket::bind((source, 0)).unwrap();
            let resolver = UdpSocket::bind((listener.local_addr().unwrap().ip(), 1053)).unwrap();
            resolver
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            client
                .send_to(b"private", listener.local_addr().unwrap())
                .unwrap();
            assert!(client.send_to(b"quic", (dest, 443)).is_err());
            let marked = socket2::SockRef::from(&client);
            marked.set_mark(REQUEST).unwrap();
            assert!(client.send_to(b"premarked", (dest, 19002)).is_err());
            marked.set_mark(crate::OUTBOUND_MARK).unwrap();
            client.send_to(b"bypass", (dest, 19002)).unwrap();
            marked.set_mark(0).unwrap();
            let mut bytes = [0; 16];
            client.send_to(b"dns", (dest, 53)).unwrap();
            let (len, _) = resolver.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"dns");
            let service = UdpSocket::bind((source, 0)).unwrap();
            service
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            client
                .send_to(b"local", service.local_addr().unwrap())
                .unwrap();
            let (len, _) = service.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"local");
            client.send_to(b"fallback", (dest, 19000)).unwrap();
            let (len, peer) = listener.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"fallback");
            assert_eq!(peer, client.local_addr().unwrap());

            let lan = transparent_listener(remote.parse().unwrap());
            lan.send_to(b"forwarded", (dest, 1053)).unwrap();
            let (len, peer) = listener.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"forwarded");
            assert_eq!(peer, lan.local_addr().unwrap());

            check_competing_socket(&client, dest, 19000);
            check_competing_socket(&lan, dest, 1053);
        }
        drop((v4, v6));
        let local = UdpSocket::bind("192.0.2.1:0").unwrap();
        local.send_to(b"miss", "192.0.2.2:19001").unwrap();
        let lan = transparent_listener("198.51.100.77".parse().unwrap());
        lan.send_to(b"miss", "192.0.2.2:1053").unwrap();
        assert_eq!(packets("xudao udp socket assigned"), 0);
        assert_eq!(packets("xudao udp socket fallback"), 2);
        assert_eq!(packets("xudao udp socket forwarded"), 2);
        assert_eq!(packets("leaked"), 0);
        // Each family sends a good datagram and a competing-socket probe.
        // IPv4 also exercises a missing listener after the sockets close.
        assert_eq!(packets("lan ip"), 3);
        assert_eq!(packets("lan ip6"), 2);
        assert_eq!(packets("lan"), 2);
        assert_eq!(packets("bypass"), 2);
        ip("-6 rule del pref 100 fwmark 1/1 table 2023 protocol 242");
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::RouteCapture(_))
        ));
        run_nft("flush chain inet xudao input_udp\n").unwrap();
        assert!(matches!(
            guard.check_capture(),
            Err(DataPathError::NftCapture(_))
        ));
        drop(guard);
        assert!(health::table_listing(health::deadline()).unwrap().is_none());
        assert_eq!(rules(), foreign);
        let again = start().unwrap();
        again.check_capture().unwrap();
    }
}
