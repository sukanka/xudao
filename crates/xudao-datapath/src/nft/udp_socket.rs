//! Loopback delivery for ADR 0048. Only the route-output hook produces a
//! request. TCX consumes it on success, and prerouting consumes every miss.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use serde_json::Value;
pub(super) use xudao_ebpf::abi::udp_socket::REQUEST_MARK as REQUEST;

use super::{
    DataPathError, MARK, NFT_PROGRAM, OUTBOUND_MARK, RULE_PRIORITY, SocketCapture, TCP_ROUTE_TABLE,
    UdpRules, dns_prerouting_rules, health, mark_number, policy, rule_excludes_mark,
};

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
        let mut forwarded = dns_prerouting_rules(self.dns_targets, ipv6, false);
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

/// Check both families before installing even the first route. A foreign rule
/// referencing the empty table would start using our default on activation.
pub(super) fn check_reservation(ipv6: bool) -> Result<(), DataPathError> {
    let deadline = health::deadline();
    for family in ["-4", "-6"] {
        if family == "-6" && !ipv6 {
            continue;
        }
        let query =
            |args: &[&str]| health::listing("ip", args, None, policy::MAX_BATCH_OUTPUT, deadline);
        match query(&[family, "route", "show", "table", TCP_ROUTE_TABLE]) {
            Ok(bytes) if bytes.is_empty() => {}
            Ok(_) => {
                return Err(DataPathError::RouteCapture(format!(
                    "UDP socket routing conflict: ip {family} table {TCP_ROUTE_TABLE} already contains routes"
                )));
            }
            Err(DataPathError::CommandFailed { stderr, .. })
                if stderr.contains("FIB table does not exist") => {}
            Err(error) => return Err(error),
        }
        let bytes = query(&[family, "-N", "-j", "-d", "rule", "show"])?;
        let rules: Vec<Value> = serde_json::from_slice(&bytes).map_err(|_| {
            DataPathError::RouteCapture(format!("invalid ip {family} policy routing listing"))
        })?;
        if let Some(rule) = rules.iter().find(|rule| policy_conflict(rule)) {
            return Err(DataPathError::RouteCapture(format!(
                "UDP socket routing conflict: ip {family} rule at priority {} can divert raw replies marked {OUTBOUND_MARK:#x} or overlap capture (request {REQUEST:#x}, fwmark {MARK:#x}/{MARK:#x} lookup {TCP_ROUTE_TABLE})",
                rule["priority"]
            )));
        }
    }

    let bytes = health::listing(
        NFT_PROGRAM,
        &["-j", "-t", "list", "ruleset"],
        None,
        health::MAX_LISTING,
        deadline,
    )?;
    let nft: Value = serde_json::from_slice(&bytes)
        .map_err(|_| DataPathError::NftCapture("invalid nft ruleset listing"))?;
    let entries = nft["nftables"]
        .as_array()
        .ok_or(DataPathError::NftCapture("invalid nft ruleset listing"))?;
    // A writer may synthesize or overwrite the request, even via a map or a
    // conntrack copy. Read-only mark matches and later filters remain valid.
    if entries.iter().any(|entry| {
        entry["rule"]["expr"].as_array().is_some_and(|expr| {
            expr.iter()
                .any(|stmt| stmt["mangle"]["key"]["meta"]["key"] == "mark")
        })
    }) {
        return Err(DataPathError::NftOwnership(format!(
            "a packet mark writer can conflict with UDP socket mark {REQUEST:#x}"
        )));
    }
    check_firewall(entries, ipv6)
}

// TUN traffic traverses FORWARD, but transparent sockets use INPUT. Also,
// the FIB exemptions run before destination NAT can change the local tuple.
fn check_firewall(entries: &[Value], ipv6: bool) -> Result<(), DataPathError> {
    let dormant: HashSet<_> = entries
        .iter()
        .filter_map(|entry| entry.get("table"))
        .filter(|table| {
            table["flags"]
                .as_array()
                .is_some_and(|flags| flags.iter().any(|flag| flag == "dormant"))
        })
        .filter_map(|table| Some((table["family"].as_str()?, table["name"].as_str()?)))
        .collect();
    let mut rules = HashMap::<_, Vec<_>>::new();
    let mut pending = Vec::new();
    let forward_conflict = |family: &str, table: &str, chain: &str| {
        DataPathError::NftOwnership(format!(
            "UDP socket delivery via INPUT would bypass FORWARD filtering in {family} {table} {chain}"
        ))
    };
    for entry in entries {
        let Some(item) = entry.get("chain").or_else(|| entry.get("rule")) else {
            continue;
        };
        let field = |key: &str| {
            item[key]
                .as_str()
                .ok_or(DataPathError::NftCapture("invalid nft chain or rule"))
        };
        let family = field("family")?;
        let table = field("table")?;
        if !(matches!(family, "ip" | "inet") || ipv6 && family == "ip6")
            || dormant.contains(&(family, table))
        {
            continue;
        }
        if entry.get("rule").is_some() {
            let expr = item["expr"]
                .as_array()
                .ok_or(DataPathError::NftCapture("invalid nft rule expressions"))?;
            rules
                .entry((family, table, field("chain")?))
                .or_default()
                .push(expr);
            continue;
        }
        let name = field("name")?;
        let Some(hook) = item["hook"].as_str() else {
            continue;
        };
        match hook {
            "forward" if item["policy"] != "accept" => {
                return Err(forward_conflict(family, table, name));
            }
            "forward" | "prerouting" | "output" => (),
            _ => continue,
        }
        pending.push((family, table, name, hook, item["type"] == "nat"));
    }

    // Follow only helper chains reachable from the hooks that can conflict.
    let mut seen = HashSet::new();
    while let Some((family, table, chain, hook, nat)) = pending.pop() {
        if !seen.insert((family, table, chain, hook, nat)) {
            continue;
        }
        for expr in rules.get(&(family, table, chain)).into_iter().flatten() {
            for stmt in expr.iter() {
                let test = &stmt["match"];
                if test["left"]["payload"]["protocol"] == "tcp"
                    || (test["left"]["meta"]["key"] == "l4proto"
                        && test["op"] == "=="
                        && test["right"] == "tcp")
                {
                    break;
                }
                if let Some(target) = stmt.get("jump").or_else(|| stmt.get("goto")) {
                    let target = target["target"]
                        .as_str()
                        .ok_or(DataPathError::NftCapture("invalid nft jump target"))?;
                    pending.push((family, table, target, hook, nat));
                } else if hook == "forward" {
                    if !["match", "counter", "log", "accept", "return", "continue"]
                        .iter()
                        .any(|key| stmt.get(key).is_some())
                    {
                        return Err(forward_conflict(family, table, chain));
                    }
                } else if rewrites_destination(stmt, nat) {
                    return Err(DataPathError::NftOwnership(format!(
                        "UDP socket locality check precedes possible DNAT or redirect at {hook} in {family} {table} {chain}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn rewrites_destination(stmt: &Value, nat: bool) -> bool {
    // Terse listings omit named verdict map elements. A NAT chain can
    // delegate DNAT via such a map. Ordinary filter verdicts are harmless.
    let payload = &stmt["mangle"]["key"]["payload"];
    stmt.get("dnat").is_some()
        || stmt.get("redirect").is_some()
        || (nat && stmt.get("vmap").is_some())
        || matches!(stmt["xt"]["name"].as_str(), Some("DNAT" | "REDIRECT"))
        || matches!(
            (payload["protocol"].as_str(), payload["field"].as_str()),
            (Some("ip" | "ip6"), Some("daddr")) | (Some("udp" | "th"), Some("dport"))
        )
}

fn policy_conflict(rule: &Value) -> bool {
    let (Some(priority), Ok(ours)) = (mark_number(&rule["priority"]), RULE_PRIORITY.parse::<u32>())
    else {
        return true;
    };
    if policy::id(&rule["table"], TCP_ROUTE_TABLE) {
        return true;
    }
    if rule.get("fwmark").is_none() && rule.get("fwmask").is_none() {
        // Only the kernel local lookup may precede capture. Raw replies then
        // need the normal main lookup, even for clients outside this host.
        const MAIN_PRIORITY: u32 = 32766;
        if priority <= ours {
            return !(priority == 0 && policy::id(&rule["table"], "255"));
        }
        return priority <= MAIN_PRIORITY && !policy::id(&rule["table"], "254");
    }
    if !rule_excludes_mark(rule, OUTBOUND_MARK) {
        return true;
    }
    if priority <= ours {
        return !rule_excludes_mark(rule, REQUEST) || !rule_excludes_mark(rule, MARK);
    }
    // Our 1/1 lookup would shadow any later selector that admits an odd
    // mark. Hold the low bit set and try matching every other bit, then
    // differing on every other bit for an inverted selector (any mask).
    let Some(mark) = mark_number(&rule["fwmark"]) else {
        return true;
    };
    !rule_excludes_mark(rule, mark | MARK) || !rule_excludes_mark(rule, !mark | MARK)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::time::Duration;

    use serde_json::json;
    use socket2::{Domain, Socket, Type};

    use super::super::tests::{chain_body, dns};
    use super::super::{
        Capture, DnsTargets, apply_udp_socket, health, nft_command, run_ip, run_ip_program,
        run_nft, script,
    };
    use super::*;

    fn sockets() -> SocketCapture<'static> {
        SocketCapture {
            v4_port: 34567,
            v6_port: Some(34568),
            dns_targets: DnsTargets::default(),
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
            dns_targets: DnsTargets::from_bound_addr("127.0.0.1:1053".parse().unwrap(), false),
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
            "udp dport 1053 return",
            "203.0.113.0/24",
            "2001:db8:1::/48",
        ] {
            assert!(before_mark.contains(rule), "{rule}");
        }
        assert!(nat.contains("meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :1053"));
        assert!(nat.contains("meta nfproto ipv6 return"));
        assert!(nat.contains("meta l4proto tcp redirect to :7891"));
        assert!(pre.contains("tproxy ip to :7891 accept"));
        assert!(!pre.contains("tproxy ip6 to :7891"));
        assert!(pre.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 return"));
        assert!(!pre.contains("meta nfproto ipv4 meta l4proto udp udp dport 53 return"));
        assert!(pre.contains("udp sport 53 return"));
        assert!(before_mark.contains(BYPASS_LOCAL));
        assert!(
            pre.split_once("xudao udp socket forwarded")
                .unwrap()
                .0
                .contains(BYPASS_LOCAL)
        );
        assert!(pre.contains("ip daddr @bypass4 return"));
        assert!(pre.contains("2001:db8:1::/48"));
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
                assert_eq!(capture.needs_ipv6_local_route(tcp6), tcp6 || udp6);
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
                apply_udp_socket(port, None, false, false, udp),
                Err(DataPathError::ZeroPort)
            ));
        }
    }

    #[test]
    fn reserve_the_exact_handoff_and_delivery_marks_and_the_shared_table() {
        for rule in [
            json!({"priority": 0, "src": "all", "table": "255", "protocol": "2"}),
            json!({"priority": 32766, "table": "254"}),
            json!({"priority": 32767, "table": "253"}),
            json!({"priority": 200, "table": 254}),
            json!({"priority": 100, "fwmark": "0x80", "fwmask": "0x80"}),
            json!({"priority": 90, "fwmark": 128}),
            json!({"priority": 110, "fwmark": 128}),
            json!({"priority": 90, "fwmark": "0x81"}),
            json!({"priority": 150, "fwmark": "0x80", "fwmask": "0x81"}),
            json!({"priority": 80, "fwmark": "0x0", "fwmask": "0x80", "not": null}),
        ] {
            assert!(!policy_conflict(&rule), "{rule}");
        }
        for rule in [
            json!({"priority": 50, "src": "all", "table": "254"}),
            json!({"priority": 200, "table": "1000"}),
            json!({"priority": 101, "action": "6"}),
            json!({"priority": 90, "fwmark": "0x4"}),
            json!({"priority": 100, "fwmark": "0x4", "fwmask": "0x4"}),
            json!({"priority": 40000, "fwmark": 4}),
            json!({"priority": 80, "fwmark": "0x1", "fwmask": "0x1", "not": null}),
            json!({"priority": 150, "fwmark": "0x80", "fwmask": "0x80"}),
            json!({"priority": 150, "fwmark": 0, "fwmask": 2, "not": null}),
            json!({"priority": 100, "fwmark": "0x1"}),
            json!({"priority": 100, "fwmark": "0x20", "fwmask": "0x20"}),
            json!({"priority": 150, "fwmark": "0x21"}),
            json!({"priority": 150, "fwmark": "0x81", "fwmask": "0xff"}),
            json!({"priority": 150, "fwmark": 33, "fwmask": 255}),
            json!({"priority": 90, "not": null, "fwmark": 1, "fwmask": 1, "iif": "lo"}),
            json!({"priority": 101, "fwmark": 4, "table": "2023"}),
            json!({"priority": 100, "fwmark": 4, "fwmask": "bad"}),
            json!({"fwmark": 4}),
        ] {
            assert!(policy_conflict(&rule), "{rule}");
        }
    }

    #[test]
    fn firewall_checks_follow_only_active_udp_paths() {
        let mut entries = vec![
            json!({"table":{"family":"ip","name":"fw","flags":["dormant"]}}),
            json!({"chain":{"family":"ip","table":"fw","name":"f","hook":"forward","policy":"drop"}}),
            json!({"chain":{"family":"bridge","table":"fw","name":"f","hook":"forward","policy":"drop"}}),
            json!({"chain":{"family":"inet","table":"fw","name":"f","hook":"forward","policy":"accept"}}),
            json!({"rule":{"family":"inet","table":"fw","chain":"f","expr":[{"counter":{}},{"accept":null}]}}),
            json!({"chain":{"family":"inet","table":"fw","name":"o","type":"nat","hook":"output"}}),
            json!({"rule":{"family":"inet","table":"fw","chain":"o","expr":[
                {"match":{"left":{"payload":{"protocol":"tcp","field":"dport"}},"op":"==","right":443}},
                {"redirect":{"port":9090}}
            ]}}),
            json!({"rule":{"family":"inet","table":"fw","chain":"helper","expr":[{"redirect":null}]}}),
            json!({"rule":{"family":"ip","table":"fw","chain":"f","expr":[{"drop":null}]}}),
        ];
        assert!(check_firewall(&entries, true).is_ok());
        entries.push(json!({"rule":{"family":"inet","table":"fw","chain":"o","expr":[{"goto":{"target":"helper"}}]}}));
        assert!(
            matches!(check_firewall(&entries, true), Err(DataPathError::NftOwnership(reason)) if reason.contains("redirect"))
        );
        entries.pop();
        entries.push(json!({"chain":{"family":"ip6","table":"fw","name":"f","hook":"forward","policy":"accept"}}));
        entries.push(json!({"rule":{"family":"ip6","table":"fw","chain":"f","expr":[{"jump":{"target":"block"}}]}}));
        entries.push(
            json!({"rule":{"family":"ip6","table":"fw","chain":"block","expr":[{"reject":null}]}}),
        );
        assert!(check_firewall(&entries, false).is_ok());
        assert!(
            matches!(check_firewall(&entries, true), Err(DataPathError::NftOwnership(reason)) if reason.contains("FORWARD"))
        );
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
            unsafe { libc::setfsuid(65534) };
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

    fn packets(comment: &str) -> u64 {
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
        let start = || apply_udp_socket(7891, Some(dns(1053, true)), true, false, udp);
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
        let guard = start().unwrap();
        guard.check_capture().unwrap();
        assert_eq!(guard.routes.len(), 2);
        assert!(
            guard
                .routes
                .iter()
                .all(|route| !route.udp && route.device == "lo")
        );
        for (listener, source, dest, remote) in [
            (&v4, "192.0.2.1", "192.0.2.2", "198.51.100.77"),
            (&v6, "2001:db8::1", "2001:db8::2", "2001:db8:1::77"),
        ] {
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

            // Output exempts the DNS listener port, so this unmarked datagram
            // crosses the veth pair and enters as ordinary forwarded traffic.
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
