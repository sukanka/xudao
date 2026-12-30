use serde_json::json;

use super::*;

const OWNER: &str = "xudao-datapath pid=23 tun=";

fn chain(name: &str, kind: &str, hook: &str, prio: i32) -> Value {
    json!({"chain":{"family":"inet", "table":"xudao", "name":name, "type":kind, "hook":hook, "prio":prio}})
}

fn private(name: &str) -> Value {
    json!({"chain":{"family":"inet", "table":"xudao", "name":name}})
}

fn rule(chain: &str, tag: &str, expr: Value) -> Value {
    json!({"rule":{"family":"inet", "table":"xudao", "chain":chain, "comment":tag, "expr":expr}})
}

fn meta(key: &str, right: impl Serialize) -> Value {
    json!({"match":{"left":{"meta":{"key":key}},"op":"==","right":right}})
}

fn set(mark: u32) -> Value {
    json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":mark}})
}

fn counter(n: u64) -> Value {
    json!({"counter":{"packets":n, "bytes":n}})
}

fn snapshot(entries: &[Value]) -> CaptureStatus {
    CaptureStatus::from_nft(Ok(serde_json::to_vec(&json!({"nftables":entries})).unwrap()))
}

fn base() -> Vec<Value> {
    vec![
        json!({"table":{"family":"inet","name":"xudao","handle":17,"comment":OWNER}}),
        chain("prerouting", "filter", "prerouting", -150),
        chain("output_nat", "nat", "output", -100),
        rule("prerouting", "", json!([meta("mark", 1), {"return":null}])),
        rule(
            "output_nat",
            "xudao local tcp redirect",
            json!([meta("l4proto", "tcp"), {"redirect":{"port":7891}}]),
        ),
    ]
}

fn payload(proto: &str, field: &str, right: impl Serialize) -> Value {
    json!({"match":{"left":{"payload":{"protocol":proto,"field":field}},"op":"==","right":right}})
}

fn original() -> Value {
    json!({"match":{"left":{"ct":{"key":"direction"}},"op":"==","right":"original"}})
}

fn labels() -> Value {
    json!({"|":crate::nft::TCP_LABELS})
}

fn owned() -> Value {
    json!({"match":{"left":{"&":[{"ct":{"key":"label"}},labels()]},"op":"==","right":labels()}})
}

fn add_guards(entries: &mut Vec<Value>, proto: &str, request: u32) {
    entries.push(chain(&format!("input_{proto}"), "filter", "input", 0));
    let post = format!("postrouting_{proto}");
    entries.push(chain(&post, "filter", "postrouting", 0));
    let other = json!({"match":{"left":{"meta":{"key":"oifname"}},"op":"!=","right":"lo"}});
    entries.push(rule(
        &post,
        "",
        json!([other,meta("l4proto",proto),meta("mark",json!({"set":[1,request]})),{"drop":null}]),
    ));
    if proto == "tcp" {
        entries.push(rule(
            &post,
            "",
            json!([other,meta("l4proto",proto), original(), owned(), {"drop":null}]),
        ));
    }
}

fn add_direct(entries: &mut Vec<Value>) {
    for (i, family) in ["ipv4", "ipv6"].into_iter().enumerate() {
        entries.insert(4+i, rule("output_nat", &format!("xudao local tcp direct {}", &family[2..]), json!([
            meta("mark", 0), meta("nfproto",family),
            {"match":{"left":{"ct":{"key":"protocol","dir":"original"}},"op":"==","right":"tcp"}},
            original(), {"jump":{"target":"local_tcp_direct"}}
        ])));
    }
    entries.push(private("local_tcp_direct"));
    entries.push(rule(
        "local_tcp_direct",
        "",
        json!([{"xt":{"type":"match","name":"bpf"}},counter(0),{"accept":null}]),
    ));
}

fn add_udp(entries: &mut Vec<Value>) {
    add_guards(entries, "udp", 33);
    let udp = meta("l4proto", "udp");
    let lo = meta("iifname", "lo");
    let uid = meta("skuid", 1000);
    entries.extend([
        chain("output_udp", "route", "output", -149),
        rule("output_udp", "", json!([udp, set(33)])),
        rule(
            "prerouting",
            "xudao udp socket assigned",
            json!([lo,udp,meta("mark",1),counter(0),{"return":null}]),
        ),
    ]);
    for chain in ["output_udp", "prerouting"] {
        entries.push(rule(
            chain,
            "",
            json!([udp, meta("mark",33), {"drop":null}]),
        ));
    }
    for (proto, family, addr, n) in [("ip", "ipv4", "127.0.0.1", 3), ("ip6", "ipv6", "::1", 4)] {
        let proxy = json!({"tproxy":{"family":proto, "addr":addr, "port":9012}});
        entries.push(rule(
            "input_udp",
            "",
            json!([payload(proto,"daddr",addr),payload("udp","dport",9012),{"drop":null}]),
        ));
        entries.push(rule(
            "prerouting",
            "xudao udp socket fallback",
            json!([lo, meta("mark",33), meta("nfproto",family), udp, proxy, uid, counter(n), set(1), {"accept":null}]),
        ));
        entries.push(rule(
            "prerouting",
            "xudao udp socket forwarded",
            json!([meta("nfproto",family), udp, proxy, uid, counter(n), set(1), {"accept":null}]),
        ));
    }
}

fn add_tcp(entries: &mut Vec<Value>) {
    let tcp = meta("l4proto", "tcp");
    let lo = meta("iifname", "lo");
    let uid = meta("skuid", 1000);
    let syn = json!({"match":{"left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},23]},"op":"==","right":"syn"}});
    let redirect = entries
        .iter()
        .position(|e| e["rule"]["comment"] == "xudao local tcp redirect")
        .unwrap();
    entries.insert(
        redirect,
        rule(
            "output_nat",
            "xudao tcp socket select v4",
            json!([payload("ip","hdrlength",5),meta("mark",0),original(),syn,
                {"match":{"left":{"ct":{"key":"mark"}},"op":"==","right":0}},
                {"mangle":{"key":{"ct":{"key":"label"}},"value":labels()}},owned(),
                {"mangle":{"key":{"ct":{"key":"mark"}},"value":64}}, {"return":null}]),
        ),
    );
    add_guards(entries, "tcp", 65);
    entries.extend([
        chain("output_tcp", "route", "output", -99),
        rule("output_tcp", "", json!([tcp,meta("mark",65),{"drop":null}])),
        rule("output_tcp", "", json!([tcp, original(), owned(), set(65)])),
        rule("input_tcp", "", json!([payload("ip","daddr","127.0.0.1"),payload("tcp","dport",7892),{"drop":null}])),
        private("tcp_socket_owner"),
        rule("prerouting", "xudao tcp socket assigned", json!([lo,original(),owned(),meta("mark",1),syn,uid,counter(11),{"accept":null}])),
        rule("prerouting", "", json!([lo,tcp,original(),owned(),meta("mark",65),meta("nfproto","ipv4"),{"tproxy":{"family":"ip","addr":"127.0.0.1","port":7892}},{"jump":{"target":"tcp_socket_owner"}}])),
        rule("prerouting", "xudao tcp socket drop", json!([tcp,meta("mark",65),counter(1),{"drop":null}])),
        rule("prerouting", "xudao tcp socket drop", json!([lo,tcp,meta("mark",1),counter(2),{"drop":null}])),
        rule("tcp_socket_owner", "", json!([{"match":{"left":{"meta":{"key":"skuid"}},"op":"!=","right":1000}},{"return":null}])),
        rule("tcp_socket_owner", "xudao tcp socket fallback", json!([syn,uid,counter(2),set(1),{"accept":null}])),
        rule("tcp_socket_owner", "xudao tcp socket established", json!([{"match":{"left":{"payload":{"protocol":"tcp","field":"flags"}},"op":"!","right":"syn"}},{"match":{"left":{"ct":{"key":"state"}},"op":"in","right":"established"}},counter(10),set(1),{"accept":null}])),
    ]);
}

// Use a second nft process to read the kernel's normalized expressions. A
// list command in the installation transaction can return nft's cached AST.
#[test]
#[ignore = "requires unshare with user and network namespaces and nftables"]
fn netns_generated_capture_rules() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use crate::nft::{
        Capture, CaptureScope, CaptureSwitches, DnsListener, Families, ForwardedDns, TcpRules,
        UdpCapture, capture_script,
    };

    let listener = DnsListener::new("127.0.0.1:1053".parse().unwrap(), (false, false));
    let dns_targets = ForwardedDns {
        tcp: listener.tcp_target(),
        udp: Some(listener.udp_targets()),
    };
    let check = |capture, tcp, tcp_state, udp_state| {
        let script = capture_script(
            7891,
            Some(listener.redirect()),
            true,
            Families::DUAL,
            capture,
            tcp,
            CaptureSwitches::default(),
            &CaptureScope::default(),
        );
        let mut child = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--net",
                "sh",
                "-ec",
                "nft -f - && nft -j -a -t list table inet xudao",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let report = CaptureStatus::from_nft(Ok(output.stdout));
        assert_eq!(report.capture, "dormant", "{report}");
        assert_eq!(report.tcp_socket.rules, tcp_state, "{report}");
        assert_eq!(report.udp_socket.rules, udp_state, "{report}");
        assert!(report.diagnostics.is_empty(), "{report}");
    };
    let tun = Capture::Tun(UdpCapture {
        device: "xu0",
        ipv6: true,
        dns_targets,
        route_exclude: &[],
    });
    check(Capture::Tcp, TcpRules::default(), "absent", "absent");
    check(tun, TcpRules::default(), "absent", "absent");
    #[cfg(feature = "ebpf")]
    {
        use crate::nft::{SocketCapture, TcpSocketCapture};

        let dual = TcpSocketCapture {
            v4_port: Some(34569),
            v6_port: Some(34570),
        };
        check(tun, dual.rules(), "present", "absent");
        for v6_port in [None, Some(34568)] {
            let udp = Capture::Socket(SocketCapture {
                v4_port: 34567,
                v6_port,
                dns_targets,
                route_exclude: &[],
            });
            check(udp, TcpRules::default(), "absent", "present");
            for (v4_port, v6_port) in [
                (Some(34569), None),
                (None, Some(34570)),
                (Some(34569), Some(34570)),
            ] {
                let tcp = TcpSocketCapture { v4_port, v6_port };
                check(udp, tcp.rules(), "present", "present");
                if v4_port.is_some() && v6_port.is_some() {
                    let mut damaged = tcp.rules();
                    damaged.loopback = damaged
                        .loopback
                        .lines()
                        .filter(|l| !l.contains("tproxy ip6"))
                        .collect::<Vec<_>>()
                        .join("\n")
                        + "\n";
                    check(udp, damaged, "incomplete", "present");
                }
            }
        }
    }
}

#[test]
fn table_identity_and_core_hooks_control_capture() {
    let mut entries = base();
    let report = snapshot(&entries);
    assert_eq!(report.capture, "active-looking");
    assert_eq!((report.pid, report.tun), (Some(23), None));
    assert_eq!(report.udp_socket.rules, "absent");
    entries[0]["table"]["comment"] = json!(format!("{OWNER}xu0"));
    assert_eq!(snapshot(&entries).capture, "incomplete");
    entries.push(chain("output_udp", "route", "output", -150));
    assert_eq!(snapshot(&entries).chains.unwrap().output_udp, "empty");
    entries.push(rule(
        "output_udp",
        "",
        json!([meta("l4proto", "udp"), set(2)]),
    ));
    let report = snapshot(&entries);
    assert_eq!(report.capture, "active-looking");
    assert_eq!(report.tun.as_deref(), Some("xu0"));
    assert_eq!(report.udp_socket.rules, "absent");
    entries[3]["rule"]["comment"] = json!("xudao udp socket assigned");
    let report = snapshot(&entries);
    assert_eq!(report.capture, "active-looking");
    assert_eq!(report.udp_socket.rules, "incomplete");
    assert!(report.udp_socket.assigned.is_none());
    entries[1]["chain"]["hook"] = json!("input");
    assert_eq!(snapshot(&entries).capture, "incomplete");
    entries[0]["table"]["flags"] = json!(["dormant"]);
    assert_eq!(snapshot(&entries).capture, "dormant");
    entries[0]["table"]["comment"] = json!("xudao-datapath pid=023 tun=SECRET");
    entries[1]["chain"]["comment"] = json!(OWNER);
    add_direct(&mut entries);
    let report = snapshot(&entries);
    assert_eq!(report.capture, "foreign");
    assert!(!report.inspection_failed());
    assert!(report.local_tcp.direct.is_none());
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));
    entries.push(entries[0].clone());
    assert!(snapshot(&entries).inspection_failed());
}

#[test]
fn previous_udp_and_direct_then_combined_capture() {
    let mut entries = base();
    add_direct(&mut entries);
    add_udp(&mut entries);
    let report = snapshot(&entries);
    assert_eq!(report.capture, "active-looking");
    assert_eq!(report.local_tcp.rules, "present");
    assert_eq!(report.udp_socket.rules, "present");
    assert_eq!(report.tcp_socket.rules, "absent");
    assert!(report.to_string().contains("DIRECT=0/0"));
    add_tcp(&mut entries);
    let report = serde_json::to_value(snapshot(&entries)).unwrap();
    assert_eq!(report["udp_socket"]["assigned"], counter(0)["counter"]);
    assert_eq!(report["udp_socket"]["fallback"], counter(7)["counter"]);
    assert_eq!(report["udp_socket"]["forwarded"], counter(7)["counter"]);
    assert_eq!(report["local_tcp"]["rules"], "present");
    assert_eq!(report["tcp_socket"]["rules"], "present");
    assert_eq!(report["tcp_socket"]["drop"], counter(3)["counter"]);
    assert_eq!(report["tcp_socket"]["assigned"], counter(11)["counter"]);
    assert_eq!(report["tcp_socket"]["fallback"], counter(2)["counter"]);
    assert_eq!(report["tcp_socket"]["established"], counter(10)["counter"]);
    assert!(report["lan_interfaces"].is_null());
    assert_eq!(report["tcp_socket"]["tcx"], "unknown");
}

#[test]
fn comments_cannot_replace_jumps_counters_or_hooks() {
    let mut entries = base();
    add_direct(&mut entries);
    add_udp(&mut entries);
    add_tcp(&mut entries);
    entries[4]["rule"]["expr"][4]["jump"]["target"] = json!("other");
    assert_eq!(snapshot(&entries).local_tcp.rules, "incomplete");
    for entry in &mut entries {
        if entry["chain"]["name"] == "input_tcp" {
            entry["chain"]["hook"] = json!("output");
        }
        if entry["rule"]["comment"] == "xudao udp socket fallback" {
            entry["rule"]["expr"] = json!([counter(55),{"accept":null}]);
        }
        if entry["rule"]["chain"] == "local_tcp_direct" {
            entry["rule"]["expr"][0]["xt"]["name"] = json!("other");
        }
    }
    let report = snapshot(&entries);
    assert_eq!(report.capture, "active-looking");
    assert!(report.local_tcp.direct.is_none());
    assert_eq!(report.tcp_socket.rules, "incomplete");
    assert_eq!(report.udp_socket.rules, "incomplete");
    assert!(report.udp_socket.fallback.is_none());
    assert_eq!(report.udp_socket.forwarded.unwrap().packets, 7);
    entries.retain(|e| e["chain"]["name"] != "output_udp" && e["rule"]["chain"] != "output_udp");
    assert_eq!(snapshot(&entries).capture, "incomplete");
}

#[test]
fn tcp_requires_labels_owner_guard_and_matching_listener_families() {
    let mut entries = base();
    add_tcp(&mut entries);
    add_udp(&mut entries);
    for (chain, statement) in [
        ("output_nat", 6),
        ("output_tcp", 2),
        ("prerouting", 2),
        ("postrouting_tcp", 3),
    ] {
        let mut damaged = entries.clone();
        let rule = damaged
            .iter_mut()
            .find(|e| e["rule"]["chain"] == chain && e["rule"]["expr"][statement] == owned())
            .unwrap();
        rule["rule"]["expr"][statement]["match"]["right"] = json!({"|": [47, 55]});
        let report = snapshot(&damaged);
        assert_eq!(report.tcp_socket.rules, "incomplete", "{chain}");
        assert_eq!(report.udp_socket.rules, "present");
    }
    for (chain, tag) in [
        ("tcp_socket_owner", ""),
        ("output_nat", "xudao local tcp redirect"),
    ] {
        let mut damaged = entries.clone();
        damaged.retain(|e| e["rule"]["chain"] != chain || e["rule"]["comment"] != tag);
        assert_eq!(snapshot(&damaged).tcp_socket.rules, "incomplete", "{chain}");
    }
    let lookup = entries
        .iter_mut()
        .find(|e| e["rule"]["expr"][7]["jump"]["target"] == "tcp_socket_owner")
        .unwrap();
    lookup["rule"]["expr"][6]["tproxy"] = json!({"family":"ip6","addr":"::1","port":7892});
    assert_eq!(snapshot(&entries).tcp_socket.rules, "incomplete");
}

#[test]
fn invalid_dispatch_and_unexpected_references_are_incomplete() {
    let mut entries = base();
    add_direct(&mut entries);
    let mut changed = entries.clone();
    changed[4]["rule"]["expr"][2]["match"]["op"] = json!("!=");
    assert_eq!(snapshot(&changed).local_tcp.rules, "incomplete");
    let mut changed = entries.clone();
    changed[6]["rule"]["expr"][1]["redirect"]["port"] = json!(0);
    assert_eq!(snapshot(&changed).local_tcp.rules, "incomplete");
    entries.push(rule(
        "prerouting",
        "",
        json!([{"goto":{"target":"local_tcp_direct"}}]),
    ));
    assert_eq!(snapshot(&entries).local_tcp.rules, "incomplete");
}

#[test]
fn udp_remnants_and_mismatched_guards_cannot_look_complete() {
    let mut entries = base();
    add_udp(&mut entries);
    let mut damaged = entries.clone();
    damaged.retain(|e| e["rule"]["expr"][0]["match"]["right"] != "::1");
    assert_eq!(snapshot(&damaged).udp_socket.rules, "incomplete");
    let mut damaged = entries.clone();
    damaged.last_mut().unwrap()["rule"]["expr"][2]["tproxy"]["port"] = json!(9876);
    assert_eq!(snapshot(&damaged).udp_socket.rules, "incomplete");
    let mut damaged = entries.clone();
    damaged.last_mut().unwrap()["rule"]["expr"][3]["match"]["right"] = Value::Null;
    let report = snapshot(&damaged);
    assert_eq!(report.udp_socket.rules, "incomplete");
    assert!(report.udp_socket.forwarded.is_none());
    let mut damaged = entries.clone();
    damaged.retain(|e| {
        e["rule"]["chain"] != "output_udp" || e["rule"]["expr"][2].get("drop").is_none()
    });
    assert_eq!(snapshot(&damaged).udp_socket.rules, "incomplete");
    let mut remnants = base();
    remnants.extend(
        entries
            .into_iter()
            .filter(|e| e["rule"]["comment"] == "xudao udp socket assigned"),
    );
    let report = snapshot(&remnants);
    assert_eq!(report.capture, "incomplete");
    assert_eq!(report.udp_socket.rules, "incomplete");
}

#[test]
fn malformed_statements_cannot_make_a_hook_present() {
    for expr in [
        json!([null]),
        json!([{}]),
        json!([42]),
        json!([{"drop":false}]),
    ] {
        let mut entries = base();
        entries[3]["rule"]["expr"] = expr;
        assert!(snapshot(&entries).inspection_failed());
    }
}

#[test]
fn losing_one_drop_rule_does_not_leave_a_valid_tcp_total() {
    let mut entries = base();
    add_tcp(&mut entries);
    assert_eq!(snapshot(&entries).tcp_socket.rules, "present");
    let drop = entries
        .iter()
        .position(|e| e["rule"]["comment"] == "xudao tcp socket drop")
        .unwrap();
    entries.remove(drop);
    let report = snapshot(&entries);
    assert_eq!(report.tcp_socket.rules, "incomplete");
    assert!(report.tcp_socket.drop.is_none());
    assert_eq!(report.tcp_socket.assigned.unwrap().packets, 11);
}

#[test]
fn udp_distinguishes_ipv4_only_from_lost_ipv6_delivery() {
    let mut entries = base();
    add_udp(&mut entries);
    entries.retain(|e| {
        e["rule"]["expr"][2]["tproxy"]["addr"] != "::1"
            && e["rule"]["expr"][4]["tproxy"]["addr"] != "::1"
    });
    let report = snapshot(&entries);
    assert_eq!(report.udp_socket.rules, "incomplete");
    assert!(report.udp_socket.fallback.is_none());
    entries.retain(|e| e["rule"]["expr"][0]["match"]["right"] != "::1");
    let output = entries
        .iter_mut()
        .find(|e| e["rule"]["chain"] == "output_udp")
        .unwrap();
    output["rule"]["expr"] = json!([meta("nfproto", "ipv4"), meta("l4proto", "udp"), set(33)]);
    let report = snapshot(&entries);
    assert_eq!(report.udp_socket.rules, "present");
    assert_eq!(report.udp_socket.fallback.unwrap().bytes, 3);
    assert_eq!(report.udp_socket.forwarded.unwrap().packets, 3);
}

#[test]
fn malformed_or_overflowing_counter_never_yields_a_partial_sum() {
    let mut entries = base();
    add_udp(&mut entries);
    for invalid in [json!(-1), json!("45"), Value::Null, json!(u64::MAX)] {
        let rule = entries.last_mut().unwrap();
        rule["rule"]["expr"][4]["counter"]["bytes"] = invalid;
        let report = snapshot(&entries);
        assert!(!report.inspection_failed());
        assert_eq!(report.udp_socket.rules, "present");
        assert!(report.udp_socket.forwarded.is_none());
        assert!(report.to_string().contains("counter invalid"));
        assert_eq!(report.udp_socket.fallback.unwrap().bytes, 7);
    }
}

#[test]
fn query_failures_are_sanitized_and_distinct_from_absence() {
    let failed = |stderr: &str| {
        Err(DataPathError::CommandFailed {
            program: "nft",
            args: "SECRET".into(),
            stderr: stderr.into(),
        })
    };
    let absence = "Error: No such file or directory\nlist table inet xudao\n                ^^^^^";
    for missing in [
        absence,
        "Error: No such file or directory; did you mean table 'xu'?\nlist table inet xudao",
    ] {
        let report = CaptureStatus::from_nft(failed(missing));
        assert_eq!(report.capture, "absent");
        assert!(!report.inspection_failed());
    }
    for result in [
        failed("Operation not permitted SECRET"),
        failed(&format!("Permission denied SECRET\n{absence}")),
        failed("loader SECRET: No such file or directory"),
        failed("Error: No such file or directory\nother command\nlist table inet xudao"),
        failed("Error: No such file or directory SECRET\nlist table inet xudao"),
        Err(DataPathError::Command {
            program: "nft",
            args: "SECRET".into(),
            source: ErrorKind::TimedOut.into(),
        }),
        Ok(br#"{"nftables":["#.to_vec()),
        Ok(b"{}".to_vec()),
        Err(DataPathError::Command {
            program: "nft",
            args: "SECRET".into(),
            source: ErrorKind::NotFound.into(),
        }),
    ] {
        let report = CaptureStatus::from_nft(result);
        assert!(report.inspection_failed());
        assert_eq!(report.local_tcp.rules, "unknown");
        assert!(!report.to_string().contains("SECRET"));
        assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));
    }
    let mut report = snapshot(&base());
    report.attachments(failed("SECRET Permission denied"));
    assert!(!report.inspection_failed());
    assert!(report.to_string().contains("permission denied"));
    assert!(report.lan_interfaces.is_none());
}

#[test]
fn attachments_are_scoped_to_direction_and_device() {
    let mut report = snapshot(&base());
    report.attachments(Ok(br#"[{"tc":[
        {"devname":"lo","kind":"tcx/ingress","name":"xudao_udp_sock"},
        {"devname":"lan1","kind":"tcx/ingress","name":"xudao_tcp_sock"},
        {"devname":"lo","kind":"tcx/egress","name":"xudao_tcp_sock"},
        {"devname":"lan1","kind":"clsact/ingress","name":"xudao_classify"},
        {"devname":"lan1","kind":"clsact/ingress","name":"xudao_classify"},
        {"devname":"lan0","kind":"clsact/ingress","name":"xudao_classify"}
    ]}]"#
        .to_vec()));
    assert_eq!(report.tcp_socket.tcx, "absent");
    assert_eq!(report.udp_socket.tcx, "attached");
    assert_eq!(report.lan_interfaces.unwrap(), ["lan0", "lan1"]);
    for bytes in ["{}", "[]", r#"{"tc":[{}]}"#] {
        let mut report = snapshot(&base());
        report.attachments(Ok(bytes.as_bytes().to_vec()));
        assert_eq!(report.tcp_socket.tcx, "unknown");
        assert!(report.lan_interfaces.is_none());
    }
    let mut report = snapshot(&base());
    report.attachments(Ok(br#"{"tc":[
        {"devname":"lo","kind":"tcx/ingress","name":"xudao_tcp_sock"},
        {"devname":"bad\n","kind":"ingress","name":"xudao_classify"}
    ]}"#
    .to_vec()));
    assert_eq!(report.tcp_socket.tcx, "attached");
    assert!(report.lan_interfaces.is_none());
    assert!(!report.to_string().contains("bad"));
}

#[test]
fn restricted_tcx_names_do_not_hide_classic_lan_filters() {
    let mut report = snapshot(&base());
    report.attachments(Ok(br#"[{"tc":[
        {"devname":"lo","ifindex":1,"kind":"tcx/ingress","prog_id":37,"link_id":5},
        {"devname":"lo","kind":"clsact/ingress","id":38},
        {"devname":"lan+0","ifindex":2,"kind":"clsact/ingress","name":"xudao_classify","id":39},
        {"devname":"lan1","kind":"tcx/ingress","name":"xudao_classify"},
        {"devname":"lan2","kind":"clsact/egress","name":"xudao_classify"}
    ]}]"#
        .to_vec()));
    assert_eq!(report.tcp_socket.tcx, "unknown");
    assert_eq!(report.udp_socket.tcx, "unknown");
    assert_eq!(report.lan_interfaces.as_ref().unwrap(), &["lan+0"]);
    assert!(report.to_string().contains("lo TCX"));
    assert!(!report.inspection_failed());
}

#[test]
fn incomplete_links_only_affect_possible_matches() {
    for field in ["kind", "name", "devname"] {
        for missing in [Value::Null, json!(""), json!(23)] {
            let mut lan = json!({"devname":"lan0","kind":"clsact/ingress","name":"xudao_classify"});
            lan[field] = missing.clone();
            let mut tcp = json!({"devname":"lo","kind":"tcx/ingress","name":"xudao_tcp_sock"});
            tcp[field] = missing;
            let mut report = snapshot(&base());
            let links = json!({"tc":[lan, tcp,
                {"devname":"lo","kind":"tcx/ingress","name":"xudao_udp_sock"},
                {"devname":"lan2","kind":"clsact/ingress","name":"xudao_classify"}
            ]});
            report.attachments(Ok(serde_json::to_vec(&links).unwrap()));
            assert!(report.lan_interfaces.is_none());
            assert_eq!(report.tcp_socket.tcx, "unknown");
            assert_eq!(report.udp_socket.tcx, "attached");
            assert_eq!(report.diagnostics.len(), 2);
        }
    }
    let mut report = snapshot(&base());
    report.attachments(Ok(br#"{"tc":[
        {"devname":"lo","kind":"tcx/ingress","name":"xudao_tcp_sock"},
        {"devname":"lo","kind":"tcx/ingress","prog_id":11},
        {"devname":"lan0","kind":"tcx/ingress","prog_id":12}
    ]}"#
    .to_vec()));
    assert_eq!(report.tcp_socket.tcx, "attached");
    assert_eq!(report.udp_socket.tcx, "unknown");
    assert_eq!(report.lan_interfaces, Some(vec![]));
}

#[test]
fn lan_output_is_bounded_and_distinguishes_names_from_states() {
    let lan =
        |name: &str| json!({"devname": name, "kind":"clsact/ingress", "name":"xudao_classify"});
    let mut report = CaptureStatus::empty("absent");
    let tc = json!({"tc":[lan("none"),lan("unknown"),lan("br,1")]});
    report.attachments(Ok(serde_json::to_vec(&tc).unwrap()));
    let text = report.to_string();
    assert!(text.contains(r#"LAN ingress  "br,1", "none", "unknown""#));
    assert!(!text.contains("assigned="));
    assert!(!text.contains("Counters"));
    let mut many = (0..128)
        .map(|i| lan(&format!("lan{i}")))
        .collect::<Vec<_>>();
    assert_eq!(lan_interfaces(&many).unwrap().len(), 128);
    many.push(lan("overflow"));
    assert!(lan_interfaces(&many).is_none());
}

#[test]
fn routes_distinguish_exact_presence_absence_and_parse_failure() {
    let policy = PolicyRoute {
        ipv6: false,
        udp: false,
        device: "lo".into(),
    };
    let check = |s: &str| {
        presence(Ok(s.as_bytes().to_vec()), rule_row, |row| {
            policy.matches_rule(row)
        })
    };
    assert_eq!(
        check(r#"[{"priority":100,"table":2023,"protocol":242,"fwmark":1,"fwmask":1}]"#),
        "present"
    );
    assert_eq!(
        check(r#"[{"priority":100,"table":2023,"protocol":42,"fwmark":1,"fwmask":1}]"#),
        "absent"
    );
    assert_eq!(check("[]"), "absent");
    assert_eq!(check("["), "unknown");
    assert_eq!(check("[null]"), "unknown");
    assert_eq!(check("[{}]"), "unknown");
    assert_eq!(check(r#"[{"priority":100}]"#), "unknown");
    assert_eq!(
        check(r#"[{"priority":100,"protocol":"0","action":"6"}]"#),
        "absent"
    );
    assert_eq!(
        check(r#"[{"priority":100,"protocol":242,"table":2023,"fwmark":{}}]"#),
        "unknown"
    );
    assert_eq!(
        check(r#"[null,{"priority":100,"table":2023,"protocol":242,"fwmark":1,"fwmask":1}]"#),
        "present"
    );

    let default = |s: &str| {
        presence(Ok(s.as_bytes().to_vec()), default_row, |row| {
            policy.matches_default(row)
        })
    };
    assert_eq!(default(r#"[{"dst":"default"}]"#), "unknown");
    assert_eq!(
        default(r#"[{"type":"6","dst":"default","protocol":"3","scope":"0","flags":[]}]"#),
        "absent"
    );
    assert_eq!(
        default(
            r#"[{"type":"2","dst":"default","dev":"lo","protocol":"242","scope":"254","flags":null}]"#
        ),
        "unknown"
    );
    assert_eq!(
        default(
            r#"[{"type":"2","dst":"default","dev":"lo","protocol":"242","scope":"254","flags":[]}]"#
        ),
        "present"
    );
}
