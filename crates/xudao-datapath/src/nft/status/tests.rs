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

fn add_guards(entries: &mut Vec<Value>, proto: &str) {
    for hook in ["input", "postrouting"] {
        let name = format!("{hook}_{proto}");
        entries.push(chain(&name, "filter", hook, 0));
        let gate = if hook == "input" {
            json!({"match":{"left":{"payload":{"protocol":proto,"field":"dport"}},"op":"==","right":9012}})
        } else {
            meta("l4proto", proto)
        };
        entries.push(rule(&name, "", json!([gate, {"drop":null}])));
    }
}

fn add_direct(entries: &mut Vec<Value>) {
    for (i, family) in ["ipv4", "ipv6"].into_iter().enumerate() {
        entries.insert(4+i, rule("output_nat", &format!("xudao local tcp direct {}", &family[2..]), json!([
            meta("mark", 0), meta("nfproto",family),
            {"match":{"left":{"ct":{"key":"protocol","dir":"original"}},"op":"==","right":"tcp"}},
            {"jump":{"target":"local_tcp_direct"}}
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
    add_guards(entries, "udp");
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
    for (addr, n) in [("127.0.0.1", 3), ("::1", 4)] {
        let proxy = json!({"tproxy":{"addr":addr, "port":9012}});
        entries.push(rule(
            "prerouting",
            "xudao udp socket fallback",
            json!([lo, meta("mark",33), udp, proxy, uid, counter(n), set(1), {"accept":null}]),
        ));
        entries.push(rule(
            "prerouting",
            "xudao udp socket forwarded",
            json!([udp, proxy, uid, counter(n), set(1), {"accept":null}]),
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
            json!([syn, {"mangle":{"key":{"ct":{"key":"mark"}},"value":64}}, {"return":null}]),
        ),
    );
    add_guards(entries, "tcp");
    entries.extend([
        chain("output_tcp", "route", "output", -99),
        rule("output_tcp", "", json!([tcp, set(65)])),
        private("tcp_socket_owner"),
        rule("prerouting", "xudao tcp socket assigned", json!([lo,tcp,meta("mark",1),syn,uid,counter(11),{"accept":null}])),
        rule("prerouting", "", json!([lo,tcp,meta("mark",65),{"tproxy":{"addr":"127.0.0.1","port":7892}},{"jump":{"target":"tcp_socket_owner"}}])),
        rule("prerouting", "xudao tcp socket drop", json!([tcp,meta("mark",65),counter(1),{"drop":null}])),
        rule("prerouting", "xudao tcp socket drop", json!([lo,tcp,meta("mark",1),counter(2),{"drop":null}])),
        rule("tcp_socket_owner", "xudao tcp socket fallback", json!([syn,uid,counter(2),set(1),{"accept":null}])),
        rule("tcp_socket_owner", "xudao tcp socket established", json!([{"match":{"left":{"ct":{"key":"state"}},"op":"in","right":"established"}},counter(10),set(1),{"accept":null}])),
    ]);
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
    entries[4]["rule"]["expr"][3]["jump"]["target"] = json!("other");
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
        e["rule"]["expr"][1]["tproxy"]["addr"] != "::1"
            && e["rule"]["expr"][3]["tproxy"]["addr"] != "::1"
    });
    let report = snapshot(&entries);
    assert_eq!(report.udp_socket.rules, "incomplete");
    assert!(report.udp_socket.fallback.is_none());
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
        rule["rule"]["expr"][3]["counter"]["bytes"] = invalid;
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
        presence(Ok(s.as_bytes().to_vec()), "priority", |row| {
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
}
