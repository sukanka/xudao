//! Policy and firewall reservations shared by transparent socket delivery.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use serde_json::Value;

use super::{
    DataPathError, Families, Guard, MARK, NFT_PROGRAM, OUTBOUND_MARK, RULE_PRIORITY, TABLE_NAME,
    TCP_ROUTE_TABLE, fast_path, health, mark_number, policy, rule_excludes_mark, tcp_socket,
    udp_socket,
};

pub(super) type BaseRules = HashMap<u64, Value>;

fn entries(bytes: &[u8]) -> Result<Vec<Value>, DataPathError> {
    if bytes.len() > health::MAX_LISTING {
        return Err(DataPathError::NftCapture("oversized nft ruleset listing"));
    }
    #[derive(serde::Deserialize)]
    struct Dump {
        nftables: Vec<Value>,
    }
    serde_json::from_slice::<Dump>(bytes)
        .map(|dump| dump.nftables)
        .map_err(|_| DataPathError::NftCapture("invalid nft ruleset listing"))
}

fn table_handle(table: &Value, owner: &str) -> Option<u64> {
    (table["family"] == "inet" && table["name"] == TABLE_NAME && table["comment"] == owner)
        .then(|| table["handle"].as_u64())
        .flatten()
}

// nft echoes literal sets in source order but lists them in kernel order.
// Keep expression order significant, including the ownership read-back.
fn normalize_sets(rule: &mut Value) {
    if let Some(expr) = rule.get_mut("expr").and_then(Value::as_array_mut) {
        for stmt in expr {
            if let Some(set) = stmt
                .get_mut("match")
                .and_then(|m| m.get_mut("right"))
                .and_then(|rhs| rhs.get_mut("set"))
                .and_then(Value::as_array_mut)
            {
                set.sort_by_cached_key(Value::to_string);
            }
        }
    }
}

pub(super) fn base_rules(bytes: &[u8], owner: &str) -> Result<(u64, BaseRules), DataPathError> {
    let mut handle = None;
    let mut rules = BaseRules::new();
    for mut entry in entries(bytes)? {
        if let Some(table) = entry["create"].get("table") {
            handle = table_handle(table, owner);
        }
        if let Some(rule) = entry.get_mut("add").and_then(|item| item.get_mut("rule")) {
            let id = rule["handle"]
                .as_u64()
                .ok_or(DataPathError::NftCapture("missing socket rule handle"))?;
            normalize_sets(rule);
            if rules.insert(id, rule.take()).is_some() {
                return Err(DataPathError::NftCapture("duplicate socket rule handle"));
            }
        }
    }
    match handle {
        Some(handle) if !rules.is_empty() => Ok((handle, rules)),
        _ => Err(DataPathError::NftCapture(
            "missing socket table transaction echo",
        )),
    }
}

fn exclude_owned(entries: &mut Vec<Value>, guard: &Guard) -> Result<(), DataPathError> {
    if !entries.iter().any(|entry| {
        table_handle(&entry["table"], &guard.owner)
            .is_some_and(|handle| Some(handle) == guard.handle)
    }) {
        return Err(DataPathError::NftOwnership(
            "socket table changed during reservation check".into(),
        ));
    }
    let mut matched = 0;
    entries.retain_mut(|entry| {
        // Check any additions inside the dormant reservation as if active.
        if table_handle(&entry["table"], &guard.owner).is_some() {
            return false;
        }
        let Some(rule) = entry.get_mut("rule") else {
            return true;
        };
        if rule["family"] != "inet" || rule["table"] != TABLE_NAME {
            return true;
        }
        // nft replace preserves handles. Compare stateless expressions too.
        if let Some(expected) = rule["handle"]
            .as_u64()
            .and_then(|id| guard.socket_rules.get(&id))
        {
            normalize_sets(rule);
            if rule == expected {
                matched += 1;
                return false;
            }
        }
        !fast_path::is_lan_writer(rule)
    });
    if matched != guard.socket_rules.len() {
        return Err(DataPathError::NftCapture("socket capture rule changed"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Mode {
    pub tcp: bool,
    pub udp: bool,
}

impl Mode {
    /// Check both families before installing even the first route. A foreign rule
    /// referencing the empty table would start using our default on activation.
    pub(super) fn check_reservation(self, local: Families) -> Result<(), DataPathError> {
        self.check(local, None, health::deadline())
    }

    pub(super) fn recheck(self, guard: &Guard, deadline: Instant) -> Result<(), DataPathError> {
        if !self.tcp && !self.udp {
            return Ok(());
        }
        let installed = |ipv6| {
            guard
                .routes
                .iter()
                .any(|route| route.ipv6 == ipv6 && !route.udp)
        };
        let local = Families {
            v4: installed(false),
            v6: installed(true),
        };
        self.check(local, Some(guard), deadline)
    }

    fn check(
        self,
        families: Families,
        guard: Option<&Guard>,
        deadline: Instant,
    ) -> Result<(), DataPathError> {
        let scope = match (self.tcp, self.udp) {
            (true, true) => "TCP/UDP",
            (true, false) => "TCP",
            _ => "UDP",
        };
        if self.tcp {
            super::local_tcp::check_legacy_xtables()
                .map_err(|error| DataPathError::NftOwnership(error.to_string()))?;
        }
        for (family, needed) in [("-4", families.v4), ("-6", families.v6)] {
            if !needed {
                continue;
            }
            let query = |args: &[&str]| {
                health::listing("ip", args, None, policy::MAX_BATCH_OUTPUT, deadline)
            };
            let decode = |bytes: &[u8]| -> Result<Vec<Value>, _> {
                serde_json::from_slice(bytes).map_err(|_| {
                    DataPathError::RouteCapture(format!(
                        "invalid ip {family} policy routing listing"
                    ))
                })
            };
            let mut local = match query(&[
                family,
                "-N",
                "-j",
                "-d",
                "route",
                "show",
                "table",
                TCP_ROUTE_TABLE,
            ]) {
                Ok(bytes) => decode(&bytes)?,
                Err(DataPathError::CommandFailed { stderr, .. })
                    if stderr.contains("FIB table does not exist") && guard.is_none() =>
                {
                    Vec::new()
                }
                Err(error) => return Err(error),
            };
            let mut rules = decode(&query(&[family, "-N", "-j", "-d", "rule", "show"])?)?;
            if let Some(guard) = guard {
                policy::exclude_owned(&guard.routes, family == "-6", &mut rules, &mut local);
            }
            if !local.is_empty() {
                return Err(DataPathError::RouteCapture(format!(
                    "{scope} socket routing conflict: ip {family} table {TCP_ROUTE_TABLE} contains foreign routes"
                )));
            }
            for (enabled, request) in [
                (self.tcp, tcp_socket::REQUEST_MARK),
                (self.udp, udp_socket::REQUEST),
            ] {
                if enabled
                    && let Some(rule) = rules.iter().find(|rule| policy_conflict(rule, request))
                {
                    return Err(DataPathError::RouteCapture(format!(
                        "{scope} socket routing conflict: ip {family} rule at priority {} can divert replies marked {OUTBOUND_MARK:#x} or overlap capture (request {request:#x}, fwmark {MARK:#x}/{MARK:#x} lookup {TCP_ROUTE_TABLE})",
                        rule["priority"]
                    )));
                }
            }
        }

        let bytes = health::listing(
            NFT_PROGRAM,
            &["-j", "-a", "-s", "-t", "list", "ruleset"],
            None,
            health::MAX_LISTING,
            deadline,
        )?;
        let mut entries = entries(&bytes)?;
        if let Some(guard) = guard {
            exclude_owned(&mut entries, guard)?;
        }
        self.check_ruleset(&entries, families)
    }

    fn check_ruleset(self, entries: &[Value], families: Families) -> Result<(), DataPathError> {
        // A map or conntrack copy can synthesize a request. Mark matches alone
        // are harmless. Only TCP reserves a connection mark across packets.
        for stmt in entries
            .iter()
            .filter_map(|entry| entry["rule"]["expr"].as_array())
            .flatten()
        {
            let key = &stmt["mangle"]["key"];
            let xt = stmt["xt"]["name"].as_str();
            if self.tcp && (key["ct"]["key"] == "label" || xt == Some("connlabel")) {
                return Err(DataPathError::NftOwnership(
                    "a conntrack label writer can conflict with TCP socket ownership".into(),
                ));
            }
            if self.tcp && (key["ct"]["key"] == "mark" || xt == Some("CONNMARK")) {
                return Err(DataPathError::NftOwnership(format!(
                    "a conntrack mark writer can conflict with TCP socket mark {:#x}",
                    tcp_socket::CONNTRACK_MARK
                )));
            }
            if key["meta"]["key"] == "mark" || matches!(xt, Some("MARK" | "CONNMARK")) {
                let (name, request) = if self.tcp {
                    ("TCP", tcp_socket::REQUEST_MARK)
                } else {
                    ("UDP", udp_socket::REQUEST)
                };
                return Err(DataPathError::NftOwnership(format!(
                    "a packet mark writer can conflict with {name} socket mark {request:#x}"
                )));
            }
        }
        if self.tcp {
            check_firewall(entries, families, true)?;
        }
        if self.udp {
            check_firewall(entries, families, false)?;
        }
        Ok(())
    }
}

// TUN traffic traverses FORWARD, but transparent sockets use INPUT. Also,
// the FIB exemptions run before destination NAT can change the local tuple.
fn check_firewall(entries: &[Value], families: Families, tcp: bool) -> Result<(), DataPathError> {
    let other = if tcp { "udp" } else { "tcp" };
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
        if !(family == "inet"
            || families.v4 && family == "ip"
            || families.v6 && family == "ip6"
            || tcp && family == "netdev")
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
            // Local TCP never changes the forwarding path. UDP sockets do.
            "forward" if tcp => continue,
            "forward" if item["policy"] != "accept" => {
                return Err(forward_conflict(family, table, name));
            }
            "forward" | "prerouting" | "output" => (),
            "input" | "postrouting" | "ingress" | "egress" if tcp => (),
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
                if test["left"]["payload"]["protocol"] == other
                    || (test["left"]["meta"]["key"] == "l4proto"
                        && test["op"] == "=="
                        && test["right"] == other)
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
                } else if rewrites_tuple(stmt, nat, tcp) {
                    let transport = if tcp { "TCP" } else { "UDP" };
                    return Err(DataPathError::NftOwnership(format!(
                        "{transport} socket delivery conflicts with possible DNAT, redirect or tuple rewrite at {hook} in {family} {table} {chain}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn rewrites_tuple(stmt: &Value, nat: bool, tcp: bool) -> bool {
    // A terse listing omits verdict map targets. TCP must also exclude
    // stateless rewrites of either endpoint, including raw payload writes.
    let key = &stmt["mangle"]["key"];
    let payload = &key["payload"];
    let protocol = payload["protocol"].as_str();
    let field = payload["field"].as_str();
    let xt = stmt["xt"]["name"].as_str();
    if stmt.get("dnat").is_some()
        || stmt.get("redirect").is_some()
        || ((nat || tcp) && stmt.get("vmap").is_some())
        || matches!(xt, Some("DNAT" | "REDIRECT"))
        || matches!(protocol, Some("ip" | "ip6")) && field == Some("daddr")
    {
        return true;
    }
    if !tcp {
        return matches!(protocol, Some("udp" | "th")) && field == Some("dport");
    }
    ["snat", "masquerade", "tproxy", "notrack"]
        .iter()
        .any(|name| stmt.get(name).is_some())
        || matches!(
            xt,
            Some("SNAT" | "MASQUERADE" | "TPROXY" | "CT" | "NOTRACK")
        )
        || key["ct"]["key"] == "zone"
        || payload.get("base").is_some()
        || matches!(
            (protocol, field),
            (Some("ip" | "ip6"), Some("saddr" | "protocol" | "nexthdr"))
                | (Some("tcp" | "th"), Some("sport" | "dport"))
        )
}

fn policy_conflict(rule: &Value, request: u32) -> bool {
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
        return !rule_excludes_mark(rule, request) || !rule_excludes_mark(rule, MARK);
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
    use serde_json::json;

    use super::*;

    #[test]
    fn transaction_echo_normalizes_only_unordered_sets() {
        let echo = json!({"nftables":[
            {"create":{"table":{"family":"inet","name":TABLE_NAME,"handle":14,"comment":"owner"}}},
            {"add":{"rule":{"chain":"prerouting","handle":18,"expr":[
                {"match":{"right":{"set":["new","established"]}}}, {"accept":null}
            ]}}}
        ]});
        let bytes = serde_json::to_vec(&echo).unwrap();
        assert!(base_rules(&bytes, "wrong").is_err());
        let (handle, rules) = base_rules(&bytes, "owner").unwrap();
        assert_eq!(handle, 14);
        assert_eq!(
            rules[&18]["expr"][0]["match"]["right"]["set"],
            json!(["established", "new"])
        );
        assert_eq!(rules[&18]["expr"][1], json!({"accept":null}));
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
            assert!(!policy_conflict(&rule, udp_socket::REQUEST), "{rule}");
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
            assert!(policy_conflict(&rule, udp_socket::REQUEST), "{rule}");
        }
    }

    #[test]
    fn tcp_reserves_both_handoff_marks_without_claiming_udp_requests() {
        for rule in [
            json!({"priority":90,"fwmark":"0x41"}),
            json!({"priority":100,"fwmark":"0x40","fwmask":"0x40"}),
            json!({"priority":80,"fwmark":1}),
            json!({"priority":200,"fwmark":65}),
            json!({"priority":90,"fwmark":4}),
            json!({"priority":90,"fwmark":65,"not":null,"iif":"lo"}),
            json!({"priority":200,"fwmark":128,"table":"2023"}),
        ] {
            assert!(policy_conflict(&rule, tcp_socket::REQUEST_MARK), "{rule}");
        }
        for (mark, tcp_conflict) in [(0x41, true), (0x21, false)] {
            let rule = json!({"priority":90,"fwmark":mark});
            assert_eq!(
                policy_conflict(&rule, tcp_socket::REQUEST_MARK),
                tcp_conflict
            );
            assert_ne!(policy_conflict(&rule, udp_socket::REQUEST), tcp_conflict);
        }
    }

    #[test]
    fn tcp_rejects_mark_writers_and_reachable_tuple_changes_but_allows_filters() {
        let tcp = Mode {
            tcp: true,
            udp: false,
        };
        let udp = Mode {
            tcp: false,
            udp: true,
        };
        let both = Mode {
            tcp: true,
            udp: true,
        };
        let mut entries = vec![
            json!({"chain":{"family":"inet","table":"fw","name":"out","hook":"output","type":"filter"}}),
            json!({"rule":{"family":"inet","table":"fw","chain":"out","expr":[{"jump":{"target":"helper"}}]}}),
            json!({"rule":{"family":"inet","table":"fw","chain":"helper","expr":[{"match":{"left":{"ct":{"key":"mark"}},"op":"==","right":64}},{"counter":{}},{"drop":null}]}}),
        ];
        both.check_ruleset(&entries, Families::DUAL).unwrap();
        let rule = |expr: Value| json!({"rule":{"family":"inet","table":"fw","chain":"helper","expr":expr}});
        for stmt in [
            json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":{"ct":{"key":"mark"}}}}),
            json!({"mangle":{"key":{"ct":{"key":"mark"}},"value":64}}),
            json!({"xt":{"name":"CONNMARK"}}),
            json!({"mangle":{"key":{"ct":{"key":"label"}},"value":119}}),
            json!({"xt":{"name":"connlabel"}}),
            json!({"mangle":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"value":8080}}),
            json!({"mangle":{"key":{"payload":{"protocol":"ip6","field":"daddr"}},"value":"::1"}}),
            json!({"mangle":{"key":{"payload":{"base":"th","offset":16,"len":16}},"value":443}}),
            json!({"notrack":null}),
            json!({"tproxy":{"port":7891}}),
            json!({"dnat":{"addr":"127.0.0.1"}}),
            json!({"vmap":{}}),
        ] {
            entries.push(rule(json!([stmt])));
            assert!(
                tcp.check_ruleset(&entries, Families::DUAL).is_err(),
                "{stmt}"
            );
            assert!(
                both.check_ruleset(&entries, Families::DUAL).is_err(),
                "{stmt}"
            );
            entries.pop();
        }
        for (protocol, permitted, rejected) in [("udp", tcp, udp), ("tcp", udp, tcp)] {
            entries.push(rule(json!([
                {"match":{"left":{"payload":{"protocol":protocol,"field":"dport"}},"op":"==","right":443}},
                {"redirect":{"port":9000}}
            ])));
            permitted.check_ruleset(&entries, Families::DUAL).unwrap();
            assert!(rejected.check_ruleset(&entries, Families::DUAL).is_err());
            assert!(both.check_ruleset(&entries, Families::DUAL).is_err());
            entries.pop();
        }
        entries.push(json!({"chain":{"family":"ip","table":"fw","name":"fwd","hook":"forward","policy":"drop"}}));
        tcp.check_ruleset(&entries, Families::DUAL).unwrap();
        assert!(both.check_ruleset(&entries, Families::DUAL).is_err());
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
        assert!(check_firewall(&entries, Families::DUAL, false).is_ok());
        entries.push(json!({"rule":{"family":"inet","table":"fw","chain":"o","expr":[{"goto":{"target":"helper"}}]}}));
        assert!(
            matches!(check_firewall(&entries, Families::DUAL, false), Err(DataPathError::NftOwnership(reason)) if reason.contains("redirect"))
        );
        entries.pop();
        entries.push(json!({"chain":{"family":"ip6","table":"fw","name":"f","hook":"forward","policy":"accept"}}));
        entries.push(json!({"rule":{"family":"ip6","table":"fw","chain":"f","expr":[{"jump":{"target":"block"}}]}}));
        entries.push(
            json!({"rule":{"family":"ip6","table":"fw","chain":"block","expr":[{"reject":null}]}}),
        );
        assert!(check_firewall(&entries, Families::V4, false).is_ok());
        assert!(
            matches!(check_firewall(&entries, Families::DUAL, false), Err(DataPathError::NftOwnership(reason)) if reason.contains("FORWARD"))
        );
    }
}
