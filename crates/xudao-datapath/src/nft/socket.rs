//! Policy and firewall reservations shared by transparent socket delivery.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::{
    DataPathError, MARK, NFT_PROGRAM, OUTBOUND_MARK, RULE_PRIORITY, TCP_ROUTE_TABLE, health,
    mark_number, policy, rule_excludes_mark, udp_socket::REQUEST,
};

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
    use serde_json::json;

    use super::*;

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
}
