//! Match kernel rules independently of the inspecting binary's feature set.
//! Comments identify candidates, never their actions.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;

use super::super::{MARK, TABLE_NAME, TCP_LABELS, TCP_REDIRECT_COMMENT, health, mark_number};
use super::{CaptureStatus, Chains, Counter, LocalTcp, TcpSocket, UdpSocket};

const LOCAL: &str = "local_tcp_direct";
const OWNER: &str = "tcp_socket_owner";
const TCP_REQUEST: u32 = 0x41;
const UDP_REQUEST: u32 = 0x21;

#[derive(Default)]
struct Chain<'a> {
    header: Option<&'a Value>,
    rules: Vec<&'a Value>,
}

impl Chain<'_> {
    fn hook(&self, kind: &str, hook: &str, priority: i64) -> &'static str {
        match self.header {
            None => "absent",
            Some(c) if c["type"] != kind || c["hook"] != hook || c["prio"] != priority => {
                "wrong-hook"
            }
            Some(_) if self.rules.is_empty() => "empty",
            Some(_) => "present",
        }
    }

    fn private(&self) -> bool {
        self.header
            .is_some_and(|c| c.get("hook").is_none() && c.get("type").is_none())
    }

    fn any(&self, test: impl Fn(&[Value]) -> bool) -> bool {
        self.rules.iter().any(|r| test(expr(r)))
    }

    fn tagged(&self, prefix: &str) -> bool {
        self.rules
            .iter()
            .any(|r| r["comment"].as_str().is_some_and(|s| s.starts_with(prefix)))
    }

    // The generator emits one counter per role, except for the two TCP drops
    // and per-family UDP deliveries. Never publish a partial or wrapped sum.
    fn counted(
        &self,
        tag: &str,
        expected: usize,
        mut shape: impl FnMut(usize, &[Value]) -> bool,
    ) -> (bool, Option<Counter>) {
        let mut rules = self.rules.iter().filter(|r| r["comment"] == tag);
        let mut total = Some(Counter::default());
        for i in 0..expected {
            let Some(rule) = rules.next() else {
                return (false, None);
            };
            let s = expr(rule);
            let mut counters = s.iter().filter_map(|stmt| stmt.get("counter"));
            let Some(counter) = counters.next() else {
                return (false, None);
            };
            if counters.next().is_some() || !shape(i, s) {
                return (false, None);
            }
            total = total.and_then(|sum| sum.add(counter));
        }
        if rules.next().is_some() {
            return (false, None);
        }
        (true, total)
    }
}

impl Counter {
    fn add(self, c: &Value) -> Option<Self> {
        Some(Self {
            packets: self.packets.checked_add(c["packets"].as_u64()?)?,
            bytes: self.bytes.checked_add(c["bytes"].as_u64()?)?,
        })
    }
}

fn expr(rule: &Value) -> &[Value] {
    rule["expr"].as_array().map_or(&[], Vec::as_slice)
}

fn meta_match(stmt: &Value, key: &str, op: &str, value: &str) -> bool {
    let m = &stmt["match"];
    m["left"]["meta"]["key"] == key && m["op"] == op && m["right"] == value
}

fn meta(gates: &[Value], key: &str, value: &str) -> bool {
    gates.iter().any(|s| meta_match(s, key, "==", value))
}

fn mark(gates: &[Value], expected: u32) -> bool {
    gates.iter().map(|s| &s["match"]).any(|m| {
        m["left"]["meta"]["key"] == "mark"
            && m["op"] == "=="
            && mark_number(&m["right"]) == Some(expected)
    })
}

fn set_mark(stmt: &Value, key: &str, value: u32) -> bool {
    stmt["mangle"]["key"][key]["key"] == "mark"
        && mark_number(&stmt["mangle"]["value"]) == Some(value)
}

fn port(value: &Value) -> bool {
    value.as_u64().is_some_and(|p| (1..=65535).contains(&p))
}

fn tproxy(stmt: &Value) -> bool {
    let proxy = &stmt["tproxy"];
    matches!(
        (proxy["family"].as_str(), proxy["addr"].as_str()),
        (Some("ip"), Some("127.0.0.1")) | (Some("ip6"), Some("::1"))
    ) && port(&proxy["port"])
}

fn uid(stmt: &Value, op: &str) -> Option<u64> {
    let m = &stmt["match"];
    let id = m["right"].as_u64()?;
    (m["left"]["meta"]["key"] == "skuid" && m["op"] == op && id < u64::from(u32::MAX)).then_some(id)
}

fn original(gates: &[Value]) -> bool {
    gates.iter().map(|s| &s["match"]).any(|m| {
        m["left"]["ct"]["key"] == "direction" && m["op"] == "==" && m["right"] == "original"
    })
}

fn signature(value: &Value) -> bool {
    value["|"]
        .as_array()
        .is_some_and(|bits| bits.as_slice() == TCP_LABELS)
}

fn verified(stmt: &Value) -> bool {
    let m = &stmt["match"];
    m["op"] == "=="
        && m["left"]["&"][0]["ct"]["key"] == "label"
        && signature(&m["left"]["&"][1])
        && signature(&m["right"])
}

fn owned(gates: &[Value]) -> bool {
    original(gates) && gates.iter().any(verified)
}

fn syn(stmts: &[Value]) -> bool {
    stmts.iter().map(|s| &s["match"]).any(|m| {
        let payload = &m["left"]["&"][0]["payload"];
        let mask = &m["left"]["&"][1];
        payload["protocol"] == "tcp"
            && payload["field"] == "flags"
            && (mask == 0x17
                || mask["|"].as_array().is_some_and(|flags| {
                    flags.len() == 4
                        && ["fin", "syn", "rst", "ack"]
                            .iter()
                            .all(|flag| flags.iter().any(|v| v == flag))
                }))
            && m["op"] == "=="
            && m["right"] == "syn"
    })
}

// The mark alone is diagnostic. ADR 0049 commits to socket delivery only
// after writing and reading back the complete label signature.
fn selector(s: &[Value]) -> bool {
    matches!(s, [g @ .., zero, label, check, set, end] if syn(g) && original(g) && mark(g, 0)
        && zero["match"]["left"]["ct"]["key"] == "mark" && zero["match"]["op"] == "=="
        && mark_number(&zero["match"]["right"]) == Some(0)
        && label["mangle"]["key"]["ct"]["key"] == "label" && signature(&label["mangle"]["value"])
        && verified(check) && set_mark(set, "ct", 0x40) && end.get("return").is_some())
}

fn local_jump(rule: &Value, family: &str) -> bool {
    matches!(expr(rule), [gates @ .., jump] if jump["jump"]["target"] == LOCAL
        && gates.iter().all(|g| g.get("match").is_some())
        && mark(gates, 0) && meta(gates, "nfproto", family) && original(gates)
        && gates.iter().any(|g| g["match"]["left"]["ct"]["key"] == "protocol"
            && g["match"]["op"] == "==" && g["match"]["right"] == "tcp"))
}

// Before ADR 0049 both jumps immediately preceded REDIRECT. Since then
// either or both families can select sockets between the jumps and REDIRECT.
fn capture_anchor(nat: &Chain<'_>) -> Option<usize> {
    let (redirect, mut before) = nat.rules.split_last()?;
    if redirect["comment"] != TCP_REDIRECT_COMMENT
        || !matches!(expr(redirect), [protocol, action] if meta_match(protocol, "l4proto", "==", "tcp")
            && port(&action["redirect"]["port"]))
    {
        return None;
    }
    while let Some((last, rest)) = before.split_last()
        && selector(expr(last))
    {
        before = rest;
    }
    if before
        .iter()
        .any(|r| expr(r).iter().any(|s| s["mangle"]["key"]["ct"].is_object()))
    {
        return None;
    }
    Some(before.len())
}

fn local_tcp(nat: &Chain<'_>, local: &Chain<'_>, hooked: bool, references: usize) -> LocalTcp {
    let counter = match local.rules.as_slice() {
        [rule] if local.private() => match expr(rule) {
            [xt, c, accept]
                if xt["xt"]["type"] == "match"
                    && xt["xt"]["name"] == "bpf"
                    && accept.get("accept").is_some() =>
            {
                c.get("counter")
            }
            _ => None,
        },
        _ => None,
    };
    let visible =
        local.header.is_some() || nat.tagged("xudao local tcp direct ") || references != 0;
    let dispatch = references == 2 && capture_anchor(nat).is_some_and(|anchor| {
        matches!(&nat.rules[..anchor], [.., v4, v6] if local_jump(v4, "ipv4") && local_jump(v6, "ipv6"))
    });
    LocalTcp {
        rules: state(visible, hooked && counter.is_some() && dispatch),
        direct: counter.and_then(|c| Counter::default().add(c)),
    }
}

fn delivery(s: &[Value]) -> Option<&[Value]> {
    match s {
        [g @ .., c, set, end]
            if c.get("counter").is_some()
                && set_mark(set, "meta", MARK)
                && end.get("accept").is_some() =>
        {
            Some(g)
        }
        _ => None,
    }
}

fn input_guard(rule: &Value, protocol: &str, proxy: &Value) -> bool {
    let [addr, port, end] = expr(rule) else {
        return false;
    };
    let addr = &addr["match"];
    let port = &port["match"];
    addr["left"]["payload"]["protocol"] == proxy["tproxy"]["family"]
        && addr["left"]["payload"]["field"] == "daddr"
        && addr["op"] == "=="
        && addr["right"] == proxy["tproxy"]["addr"]
        && port["left"]["payload"]["protocol"] == protocol
        && port["left"]["payload"]["field"] == "dport"
        && port["op"] == "=="
        && port["right"] == proxy["tproxy"]["port"]
        && end.get("drop").is_some()
}

fn postrouting(post: &Chain<'_>, protocol: &str, request: u32) -> bool {
    let drops = |s: &[Value]| {
        matches!(s, [out, proto, .., end] if meta_match(out, "oifname", "!=", "lo")
            && meta_match(proto, "l4proto", "==", protocol) && end.get("drop").is_some())
    };
    let reserved = |s: &Value| {
        let m = &s["match"];
        m["left"]["meta"]["key"] == "mark"
            && m["op"] == "=="
            && m["right"]["set"].as_array().is_some_and(|set| {
                set.len() == 2
                    && [MARK, request]
                        .iter()
                        .all(|n| set.iter().any(|v| mark_number(v) == Some(*n)))
            })
    };
    post.hook("filter", "postrouting", 0) == "present"
        && post.any(|s| matches!(s, [_, _, marks, _] if drops(s) && reserved(marks)))
        && (protocol != "tcp" || post.any(|s| drops(s) && owned(s)))
}

fn drops_request(chain: &Chain<'_>, protocol: &str, request: u32) -> bool {
    chain.any(|s| {
        matches!(s, [g @ .., end] if meta(g, "l4proto", protocol)
        && mark(g, request) && end.get("drop").is_some())
    })
}

fn udp_socket(
    pre: &Chain<'_>,
    output: &Chain<'_>,
    input: &Chain<'_>,
    visible: bool,
    hooked: bool,
) -> UdpSocket {
    let (assignment, assigned) = pre.counted("xudao udp socket assigned", 1, |_, s| {
        matches!(s, [g @ .., c, end] if meta(g, "iifname", "lo") && meta(g, "l4proto", "udp")
            && mark(g, MARK) && c.get("counter").is_some() && end.get("return").is_some())
    });
    let request = |s: &[Value], dual: bool| {
        matches!(s, [g @ .., set] if meta(g, "l4proto", "udp") && set_mark(set, "meta", UDP_REQUEST)
            && if dual { g.len() == 1 } else { g.len() == 2 && meta(g, "nfproto", "ipv4") })
    };
    let dual = output.any(|s| request(s, true))
        || pre.any(|s| meta(s, "l4proto", "udp") && s.iter().any(|g| g["tproxy"]["addr"] == "::1"))
        || input.any(|s| s.iter().any(|g| g["match"]["right"] == "::1"));
    let families = if dual { 2 } else { 1 };
    let mut guarded = input.rules.len() == families;
    let mut owner = None;
    let mut deliveries = |tag, local: bool| {
        pre.counted(tag, families, |i, s| {
            let Some([g @ .., proxy, user]) = delivery(s) else {
                return false;
            };
            let Some(id) = uid(user, "==") else {
                return false;
            };
            // A lost INPUT guard damages the path, but an intact delivery
            // rule still has an independently readable counter.
            guarded &= input
                .rules
                .get(i)
                .is_some_and(|rule| input_guard(rule, "udp", proxy))
                && *owner.get_or_insert(id) == id;
            meta(g, "l4proto", "udp")
                && meta(g, "nfproto", if i == 0 { "ipv4" } else { "ipv6" })
                && meta(g, "iifname", "lo") == local
                && (!local || mark(g, UDP_REQUEST))
                && tproxy(proxy)
                && proxy["tproxy"]["addr"] == if i == 0 { "127.0.0.1" } else { "::1" }
        })
    };
    let (miss, fallback) = deliveries("xudao udp socket fallback", true);
    let (lan, forwarded) = deliveries("xudao udp socket forwarded", false);
    UdpSocket {
        rules: state(
            visible || pre.tagged("xudao udp socket "),
            hooked
                && assignment
                && miss
                && lan
                && guarded
                && output.any(|s| request(s, dual))
                && drops_request(output, "udp", UDP_REQUEST)
                && drops_request(pre, "udp", UDP_REQUEST),
        ),
        tcx: "unknown",
        assigned,
        fallback,
        forwarded,
    }
}

// Selection, lookup and the private listener guard are emitted in family
// order. TCP can have either family alone. Never combine mismatched halves.
fn tcp_listeners(nat: &Chain<'_>, pre: &Chain<'_>, input: &Chain<'_>) -> bool {
    let Some(anchor) = capture_anchor(nat) else {
        return false;
    };
    let selectors = &nat.rules[anchor..nat.rules.len() - 1];
    if !(1..=2).contains(&selectors.len()) || selectors.len() != input.rules.len() {
        return false;
    }
    let mut lookups = pre
        .rules
        .iter()
        .map(|r| expr(r))
        .filter(|s| s.last().is_some_and(|jump| jump["jump"]["target"] == OWNER));
    let mut previous = None;
    for (selection, guard) in selectors.iter().zip(&input.rules) {
        let Some([g @ .., proxy, _]) = lookups.next() else {
            return false;
        };
        let family = &proxy["tproxy"]["family"];
        if !tproxy(proxy)
            || previous == Some(family)
            || !meta(g, "nfproto", if family == "ip" { "ipv4" } else { "ipv6" })
            || !meta(g, "iifname", "lo")
            || !meta(g, "l4proto", "tcp")
            || !mark(g, TCP_REQUEST)
            || !owned(g)
            || !input_guard(guard, "tcp", proxy)
            || !expr(selection)
                .iter()
                .any(|s| &s["match"]["left"]["payload"]["protocol"] == family)
        {
            return false;
        }
        previous = Some(family);
    }
    lookups.next().is_none()
}

fn tcp_socket(
    pre: &Chain<'_>,
    nat: &Chain<'_>,
    output: &Chain<'_>,
    input: &Chain<'_>,
    owner: &Chain<'_>,
    visible: bool,
    hooked: bool,
) -> TcpSocket {
    let owner_id = match owner.rules.as_slice() {
        [guard, _, _] => match expr(guard) {
            [user, end] if end.get("return").is_some() => uid(user, "!="),
            _ => None,
        },
        _ => None,
    };
    let right_uid =
        |s: &Value| uid(s, "==").is_some_and(|id| owner_id.is_none_or(|expected| expected == id));
    let (assignment, assigned) = pre.counted("xudao tcp socket assigned", 1, |_, s| {
        matches!(s, [g @ .., user, c, end] if meta(g, "iifname", "lo") && mark(g, MARK)
            && owned(g) && syn(g) && right_uid(user) && c.get("counter").is_some() && end.get("accept").is_some())
    });
    let (drops, drop) = pre.counted("xudao tcp socket drop", 2, |i, s| {
        let [g @ .., c, end] = s else { return false };
        meta(g, "l4proto", "tcp")
            && c.get("counter").is_some()
            && end.get("drop").is_some()
            && if i == 0 {
                mark(g, TCP_REQUEST)
            } else {
                meta(g, "iifname", "lo") && mark(g, MARK)
            }
    });
    let (miss, fallback) = owner.counted(
        "xudao tcp socket fallback",
        1,
        |_, s| matches!(delivery(s), Some([g @ .., user]) if syn(g) && right_uid(user)),
    );
    let (later, established) = owner.counted("xudao tcp socket established", 1, |_, s| {
        matches!(delivery(s), Some([flags, state])
            if flags["match"]["left"]["payload"]["protocol"] == "tcp"
            && flags["match"]["left"]["payload"]["field"] == "flags"
            && matches!(flags["match"]["op"].as_str(), Some("!" | "!=")) && flags["match"]["right"] == "syn"
            && state["match"]["left"]["ct"]["key"] == "state"
            && matches!(state["match"]["op"].as_str(), Some("in" | "==")) && state["match"]["right"] == "established")
    });
    let request = output.any(|s| matches!(s, [g @ .., set] if meta(g, "l4proto", "tcp") && owned(g) && set_mark(set, "meta", TCP_REQUEST)));
    let complete = hooked
        && owner.private()
        && owner_id.is_some()
        && tcp_listeners(nat, pre, input)
        && request
        && drops_request(output, "tcp", TCP_REQUEST)
        && assignment
        && drops
        && miss
        && later;
    TcpSocket {
        rules: state(visible, complete),
        tcx: "unknown",
        assigned,
        fallback,
        established,
        drop,
    }
}

fn state(visible: bool, complete: bool) -> &'static str {
    if complete {
        "present"
    } else if visible {
        "incomplete"
    } else {
        "absent"
    }
}

fn index(entries: &[Value]) -> Option<HashMap<&str, Chain<'_>>> {
    let mut chains = HashMap::<&str, Chain<'_>>::new();
    for entry in entries {
        let fields = entry.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        let (key, object) = fields.iter().next()?;
        if !matches!(key.as_str(), "chain" | "rule") {
            continue;
        }
        if object["family"] != "inet" || object["table"] != TABLE_NAME {
            return None;
        }
        if key == "chain" {
            let chain = chains.entry(object["name"].as_str()?).or_default();
            if chain.header.replace(object).is_some() {
                return None;
            }
        } else {
            let statements = expr(object);
            if statements.is_empty() {
                return None;
            }
            for stmt in statements {
                let fields = stmt.as_object()?;
                let (name, value) = fields.iter().next()?;
                if fields.len() != 1
                    || (matches!(name.as_str(), "accept" | "return" | "drop") && !value.is_null())
                {
                    return None;
                }
            }
            let chain = chains.entry(object["chain"].as_str()?).or_default();
            chain.rules.push(object);
        }
    }
    chains
        .values()
        .all(|c| c.header.is_some())
        .then_some(chains)
}

pub(super) fn parse(bytes: &[u8]) -> Option<CaptureStatus> {
    let dump: Value = serde_json::from_slice(bytes).ok()?;
    let entries = dump["nftables"].as_array()?;
    let mut tables = entries.iter().filter_map(|e| e.get("table"));
    let table = health::Table::deserialize(tables.next()?).ok()?;
    if !table.is_xudao() || tables.next().is_some() {
        return None;
    }
    let Some((pid, tun)) = table.owner() else {
        return Some(CaptureStatus::empty("foreign"));
    };
    let chains = index(entries)?;
    let empty = Chain::default();
    let chain = |name: &str| chains.get(name).unwrap_or(&empty);
    let pre = chain("prerouting");
    let nat = chain("output_nat");
    let udp = chain("output_udp");
    let tcp = chain("output_tcp");
    // A pasted tag can suggest a damaged optional path, but it cannot change
    // the expected priority of a hybrid output hook or require a new one.
    let udp_visible = chains.contains_key("input_udp")
        || chains.contains_key("postrouting_udp")
        || pre.any(|s| {
            meta(s, "l4proto", "udp")
                && (mark(s, UDP_REQUEST)
                    || s.iter().any(tproxy)
                    || (meta(s, "iifname", "lo") && mark(s, MARK)))
        })
        || udp.any(|s| s.iter().any(|s| set_mark(s, "meta", UDP_REQUEST)));
    let tcp_visible = ["output_tcp", "input_tcp", "postrouting_tcp", OWNER]
        .iter()
        .any(|name| chains.contains_key(name))
        || pre.tagged("xudao tcp socket ")
        || nat.tagged("xudao tcp socket ")
        || nat.any(selector)
        || pre.any(|s| meta(s, "l4proto", "tcp") && mark(s, TCP_REQUEST));
    let core = Chains {
        prerouting: pre.hook("filter", "prerouting", -150),
        output_nat: nat.hook("nat", "output", -100),
        output_udp: udp.hook(
            "route",
            "output",
            if tun.is_empty() && udp_visible {
                -149
            } else {
                -150
            },
        ),
    };
    let routing = table.routing();
    let capture = if table.dormant() {
        "dormant"
    } else if !routing.auto_route() {
        let local = core.output_nat == "present";
        let forward = chain("strict_egress").hook("filter", "forward", 0) == "present";
        if (routing.redirect_local() && !local) || (!routing.redirect_local() && !forward) {
            "incomplete"
        } else {
            "active-looking"
        }
    } else if core.prerouting != "present"
        || core.output_nat != "present"
        || (routing == super::Routing::Tun
            && chain("strict_egress").hook("filter", "postrouting", 0) != "present")
        || ((!tun.is_empty() || udp_visible) && core.output_udp != "present")
    {
        "incomplete"
    } else {
        "active-looking"
    };
    let references = chains
        .values()
        .flat_map(|c| &c.rules)
        .flat_map(|r| expr(r))
        .filter(|s| s["jump"]["target"] == LOCAL || s["goto"]["target"] == LOCAL)
        .count();
    let udp_hooks = tun.is_empty()
        && core.prerouting == "present"
        && core.output_udp == "present"
        && chain("input_udp").hook("filter", "input", 0) == "present"
        && postrouting(chain("postrouting_udp"), "udp", UDP_REQUEST);
    let tcp_hooks = core.prerouting == "present"
        && core.output_nat == "present"
        && tcp.hook("route", "output", -99) == "present"
        && chain("input_tcp").hook("filter", "input", 0) == "present"
        && postrouting(chain("postrouting_tcp"), "tcp", TCP_REQUEST);
    Some(CaptureStatus {
        capture,
        routing,
        pid: Some(pid),
        tun: (!tun.is_empty()).then(|| tun.to_owned()),
        local_tcp: local_tcp(nat, chain(LOCAL), core.output_nat == "present", references),
        udp_socket: udp_socket(pre, udp, chain("input_udp"), udp_visible, udp_hooks),
        tcp_socket: tcp_socket(
            pre,
            nat,
            tcp,
            chain("input_tcp"),
            chain(OWNER),
            tcp_visible,
            tcp_hooks,
        ),
        chains: Some(core),
        lan_interfaces: None,
        routes: Vec::new(),
        diagnostics: Vec::new(),
    })
}
