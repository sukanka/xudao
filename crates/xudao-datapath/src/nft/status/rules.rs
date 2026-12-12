//! Match kernel rules independently of the inspecting binary's feature set.
//! Comments identify candidates, never their actions.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;

use super::super::{MARK, TABLE_NAME, TCP_REDIRECT_COMMENT, health, mark_number};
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
        shape: impl Fn(usize, &[Value]) -> bool,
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

fn meta(gates: &[Value], key: &str, value: &str) -> bool {
    gates
        .iter()
        .map(|s| &s["match"])
        .any(|m| m["left"]["meta"]["key"] == key && m["op"] == "==" && m["right"] == value)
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

fn tproxy(stmt: &Value) -> bool {
    matches!(stmt["tproxy"]["addr"].as_str(), Some("127.0.0.1" | "::1"))
        && stmt["tproxy"]["port"]
            .as_u64()
            .is_some_and(|port| (1..=65535).contains(&port))
}

fn uid(stmt: &Value) -> bool {
    stmt["match"]["left"]["meta"]["key"] == "skuid" && stmt["match"]["op"] == "=="
}

fn syn(stmts: &[Value]) -> bool {
    stmts.iter().map(|s| &s["match"]).any(|m| {
        m["left"]["&"][0]["payload"]["field"] == "flags" && m["op"] == "==" && m["right"] == "syn"
    })
}

fn selector(s: &[Value]) -> bool {
    matches!(s, [g @ .., set, end] if syn(g) && set_mark(set, "ct", 0x40) && end.get("return").is_some())
}

fn local_jump(rule: &Value, family: &str) -> bool {
    matches!(expr(rule), [gates @ .., jump] if jump["jump"]["target"] == LOCAL
        && gates.iter().all(|g| g.get("match").is_some())
        && mark(gates, 0) && meta(gates, "nfproto", family)
        && gates.iter().any(|g| g["match"]["left"]["ct"]["key"] == "protocol" && g["match"]["right"] == "tcp"))
}

fn dispatch(nat: &Chain<'_>) -> bool {
    let Some((redirect, mut before)) = nat.rules.split_last() else {
        return false;
    };
    if redirect["comment"] != TCP_REDIRECT_COMMENT
        || !expr(redirect).iter().any(|s| s.get("redirect").is_some())
    {
        return false;
    }
    // Before ADR 0049 both jumps immediately preceded REDIRECT.
    while let Some((last, rest)) = before.split_last()
        && selector(expr(last))
    {
        before = rest;
    }
    matches!(before, [.., v4, v6] if local_jump(v4, "ipv4") && local_jump(v6, "ipv6"))
}

fn local_tcp(nat: &Chain<'_>, local: &Chain<'_>, hooked: bool) -> LocalTcp {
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
    let visible = local.header.is_some()
        || nat.tagged("xudao local tcp direct ")
        || nat.any(|s| s.iter().any(|g| g["jump"]["target"] == LOCAL));
    LocalTcp {
        rules: state(visible, hooked && counter.is_some() && dispatch(nat)),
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

fn udp_socket(pre: &Chain<'_>, output: &Chain<'_>, visible: bool, hooked: bool) -> UdpSocket {
    let (assignment, assigned) = pre.counted("xudao udp socket assigned", 1, |_, s| {
        matches!(s, [g @ .., c, end] if meta(g, "iifname", "lo") && meta(g, "l4proto", "udp")
            && mark(g, MARK) && c.get("counter").is_some() && end.get("return").is_some())
    });
    let request = |s: &[Value]| matches!(s, [g @ .., set] if meta(g, "l4proto", "udp") && set_mark(set, "meta", UDP_REQUEST));
    let dual = output.any(|s| request(s) && !meta(s, "nfproto", "ipv4"))
        || pre.any(|s| meta(s, "l4proto", "udp") && s.iter().any(|g| g["tproxy"]["addr"] == "::1"));
    let deliveries = |tag, local| {
        pre.counted(tag, if dual { 2 } else { 1 }, |i, s| {
            let Some([g @ .., proxy, user]) = delivery(s) else {
                return false;
            };
            meta(g, "l4proto", "udp")
                && meta(g, "iifname", "lo") == local
                && (!local || mark(g, UDP_REQUEST))
                && tproxy(proxy)
                && uid(user)
                && proxy["tproxy"]["addr"] == if i == 0 { "127.0.0.1" } else { "::1" }
        })
    };
    let (miss, fallback) = deliveries("xudao udp socket fallback", true);
    let (lan, forwarded) = deliveries("xudao udp socket forwarded", false);
    UdpSocket {
        rules: state(
            visible || pre.tagged("xudao udp socket "),
            hooked && assignment && miss && lan && output.any(request),
        ),
        tcx: "unknown",
        assigned,
        fallback,
        forwarded,
    }
}

fn tcp_socket(
    pre: &Chain<'_>,
    nat: &Chain<'_>,
    output: &Chain<'_>,
    owner: &Chain<'_>,
    visible: bool,
    hooked: bool,
) -> TcpSocket {
    let (assignment, assigned) = pre.counted("xudao tcp socket assigned", 1, |_, s| {
        matches!(s, [g @ .., user, c, end] if meta(g, "iifname", "lo") && mark(g, MARK)
            && syn(g) && uid(user) && c.get("counter").is_some() && end.get("accept").is_some())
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
    let (miss, fallback) = owner.counted("xudao tcp socket fallback", 1, |_, s| {
        delivery(s).is_some_and(|g| syn(g) && g.iter().any(uid))
    });
    let (later, established) = owner.counted("xudao tcp socket established", 1, |_, s| {
        delivery(s).is_some_and(|g| {
            g.iter().any(|m| {
                m["match"]["left"]["ct"]["key"] == "state" && m["match"]["right"] == "established"
            })
        })
    });
    let request = output.any(|s| matches!(s, [g @ .., set] if meta(g, "l4proto", "tcp") && set_mark(set, "meta", TCP_REQUEST)));
    let lookup = pre.any(|s| {
        matches!(s, [g @ .., proxy, jump] if meta(g, "iifname", "lo") && meta(g, "l4proto", "tcp")
        && mark(g, TCP_REQUEST) && tproxy(proxy) && jump["jump"]["target"] == OWNER)
    });
    let complete = hooked
        && owner.private()
        && nat.any(selector)
        && request
        && lookup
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
            if expr(object).is_empty() {
                return None;
            }
            let chain = chains.entry(object["chain"].as_str()?).or_default();
            chain.rules.push(object);
        }
    }
    Some(chains)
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
        || pre.any(|s| meta(s, "l4proto", "udp") && (mark(s, UDP_REQUEST) || s.iter().any(tproxy)))
        || udp.any(|s| s.iter().any(|s| set_mark(s, "meta", UDP_REQUEST)));
    let tcp_visible = ["output_tcp", "input_tcp", "postrouting_tcp", OWNER]
        .iter()
        .any(|name| chains.contains_key(name))
        || pre.tagged("xudao tcp socket ")
        || nat.tagged("xudao tcp socket ");
    let core = Chains {
        prerouting: pre.hook("filter", "prerouting", -150),
        output_nat: nat.hook("nat", "output", -100),
        output_udp: udp.hook("route", "output", if udp_visible { -149 } else { -150 }),
    };
    let capture = if table.dormant() {
        "dormant"
    } else if core.prerouting != "present"
        || core.output_nat != "present"
        || ((!tun.is_empty() || udp_visible) && core.output_udp != "present")
    {
        "incomplete"
    } else {
        "active-looking"
    };
    let guards = |input: &str, post: &str, protocol: &str| {
        core.prerouting == "present"
            && [(input, "input"), (post, "postrouting")]
                .into_iter()
                .all(|(name, hook)| {
                    chain(name).hook("filter", hook, 0) == "present"
                        && chain(name).any(|s| {
                            let [g @ .., end] = s else { return false };
                            end.get("drop").is_some()
                                && (meta(g, "l4proto", protocol)
                                    || g.iter().any(|m| {
                                        m["match"]["left"]["payload"]["protocol"] == protocol
                                    }))
                        })
                })
    };
    let udp_hooks = core.output_udp == "present" && guards("input_udp", "postrouting_udp", "udp");
    let tcp_hooks = core.output_nat == "present"
        && tcp.hook("route", "output", -99) == "present"
        && guards("input_tcp", "postrouting_tcp", "tcp");
    Some(CaptureStatus {
        capture,
        pid: Some(pid),
        tun: (!tun.is_empty()).then(|| tun.to_owned()),
        local_tcp: local_tcp(nat, chain(LOCAL), core.output_nat == "present"),
        udp_socket: udp_socket(pre, udp, udp_visible, udp_hooks),
        tcp_socket: tcp_socket(pre, nat, tcp, chain(OWNER), tcp_visible, tcp_hooks),
        chains: Some(core),
        lan_interfaces: None,
        routes: Vec::new(),
        diagnostics: Vec::new(),
    })
}
