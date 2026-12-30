//! Read-only observations in the caller's network namespace (ADR 0050).

use std::fmt;
use std::io::ErrorKind;
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;

use super::{DataPathError, NFT_PROGRAM, PolicyRoute, Routing, health, policy};

mod rules;
#[cfg(test)]
mod tests;

/// Kernel evidence only. The queries can race and do not establish daemon
/// health, the active configuration, or the outcome of any flow.
#[derive(Serialize)]
pub struct CaptureStatus {
    capture: &'static str,
    #[serde(skip)]
    routing: Routing,
    pid: Option<u32>,
    tun: Option<String>,
    chains: Option<Chains>,
    local_tcp: LocalTcp,
    tcp_socket: TcpSocket,
    udp_socket: UdpSocket,
    lan_interfaces: Option<Vec<String>>,
    routes: Vec<Route>,
    diagnostics: Vec<String>,
}

#[derive(Serialize)]
struct Chains {
    prerouting: &'static str,
    output_nat: &'static str,
    output_udp: &'static str,
}

#[derive(Serialize)]
struct Route {
    family: &'static str,
    table: &'static str,
    device: String,
    rule: &'static str,
    default: &'static str,
}

#[derive(Default, Serialize)]
struct Counter {
    packets: u64,
    bytes: u64,
}

#[derive(Serialize)]
struct LocalTcp {
    rules: &'static str,
    direct: Option<Counter>,
}

#[derive(Default, Serialize)]
struct TcpSocket {
    rules: &'static str,
    tcx: &'static str,
    assigned: Option<Counter>,
    fallback: Option<Counter>,
    established: Option<Counter>,
    drop: Option<Counter>,
}

#[derive(Default, Serialize)]
struct UdpSocket {
    rules: &'static str,
    tcx: &'static str,
    assigned: Option<Counter>,
    fallback: Option<Counter>,
    forwarded: Option<Counter>,
}

/// Inspect the Linux capture table, policy routes and BPF attachments without
/// starting a daemon or reading its configuration. This call blocks briefly.
pub fn capture_status() -> CaptureStatus {
    let deadline = health::deadline();
    let mut report = CaptureStatus::from_nft(health::inspect(
        NFT_PROGRAM,
        health::TABLE_ARGS,
        health::MAX_LISTING,
        deadline,
    ));
    if report.pid.is_some() && report.routing.auto_route() {
        for ipv6 in [false, true] {
            if report.routing == Routing::Hybrid {
                report.routes.push(route(ipv6, false, "lo", deadline));
            }
            if let Some(tun) = &report.tun {
                report.routes.push(route(ipv6, true, tun, deadline));
            }
        }
        if report
            .routes
            .iter()
            .any(|r| r.rule == "unknown" || r.default == "unknown")
        {
            report
                .diagnostics
                .push("ip could not verify all policy entries".into());
        }
    }
    report.attachments(health::inspect(
        "bpftool",
        &["-j", "net", "show"],
        policy::MAX_BATCH_OUTPUT,
        deadline,
    ));
    report
}

impl CaptureStatus {
    /// Only an indeterminate main nftables query makes inspection fail.
    pub fn inspection_failed(&self) -> bool {
        self.capture == "unknown"
    }

    fn empty(capture: &'static str) -> Self {
        let rules = if capture == "absent" {
            "absent"
        } else {
            "unknown"
        };
        Self {
            capture,
            routing: Routing::Hybrid,
            pid: None,
            tun: None,
            chains: None,
            local_tcp: LocalTcp {
                rules,
                direct: None,
            },
            tcp_socket: TcpSocket {
                rules,
                tcx: "unknown",
                ..Default::default()
            },
            udp_socket: UdpSocket {
                rules,
                tcx: "unknown",
                ..Default::default()
            },
            lan_interfaces: None,
            routes: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn from_nft(result: Result<Vec<u8>, DataPathError>) -> Self {
        let reason = match result {
            Ok(bytes) => match rules::parse(&bytes) {
                Some(mut report) => {
                    let (local, tcp, udp) =
                        (&report.local_tcp, &report.tcp_socket, &report.udp_socket);
                    if (local.rules == "present" && local.direct.is_none())
                        || (tcp.rules == "present"
                            && [&tcp.assigned, &tcp.fallback, &tcp.established, &tcp.drop]
                                .iter()
                                .any(|c| c.is_none()))
                        || (udp.rules == "present"
                            && [&udp.assigned, &udp.fallback, &udp.forwarded]
                                .iter()
                                .any(|c| c.is_none()))
                    {
                        report
                            .diagnostics
                            .push("nft counter invalid or total out of range".into());
                    }
                    return report;
                }
                None => "returned an invalid table listing",
            },
            Err(DataPathError::CommandFailed { stderr, .. }) if missing_table(&stderr) => {
                return Self::empty("absent");
            }
            Err(error) => failure(&error),
        };
        let mut report = Self::empty("unknown");
        report.diagnostics.push(format!("nft {reason}"));
        report
    }

    fn attachments(&mut self, result: Result<Vec<u8>, DataPathError>) {
        let reason = match result {
            Ok(bytes) if links(&bytes, self).is_some() => {
                if self.tcp_socket.tcx == "unknown" || self.udp_socket.tcx == "unknown" {
                    self.diagnostics
                        .push("bpftool returned incomplete lo TCX details".into());
                }
                if self.lan_interfaces.is_none() {
                    self.diagnostics
                        .push("bpftool returned incomplete or oversized LAN ingress data".into());
                }
                return;
            }
            Ok(_) => "returned an invalid attachment listing",
            Err(error) => failure(&error),
        };
        self.diagnostics.push(format!("bpftool {reason}"));
    }
}

// A loader failure can contain ENOENT too. Require nft's own diagnostic and
// the failed query, allowing for suggestions about similarly named tables.
fn missing_table(stderr: &str) -> bool {
    !denied(stderr)
        && stderr
            .lines()
            .zip(stderr.lines().skip(1))
            .any(|(error, query)| {
                let message = error
                    .split_once("; did you mean")
                    .map_or(error, |(msg, _)| msg);
                query.trim() == "list table inet xudao"
                    && matches!(
                        message,
                        "Error: No such file or directory"
                            | "Error: Could not process rule: No such file or directory"
                    )
            })
}

fn denied(stderr: &str) -> bool {
    stderr.contains("Permission denied") || stderr.contains("Operation not permitted")
}

// Do not propagate stderr, command arguments, or serde errors to either format.
fn failure(error: &DataPathError) -> &'static str {
    match error {
        DataPathError::Command { source, .. } => match source.kind() {
            ErrorKind::NotFound => "is unavailable",
            ErrorKind::PermissionDenied => "permission denied",
            ErrorKind::TimedOut => "timed out",
            _ => "could not read bounded output",
        },
        DataPathError::CommandFailed { stderr, .. } if denied(stderr) => "permission denied",
        _ => "query failed",
    }
}

fn links(bytes: &[u8], report: &mut CaptureStatus) -> Option<()> {
    let net: Value = serde_json::from_slice(bytes).ok()?;
    let record = match net.as_array().map(Vec::as_slice) {
        Some([one]) => one,
        None => &net,
        _ => return None,
    };
    if record.get("error").is_some() {
        return None;
    }
    let tc = record["tc"].as_array()?;
    report.tcp_socket.tcx = tcx(tc, "xudao_tcp_sock");
    report.udp_socket.tcx = tcx(tc, "xudao_udp_sock");
    report.lan_interfaces = lan_interfaces(tc);
    Some(())
}

fn detail<'a>(link: &'a Value, field: &str) -> Option<&'a str> {
    link[field].as_str().filter(|s| {
        !s.trim().is_empty()
            && !s.contains(char::is_control)
            && !(field == "kind" && *s == "unknown")
    })
}

// LAN interfaces come from the classifier's interface list, which allows
// Linux names such as lan+0 that the TUN creator deliberately disallows.
fn device(link: &Value) -> Option<&str> {
    detail(link, "devname").filter(|name| {
        name.len() < libc::IFNAMSIZ
            && !matches!(*name, "." | "..")
            && !name.contains(['/', ':'])
            && !name.chars().any(|c| c.is_whitespace() || c.is_control())
    })
}

fn tcx(tc: &[Value], program: &str) -> &'static str {
    let mut state = "absent";
    for link in tc {
        // A service UID can see prog_id without the program name. Only a
        // positive identification or an unrelated field resolves that row.
        match (detail(link, "kind"), device(link), detail(link, "name")) {
            (Some(kind), _, _) if kind != "tcx/ingress" => continue,
            (_, Some(dev), _) if dev != "lo" => continue,
            (_, _, Some(name)) if name != program => continue,
            (Some(_), Some(_), Some(_)) => return "attached",
            _ => state = "unknown",
        }
    }
    state
}

fn lan_interfaces(tc: &[Value]) -> Option<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for link in tc {
        // Aya uses a classic clsact filter. A nameless filter on lo or a
        // TCX attachment cannot hide a forwarded classifier.
        match (detail(link, "kind"), device(link), detail(link, "name")) {
            (Some(kind), _, _) if !matches!(kind, "clsact/ingress" | "ingress") => continue,
            (_, Some("lo"), _) => continue,
            (_, _, Some(name)) if name != "xudao_classify" => continue,
            (Some(_), Some(dev), Some(_)) => {
                names.insert(dev);
                if names.len() > 128 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(names.into_iter().map(str::to_owned).collect())
}

// An absent FIB table can abort an ip batch. Inspect each object separately so
// its surviving rule and the other family remain observable.
fn route(ipv6: bool, udp: bool, device: &str, deadline: Instant) -> Route {
    let policy = PolicyRoute {
        ipv6,
        udp,
        device: device.into(),
    };
    let (_, table, priority) = policy.selectors();
    let family = if ipv6 { "-6" } else { "-4" };
    let query = |args: &[&str]| health::inspect("ip", args, policy::MAX_BATCH_OUTPUT, deadline);
    let rule = query(&[family, "-N", "-j", "-d", "rule", "show", "pref", priority]);
    let default = query(&[
        family, "-N", "-j", "-d", "route", "show", "table", table, "exact", "default",
    ]);
    Route {
        family: if ipv6 { "ipv6" } else { "ipv4" },
        table,
        rule: presence(rule, rule_row, |row| policy.matches_rule(row)),
        default: match default {
            Err(DataPathError::CommandFailed { stderr, .. })
                if !denied(&stderr)
                    && stderr.lines().next().is_some_and(|line| {
                        matches!(
                            line.trim_end_matches('.'),
                            "Error: ipv4: FIB table does not exist"
                                | "Error: ipv6: FIB table does not exist"
                                | "Error: FIB table does not exist"
                        )
                    }) =>
            {
                "absent"
            }
            result => presence(result, default_row, |row| policy.matches_default(row)),
        },
        device: policy.device,
    }
}

// Numeric, detailed ip output includes a protocol even on foreign entries.
// A rule without a mark or an explicit mask is a valid non-match. A rule
// without a table must have another action (e.g. blackhole or goto).
fn rule_row(row: &Value) -> bool {
    let numeric = |v: &Value| super::mark_number(v).is_some();
    numeric(&row["priority"])
        && numeric(&row["protocol"])
        && (numeric(&row["table"])
            || numeric(&row["goto"])
            || row["action"].is_string()
            || row["action"].is_u64())
        && row.get("fwmark").is_none_or(numeric)
        && row.get("fwmask").is_none_or(numeric)
}

fn default_row(row: &Value) -> bool {
    matches!(row["dst"].as_str(), Some("default" | "0.0.0.0/0" | "::/0"))
        && super::mark_number(&row["protocol"]).is_some()
        && (row["dev"].as_str().is_some_and(|s| !s.is_empty())
            || row["nexthops"].is_array()
            || matches!(
                row["type"].as_str(),
                Some("blackhole" | "unreachable" | "prohibit" | "throw")
            )
            || matches!(super::mark_number(&row["type"]), Some(6..=9)))
        && row.get("flags").is_none_or(|v| {
            v.as_array()
                .is_some_and(|flags| flags.iter().all(Value::is_string))
        })
}

fn presence(
    result: Result<Vec<u8>, DataPathError>,
    valid: impl Fn(&Value) -> bool,
    matches: impl Fn(&Value) -> bool,
) -> &'static str {
    let Some(rows) = result
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<Value>>(&bytes).ok())
    else {
        return "unknown";
    };
    let mut state = "absent";
    for row in &rows {
        if !valid(row) {
            state = "unknown";
        } else if matches(row) {
            return "present";
        }
    }
    state
}

fn counts(f: &mut fmt::Formatter<'_>, counters: &[(&str, &Option<Counter>)]) -> fmt::Result {
    for (name, count) in counters {
        match count {
            Some(c) => write!(f, " {name}={}/{}", c.packets, c.bytes)?,
            None => write!(f, " {name}=unknown")?,
        }
    }
    Ok(())
}

impl fmt::Display for CaptureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Linux capture {} (kernel snapshot only)", self.capture)?;
        if let Some(pid) = self.pid {
            write!(
                f,
                "  recorded pid={pid} tun={}",
                self.tun.as_deref().unwrap_or("none")
            )?;
        }
        if let Some(c) = &self.chains {
            write!(
                f,
                "\nChains  prerouting={} output_nat={} output_udp={}",
                c.prerouting, c.output_nat, c.output_udp
            )?;
        }
        let (local, tcp, udp) = (&self.local_tcp, &self.tcp_socket, &self.udp_socket);
        let has_rules = |state| matches!(state, "present" | "incomplete");
        if [local.rules, tcp.rules, udp.rules]
            .into_iter()
            .any(has_rules)
        {
            write!(f, "\nCounters (packets/bytes)")?;
        }
        write!(f, "\nLocal TCP   rules={}", local.rules)?;
        if has_rules(local.rules) {
            counts(f, &[("DIRECT", &local.direct)])?;
        }
        write!(f, "\nTCP socket  rules={} tcx={}", tcp.rules, tcp.tcx)?;
        if has_rules(tcp.rules) {
            counts(
                f,
                &[
                    ("assigned", &tcp.assigned),
                    ("fallback", &tcp.fallback),
                    ("established", &tcp.established),
                    ("drop", &tcp.drop),
                ],
            )?;
        }
        write!(f, "\nUDP socket  rules={} tcx={}", udp.rules, udp.tcx)?;
        if has_rules(udp.rules) {
            counts(
                f,
                &[
                    ("assigned", &udp.assigned),
                    ("fallback", &udp.fallback),
                    ("forwarded", &udp.forwarded),
                ],
            )?;
        }
        write!(f, "\nLAN ingress  ")?;
        match self.lan_interfaces.as_deref() {
            None => write!(f, "unknown")?,
            Some([]) => write!(f, "none")?,
            Some(names) => {
                for (i, name) in names.iter().enumerate() {
                    if i != 0 {
                        write!(f, ", ")?;
                    }
                    if matches!(name.as_str(), "none" | "unknown")
                        || name.contains([',', '"', '\\'])
                        || !name.is_ascii()
                    {
                        write!(f, "{name:?}")?;
                    } else {
                        write!(f, "{name}")?;
                    }
                }
            }
        }
        for route in &self.routes {
            write!(
                f,
                "\n{} table {} via {}  rule={} default={}",
                route.family, route.table, route.device, route.rule, route.default
            )?;
        }
        for diagnostic in &self.diagnostics {
            write!(f, "\n{diagnostic}")?;
        }
        Ok(())
    }
}
