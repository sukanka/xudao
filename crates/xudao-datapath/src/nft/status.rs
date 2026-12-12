//! Read-only observations in the caller's network namespace (ADR 0050).

use std::fmt;
use std::io::ErrorKind;
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;

use super::{DataPathError, NFT_PROGRAM, PolicyRoute, health, policy};

mod rules;
#[cfg(test)]
mod tests;

/// Kernel evidence only. The queries can race and do not establish daemon
/// health, the active configuration, or the outcome of any flow.
#[derive(Serialize)]
pub struct CaptureStatus {
    capture: &'static str,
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
    if report.pid.is_some() {
        for ipv6 in [false, true] {
            report.routes.push(route(ipv6, false, "lo", deadline));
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
            Ok(bytes) => match links(&bytes, self) {
                Some(()) if self.lan_interfaces.is_none() => {
                    "returned an invalid or oversized LAN interface list"
                }
                Some(())
                    if self.tcp_socket.tcx == "unknown" || self.udp_socket.tcx == "unknown" =>
                {
                    "returned incomplete TCX details"
                }
                Some(()) => return,
                None => "returned an invalid attachment listing",
            },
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
            .any(|line| line.trim() == "list table inet xudao")
        && stderr.lines().any(|line| {
            line.starts_with("Error: No such file or directory")
                || line.starts_with("Error: Could not process rule: No such file or directory")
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
    let tc = record["tc"].as_array()?;
    if tc.iter().any(|l| !l["kind"].is_string()) {
        return None;
    }
    let tcx = |program: &str| {
        let mut state = "absent";
        for link in tc.iter().filter(|l| l["kind"] == "tcx/ingress") {
            match (link["devname"].as_str(), link["name"].as_str()) {
                (Some("lo"), Some(name)) if name == program => return "attached",
                (Some("lo"), None) | (None, _) => state = "unknown",
                _ => {}
            }
        }
        state
    };
    report.tcp_socket.tcx = tcx("xudao_tcp_sock");
    report.udp_socket.tcx = tcx("xudao_udp_sock");
    report.lan_interfaces = lan_interfaces(tc);
    Some(())
}

fn lan_interfaces(tc: &[Value]) -> Option<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for link in tc {
        if matches!(link["kind"].as_str(), Some("clsact/ingress" | "ingress"))
            && link["name"].as_str()? == "xudao_classify"
            && link["devname"] != "lo"
        {
            let name = link["devname"].as_str()?;
            crate::tun::validate_device_name(name).ok()?;
            names.insert(name.to_owned());
            if names.len() > 128 {
                return None;
            }
        }
    }
    Some(names.into_iter().collect())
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
        rule: presence(rule, "priority", |row| policy.matches_rule(row)),
        default: match default {
            Err(DataPathError::CommandFailed { stderr, .. })
                if !denied(&stderr) && stderr.contains("FIB table does not exist") =>
            {
                "absent"
            }
            result => presence(result, "dst", |row| policy.matches_default(row)),
        },
        device: policy.device,
    }
}

fn presence(
    result: Result<Vec<u8>, DataPathError>,
    field: &str,
    matches: impl Fn(&Value) -> bool,
) -> &'static str {
    match result
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<Value>>(&bytes).ok())
    {
        Some(rows) if rows.iter().any(matches) => "present",
        Some(rows)
            if rows
                .iter()
                .all(|row| row[field].is_number() || row[field].is_string()) =>
        {
            "absent"
        }
        _ => "unknown",
    }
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
        write!(f, "\nCounters (packets/bytes)")?;
        let (local, tcp, udp) = (&self.local_tcp, &self.tcp_socket, &self.udp_socket);
        write!(f, "\nLocal TCP   rules={}", local.rules)?;
        counts(f, &[("DIRECT", &local.direct)])?;
        write!(f, "\nTCP socket  rules={} tcx={}", tcp.rules, tcp.tcx)?;
        counts(
            f,
            &[
                ("assigned", &tcp.assigned),
                ("fallback", &tcp.fallback),
                ("established", &tcp.established),
                ("drop", &tcp.drop),
            ],
        )?;
        write!(f, "\nUDP socket  rules={} tcx={}", udp.rules, udp.tcx)?;
        counts(
            f,
            &[
                ("assigned", &udp.assigned),
                ("fallback", &udp.fallback),
                ("forwarded", &udp.forwarded),
            ],
        )?;
        write!(
            f,
            "\nLAN ingress  {}",
            match self.lan_interfaces.as_deref() {
                None => "unknown".into(),
                Some([]) => "none".into(),
                Some(names) => names.join(", "),
            }
        )?;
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
