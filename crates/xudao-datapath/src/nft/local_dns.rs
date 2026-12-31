//! Keep local UDP DNS redirects separate from direct conntrack entries.

use std::collections::HashSet;
use std::io::Read;
use std::time::Instant;

use serde_json::Value;

use super::{
    DataPathError, DnsRedirect, MARK, NFT_PROGRAM, OUTBOUND_MARK, TABLE_NAME, UDP_MARK, health,
};

// A local DNS server can also be a client of the same remote server. Only
// inspect the flags word after the UDP header and DNS ID when the datagram
// includes a complete fixed header. QR must be set and reserved Z clear.
// Separate bit tests keep nft's JSON readback from collapsing a disjoint mask.
const DNS_RESPONSE: &str =
    "udp sport 53 udp dport 53 udp length >= 20 @th,80,8 & 0x80 != 0 @th,88,8 & 0x40 == 0";

pub(super) fn chains(dns: DnsRedirect, managed: bool) -> String {
    // NAT runs only for the first packet of a tuple. Key the original leg by
    // the actual listener port. The reply lookup must stay in the default
    // zone, including when a local client itself sends from port 53.
    let port = dns.port;
    let mut zone = String::new();
    let mut allowed = String::new();
    for (family, protocol, address, covered) in [
        ("ipv4", "ip", "127.0.0.1", dns.udp_v4),
        ("ipv6", "ip6", "::1", dns.udp_v6),
    ] {
        if !covered {
            continue;
        }
        zone.push_str(&format!(
            "        meta nfproto {family} udp dport 53 ct original zone set {port}\n"
        ));
        allowed.push_str(&format!(
            "        ct original zone {port} {protocol} daddr {address} udp dport {port} return\n"
        ));
    }
    // Nonlocal managed queries go through the TUN on every packet. Do not
    // let them inherit an empty NAT binding from a previous capture mode.
    let mut bypass = String::new();
    for mark in [OUTBOUND_MARK]
        .into_iter()
        .chain(managed.then_some(UDP_MARK))
    {
        // A managed TUN query keeps the default zone. An opposite request
        // can reuse its reply leg, leaving a server answer classified as a
        // new query. Neither direct delivery nor another hijack is safe.
        if mark == UDP_MARK {
            bypass.push_str(&format!(
                "        meta mark {mark:#x} ct direction original {DNS_RESPONSE} counter drop\n"
            ));
        }
        // An old default-zone REDIRECT can outlive an upgrade. Its mapping
        // cannot be safely changed or deleted on behalf of a marked socket.
        bypass.push_str(&format!(
            "        meta mark {mark:#x} ct status dnat ip daddr 127.0.0.1 counter drop\n        meta mark {mark:#x} ct status dnat ip6 daddr ::1 counter drop\n        meta mark {mark:#x} return\n"
        ));
    }
    let tun = if managed {
        "        udp dport 53 fib daddr type != local return\n"
    } else {
        ""
    };
    // Let a possible 53-to-53 answer find its ordinary reply binding. This
    // never authorizes direct delivery on its own. A query classified as the
    // reply of a live reverse tuple cannot be redirected safely, so refuse it.
    format!(
        r#"
    chain dns_zone {{
        type filter hook output priority raw; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
        {DNS_RESPONSE} return
{tun}{zone}    }}

    chain dns_guard {{
        type filter hook output priority dstnat + 1; policy accept;
        meta l4proto != udp return
        meta mark {MARK:#x} return
        ct direction reply meta mark {OUTBOUND_MARK:#x} return
        ct direction reply {DNS_RESPONSE} return
        ct direction reply udp sport 53 udp dport 53 counter drop
        ct direction reply return
        ct original proto-dst != 53 return
{bypass}        udp dport 53 ct state invalid drop
        udp dport 53 ct state untracked drop
{allowed}        ct direction original ct original proto-dst 53 counter drop
    }}
"#
    )
}

// nft replace preserves rule handles. Check the actual hook definitions,
// order and stateless expressions against the transaction echo.
pub(super) struct Reservation {
    owned: Vec<Value>,
    dns: DnsRedirect,
    managed: bool,
}

fn ours(item: &Value) -> bool {
    item["family"] == "inet" && item["table"] == TABLE_NAME
}

fn entries(bytes: &[u8]) -> Result<Vec<Value>, DataPathError> {
    if bytes.len() > health::MAX_LISTING {
        return Err(DataPathError::NftCapture(
            "oversized DNS reservation listing",
        ));
    }
    #[derive(serde::Deserialize)]
    struct Dump {
        nftables: Vec<Value>,
    }
    serde_json::from_slice::<Dump>(bytes)
        .map(|dump| dump.nftables)
        .map_err(|_| DataPathError::NftCapture("invalid DNS reservation listing"))
}

fn expressions(rule: &Value) -> Result<&[Value], DataPathError> {
    rule["expr"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(DataPathError::NftCapture("invalid DNS reservation rule"))
}

// Keep the prefix through all four NAT decisions and, in managed mode,
// both UDP routing decisions. Later TCP DIRECT jumps are independent.
fn snapshot(items: &[Value], managed: bool) -> Result<Vec<&Value>, DataPathError> {
    let mut nat = 4;
    let mut udp = if managed { 2 } else { 0 };
    let mut result = Vec::new();
    for entry in items {
        if let Some(chain) = entry.get("chain")
            && ours(chain)
            && (matches!(
                chain["name"].as_str(),
                Some("dns_zone" | "dns_guard" | "output_nat")
            ) || (managed && chain["name"] == "output_udp"))
        {
            result.push(entry);
        }
        let Some(rule) = entry.get("rule").filter(|r| ours(r)) else {
            continue;
        };
        let remaining = match rule["chain"].as_str() {
            Some("dns_zone" | "dns_guard") => {
                result.push(entry);
                continue;
            }
            Some("output_nat") => &mut nat,
            Some("output_udp") => &mut udp,
            _ => continue,
        };
        if *remaining == 0 {
            continue;
        }
        result.push(entry);
        if expressions(rule)?.iter().any(|expr| {
            let test = &expr["match"];
            test["left"]["payload"]["field"] == "dport" && test["right"] == 53
        }) {
            *remaining -= 1;
        }
    }
    if nat != 0 || udp != 0 {
        return Err(DataPathError::NftCapture(
            "incomplete DNS capture decisions",
        ));
    }
    Ok(result)
}

impl Reservation {
    pub(super) fn from_echo(
        bytes: &[u8],
        owner: &str,
        dns: DnsRedirect,
        managed: bool,
    ) -> Result<(u64, Self), DataPathError> {
        let items = entries(bytes)?;
        let handle = items
            .iter()
            .filter_map(|entry| entry["create"].get("table"))
            .find(|t| t["family"] == "inet" && t["name"] == TABLE_NAME && t["comment"] == owner)
            .and_then(|t| t["handle"].as_u64())
            .ok_or(DataPathError::NftCapture(
                "missing DNS table transaction identity",
            ))?;
        let items: Vec<_> = items
            .into_iter()
            .filter_map(|mut item| item.get_mut("add").map(Value::take))
            .collect();
        let owned: Vec<_> = snapshot(&items, managed)?.into_iter().cloned().collect();
        for name in ["dns_zone", "dns_guard"] {
            if !owned.iter().any(|item| item["chain"]["name"] == name)
                || !owned.iter().any(|item| item["rule"]["chain"] == name)
            {
                return Err(DataPathError::NftCapture(
                    "missing local DNS transaction echo",
                ));
            }
        }
        Ok((
            handle,
            Self {
                owned,
                dns,
                managed,
            },
        ))
    }

    pub(super) fn check(&self, deadline: Instant) -> Result<(), DataPathError> {
        // xtables table names alone cannot establish disjoint raw selectors.
        for (path, needed) in [
            ("/proc/thread-self/net/ip_tables_names", self.dns.udp_v4),
            ("/proc/thread-self/net/ip6_tables_names", self.dns.udp_v6),
        ] {
            if !needed {
                continue;
            }
            let mut text = String::new();
            match std::fs::File::open(path) {
                Ok(file) => file.take(4096).read_to_string(&mut text)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    return Err(DataPathError::NftOwnership(
                        "cannot verify legacy raw tables for local UDP DNS".into(),
                    ));
                }
            };
            if text.len() == 4096 || text.lines().any(|line| line.trim() == "raw") {
                return Err(DataPathError::NftOwnership(
                    "cannot reserve local UDP DNS conntrack zone with legacy raw tables".into(),
                ));
            }
        }
        let bytes = health::listing(
            NFT_PROGRAM,
            &["-j", "-a", "-s", "-t", "list", "ruleset"],
            None,
            health::MAX_LISTING,
            deadline,
        )?;
        let entries = entries(&bytes)?;
        if !snapshot(&entries, self.managed)?
            .into_iter()
            .eq(self.owned.iter())
        {
            return Err(DataPathError::NftCapture("local UDP DNS capture changed"));
        }
        // A known non-output base chain cannot assign a zone to our local
        // queries. Helper chains and dynamic zone expressions remain ambiguous.
        let non_output: HashSet<_> = entries
            .iter()
            .filter_map(|entry| entry.get("chain"))
            .filter_map(|chain| {
                if chain["hook"].as_str()? == "output" {
                    return None;
                }
                Some((
                    chain["family"].as_str()?,
                    chain["table"].as_str()?,
                    chain["name"].as_str()?,
                ))
            })
            .collect();
        for rule in entries.iter().filter_map(|entry| entry.get("rule")) {
            if ours(rule) && rule["chain"] == "dns_zone" {
                continue;
            }
            let key = (
                rule["family"].as_str().unwrap_or_default(),
                rule["table"].as_str().unwrap_or_default(),
                rule["chain"].as_str().unwrap_or_default(),
            );
            let mut v4 = self.dns.udp_v4 && key.0 != "ip6";
            let mut v6 = self.dns.udp_v6 && key.0 != "ip";
            for stmt in expressions(rule)? {
                if !v4 && !v6 {
                    break;
                }
                let test = &stmt["match"];
                let left = &test["left"];
                let l4 = left["meta"]["key"] == "l4proto"
                    || (left["payload"]["protocol"] == "ip"
                        && left["payload"]["field"] == "protocol");
                if left["payload"]["protocol"] == "tcp"
                    || l4 && test["op"] == "==" && (test["right"] == "tcp" || test["right"] == 6)
                    || l4 && test["op"] == "!=" && (test["right"] == "udp" || test["right"] == 17)
                {
                    break;
                }
                if test["op"] == "==" && left["meta"]["key"] == "nfproto" {
                    v4 &= test["right"] != "ipv6";
                    v6 &= test["right"] != "ipv4";
                }
                let zone = &stmt["mangle"];
                if zone["key"]["ct"]["key"] == "zone" {
                    if non_output.contains(&key)
                        && zone["value"]
                            .as_u64()
                            .is_some_and(|z| z != u64::from(self.dns.port))
                    {
                        continue;
                    }
                } else if stmt["xt"]["name"] != "CT" {
                    continue;
                }
                return Err(DataPathError::NftOwnership(
                    "foreign conntrack zone writer conflicts with local UDP DNS capture".into(),
                ));
            }
        }
        Ok(())
    }
}
