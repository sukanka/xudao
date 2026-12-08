use std::io::Write;
use std::process::{Command, Stdio};

use ipnet::IpNet;

use crate::{DataPathError, MARK, OUTBOUND_MARK, UDP_MARK};

const TABLE_NAME: &str = "xudao";
const TCP_ROUTE_TABLE: &str = "2023";
const UDP_ROUTE_TABLE: &str = "2024";
const RULE_PRIORITY: &str = "100";
const UDP_RULE_PRIORITY: &str = "110";

const BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
];
const BYPASS_V6: &[&str] = &["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

/// DNS listener that receives local output REDIRECTs. Forwarded UDP/53 is
/// relayed through the TUN when `UdpCapture::dns_hijack_udp` is set.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DnsRedirect {
    pub port: u16,
    /// The listener has an IPv6 socket and can answer IPv6 clients. When false,
    /// IPv6 DNS is left alone instead of being redirected to a family-mismatched
    /// listener.
    pub ipv6: bool,
}

/// Extra capture settings for the hybrid TCP-TPROXY plus UDP-TUN datapath.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UdpCapture<'a> {
    /// TUN device used as the policy-routing next hop.
    pub device: &'a str,
    /// Capture forwarded UDP/53 into the TUN instead of letting it bypass.
    pub dns_hijack_udp: bool,
    /// Destinations that must not be captured.
    pub route_exclude: &'a [IpNet],
}

pub(crate) struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        cleanup_quiet();
    }
}

pub(crate) fn apply(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    ipv6_tcp: bool,
    udp: Option<UdpCapture<'_>>,
) -> Result<Guard, DataPathError> {
    if port == 0 {
        return Err(DataPathError::ZeroPort);
    }

    cleanup_quiet();
    run_nft(&script(port, dns, block_quic, ipv6_tcp, udp))?;
    let guard = Guard;

    // Install routes before rules so marked packets never hit an empty table.
    run_ip(&[
        "route",
        "replace",
        "local",
        "0.0.0.0/0",
        "dev",
        "lo",
        "table",
        TCP_ROUTE_TABLE,
    ])?;
    run_ip(&[
        "rule",
        "add",
        "fwmark",
        &format!("{MARK:#x}/{MARK:#x}"),
        "table",
        TCP_ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ])?;

    if ipv6_tcp {
        // An IPv6 listener exists, so forwarded TPROXY delivery requires the
        // IPv6 policy route and rule. Fail closed rather than leave marked
        // packets on the main table while claiming IPv6 capture.
        run_ip6(&[
            "route",
            "replace",
            "local",
            "::/0",
            "dev",
            "lo",
            "table",
            TCP_ROUTE_TABLE,
        ])?;
        run_ip6(&[
            "rule",
            "add",
            "fwmark",
            &format!("{MARK:#x}/{MARK:#x}"),
            "table",
            TCP_ROUTE_TABLE,
            "priority",
            RULE_PRIORITY,
        ])?;
    } else {
        tracing::debug!("IPv6 TCP capture is disabled; skipping its policy route and rule");
    }

    if let Some(udp) = udp {
        run_ip(&[
            "route",
            "replace",
            "default",
            "dev",
            udp.device,
            "table",
            UDP_ROUTE_TABLE,
        ])?;
        run_ip(&[
            "rule",
            "add",
            "fwmark",
            &format!("{UDP_MARK:#x}/{UDP_MARK:#x}"),
            "table",
            UDP_ROUTE_TABLE,
            "priority",
            UDP_RULE_PRIORITY,
        ])?;

        // IPv6 UDP is optional and keeps the pre-existing best-effort behavior:
        // a host with IPv6 disabled must still start the IPv4 UDP datapath.
        let _ = run_ip6(&[
            "route",
            "replace",
            "default",
            "dev",
            udp.device,
            "table",
            UDP_ROUTE_TABLE,
        ]);
        let _ = run_ip6(&[
            "rule",
            "add",
            "fwmark",
            &format!("{UDP_MARK:#x}/{UDP_MARK:#x}"),
            "table",
            UDP_ROUTE_TABLE,
            "priority",
            UDP_RULE_PRIORITY,
        ]);
    }

    Ok(guard)
}

fn script(
    port: u16,
    dns: Option<DnsRedirect>,
    block_quic: bool,
    ipv6_tcp: bool,
    udp: Option<UdpCapture<'_>>,
) -> String {
    let dns_nat = dns_nat_rules(dns);
    let dns_bypass = dns_udp_bypass(dns);
    let dns_prerouting = dns_prerouting_rules(dns, udp);
    let tproxy = tproxy_rules(port, ipv6_tcp);
    let v6_nat_return = if ipv6_tcp {
        ""
    } else {
        "        meta nfproto ipv6 return\n"
    };

    let (quic_prerouting, quic_output) = if block_quic {
        (
            "        meta l4proto udp udp dport 443 drop\n",
            format!(
                "\n    chain output_filter {{\n        type filter hook output priority mangle; policy accept;\n        meta mark {MARK:#x} return\n        meta mark {OUTBOUND_MARK:#x} return\n        ip daddr {{ {v4} }} return\n        ip6 daddr {{ {v6} }} return\n        meta l4proto udp udp dport 443 drop\n    }}\n",
                v4 = bypass_v4(udp),
                v6 = bypass_v6(udp),
            ),
        )
    } else {
        ("", String::new())
    };

    let (udp_prerouting, tun_return, udp_output) = match udp {
        Some(udp) => (
            format!(
                "{dns_prerouting}        meta l4proto udp meta mark set {UDP_MARK:#x} accept\n"
            ),
            format!("        iifname \"{device}\" return\n", device = udp.device),
            format!(
                "\n    chain output_udp {{\n        type route hook output priority mangle; policy accept;\n        meta mark {MARK:#x} return\n        meta mark {OUTBOUND_MARK:#x} return\n        ip daddr {{ {v4} }} return\n        ip6 daddr {{ {v6} }} return\n{dns_bypass}        meta l4proto udp meta mark set {UDP_MARK:#x}\n    }}\n",
                v4 = bypass_v4(Some(udp)),
                v6 = bypass_v6(Some(udp)),
            ),
        ),
        None => (String::new(), String::new(), String::new()),
    };

    format!(
        r#"table inet {TABLE_NAME} {{
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{tun_return}        ip daddr {{ {v4} }} return
        ip6 daddr {{ {v6} }} return
{quic_prerouting}{udp_prerouting}{tproxy}    }}

    chain output_nat {{
        type nat hook output priority -100; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{dns_nat}{v6_nat_return}        ip daddr {{ {v4} }} return
        ip6 daddr {{ {v6} }} return
        meta l4proto tcp redirect to :{port}
    }}
{udp_output}{quic_output}}}
"#,
        v4 = bypass_v4(udp),
        v6 = bypass_v6(udp),
    )
}

/// Local DNS redirects. IPv6 DNS is only redirected when the DNS listener has
/// an IPv6 socket; otherwise it is explicitly bypassed before the IPv6 TCP
/// redirect so a v4-only listener cannot break IPv6 resolution.
fn dns_nat_rules(dns: Option<DnsRedirect>) -> String {
    let Some(dns) = dns else {
        return "        meta l4proto tcp th dport 53 return\n".to_string();
    };

    let port = dns.port;
    let mut rules = format!(
        "        meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :{port}\n        meta nfproto ipv4 meta l4proto tcp th dport 53 redirect to :{port}\n"
    );
    if dns.ipv6 {
        rules.push_str(&format!(
            "        meta nfproto ipv6 meta l4proto udp th dport 53 redirect to :{port}\n        meta nfproto ipv6 meta l4proto tcp th dport 53 redirect to :{port}\n"
        ));
    } else {
        rules.push_str(
            "        meta nfproto ipv6 meta l4proto udp th dport 53 return\n        meta nfproto ipv6 meta l4proto tcp th dport 53 return\n",
        );
    }
    rules
}

/// Local UDP/53 must leave the route-output chain before the generic UDP mark
/// so the output NAT redirect (or the direct path) can handle it. IPv6 DNS is
/// never marked into the TUN when the DNS listener is IPv4-only, and local
/// IPv6 DNS replies are left on the main route.
fn dns_udp_bypass(dns: Option<DnsRedirect>) -> String {
    match dns {
        Some(dns) => format!(
            "        meta nfproto ipv4 meta l4proto udp udp dport 53 return\n        meta nfproto ipv6 meta l4proto udp udp dport 53 return\n        meta l4proto udp udp dport {dns_port} return\n        meta nfproto ipv6 meta l4proto udp udp sport 53 return\n",
            dns_port = dns.port
        ),
        None => "        meta l4proto udp udp dport 53 return\n        meta nfproto ipv6 meta l4proto udp udp sport 53 return\n".to_string(),
    }
}

/// Forwarded UDP/53 handling. With an IPv6-capable DNS listener, IPv6 queries
/// join the IPv4 TUN hijack path; otherwise they bypass capture. IPv6 UDP/53
/// replies always bypass, otherwise the generic UDP mark below would capture
/// them into the TUN and the client would never receive them.
fn dns_prerouting_rules(dns: Option<DnsRedirect>, udp: Option<UdpCapture<'_>>) -> String {
    let Some(udp) = udp else {
        return String::new();
    };
    let mut rules = "        meta nfproto ipv6 meta l4proto udp udp sport 53 return\n".to_string();
    let Some(dns) = dns.filter(|_| udp.dns_hijack_udp) else {
        rules.push_str("        meta l4proto udp udp dport 53 return\n");
        return rules;
    };

    rules.push_str(&format!(
        "        meta nfproto ipv4 meta l4proto udp udp dport 53 meta mark set {UDP_MARK:#x} accept\n"
    ));
    if dns.ipv6 {
        rules.push_str(&format!(
            "        meta nfproto ipv6 meta l4proto udp udp dport 53 meta mark set {UDP_MARK:#x} accept\n"
        ));
    } else {
        rules.push_str("        meta nfproto ipv6 meta l4proto udp udp dport 53 return\n");
    }
    rules
}

/// TPROXY rules in an `inet` table need an explicit address family; a bare
/// `tproxy to` is IPv4-only and silently leaves IPv6 traffic uncaptured.
fn tproxy_rules(port: u16, ipv6_tcp: bool) -> String {
    let mut rules = format!(
        "        meta nfproto ipv4 meta l4proto tcp meta mark set {MARK:#x} tproxy ip to :{port} accept\n"
    );
    if ipv6_tcp {
        rules.push_str(&format!(
            "        meta nfproto ipv6 meta l4proto tcp meta mark set {MARK:#x} tproxy ip6 to :{port} accept\n"
        ));
    }
    rules
}

fn bypass_v4(udp: Option<UdpCapture<'_>>) -> String {
    let mut set: Vec<String> = BYPASS_V4.iter().map(|net| (*net).to_string()).collect();
    if let Some(udp) = udp {
        for network in udp.route_exclude {
            if let IpNet::V4(network) = network {
                set.push(network.to_string());
            }
        }
    }
    set.join(", ")
}

fn bypass_v6(udp: Option<UdpCapture<'_>>) -> String {
    let mut set: Vec<String> = BYPASS_V6.iter().map(|net| (*net).to_string()).collect();
    if let Some(udp) = udp {
        for network in udp.route_exclude {
            if let IpNet::V6(network) = network {
                set.push(network.to_string());
            }
        }
    }
    set.join(", ")
}

fn cleanup_quiet() {
    let _ = run_nft(&format!("delete table inet {TABLE_NAME}\n"));
    let _ = run_ip(&[
        "rule",
        "del",
        "fwmark",
        &format!("{MARK:#x}/{MARK:#x}"),
        "table",
        TCP_ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);
    let _ = run_ip(&["route", "flush", "table", TCP_ROUTE_TABLE]);
    let _ = run_ip6(&[
        "rule",
        "del",
        "fwmark",
        &format!("{MARK:#x}/{MARK:#x}"),
        "table",
        TCP_ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);
    let _ = run_ip6(&["route", "flush", "table", TCP_ROUTE_TABLE]);
    let _ = run_ip(&[
        "rule",
        "del",
        "fwmark",
        &format!("{UDP_MARK:#x}/{UDP_MARK:#x}"),
        "table",
        UDP_ROUTE_TABLE,
        "priority",
        UDP_RULE_PRIORITY,
    ]);
    let _ = run_ip(&["route", "flush", "table", UDP_ROUTE_TABLE]);
    let _ = run_ip6(&[
        "rule",
        "del",
        "fwmark",
        &format!("{UDP_MARK:#x}/{UDP_MARK:#x}"),
        "table",
        UDP_ROUTE_TABLE,
        "priority",
        UDP_RULE_PRIORITY,
    ]);
    let _ = run_ip6(&["route", "flush", "table", UDP_ROUTE_TABLE]);
}

fn run_nft(script: &str) -> Result<(), DataPathError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| DataPathError::Command {
            program: "nft",
            args: "-f -".to_string(),
            source,
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program: "nft",
            args: "-f -".to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

pub(crate) fn run_ip(args: &[&str]) -> Result<(), DataPathError> {
    run_ip_program(None, args)
}

fn run_ip6(args: &[&str]) -> Result<(), DataPathError> {
    run_ip_program(Some("-6"), args)
}

fn run_ip_program(family: Option<&str>, args: &[&str]) -> Result<(), DataPathError> {
    let mut command = Command::new("ip");
    if let Some(family) = family {
        command.arg(family);
    }
    let output = command
        .args(args)
        .output()
        .map_err(|source| DataPathError::Command {
            program: "ip",
            args: display_args(family, args),
            source,
        })?;

    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program: "ip",
            args: display_args(family, args),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn display_args(family: Option<&str>, args: &[&str]) -> String {
    let mut display = String::new();
    if let Some(family) = family {
        display.push_str(family);
        display.push(' ');
    }
    display.push_str(&args.join(" "));
    display
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture() -> UdpCapture<'static> {
        UdpCapture {
            device: "xudao0",
            dns_hijack_udp: true,
            route_exclude: &[],
        }
    }

    fn dns(port: u16, ipv6: bool) -> DnsRedirect {
        DnsRedirect { port, ipv6 }
    }

    fn chain_body<'a>(script: &'a str, chain: &str) -> &'a str {
        let needle = format!("chain {chain} ");
        let start = script.find(&needle).expect("chain present");
        let rest = &script[start..];
        let end = rest.find("\n    }").expect("chain end");
        &rest[..end]
    }

    #[test]
    fn mark_values_do_not_collide() {
        assert_ne!(MARK, UDP_MARK);
        assert_ne!(MARK, OUTBOUND_MARK);
        assert_ne!(UDP_MARK, OUTBOUND_MARK);
    }

    #[test]
    fn outbound_mark_bypasses_every_capture_chain() {
        let script = script(7891, Some(dns(1053, false)), true, true, Some(capture()));
        for chain in ["prerouting", "output_nat", "output_filter", "output_udp"] {
            let body = chain_body(&script, chain);
            assert!(
                body.contains("meta mark 0x4 return"),
                "chain {chain} must bypass outbound traffic: {body}"
            );
        }

        let prerouting = chain_body(&script, "prerouting");
        let bypass = prerouting
            .find("meta mark 0x4 return")
            .expect("outbound bypass");
        let v6_tproxy = prerouting
            .find("tproxy ip6 to :7891")
            .expect("IPv6 TPROXY rule");
        assert!(bypass < v6_tproxy);

        let output_udp = chain_body(&script, "output_udp");
        let bypass = output_udp
            .find("meta mark 0x4 return")
            .expect("outbound bypass");
        let udp_mark = output_udp
            .find("meta mark set 0x2")
            .expect("UDP capture mark");
        assert!(bypass < udp_mark);
    }

    #[test]
    fn script_contains_expected_tcp_rules() {
        let script = script(7891, Some(dns(1053, false)), true, true, None);
        assert!(script.contains("tproxy ip to :7891"));
        assert!(script.contains("tproxy ip6 to :7891"));
        assert!(script.contains("redirect to :7891"));
        assert!(script.contains("redirect to :1053"));
        assert!(script.contains("meta mark 0x1 return"));
        assert!(script.contains("meta mark 0x4 return"));
        assert!(script.contains("udp dport 443 drop"));
        assert!(!script.contains("meta mark set 0x2"));
    }

    #[test]
    fn ipv6_tcp_capture_applies_bypass_sets_before_capture() {
        let script = script(7891, Some(dns(1053, false)), false, true, Some(capture()));
        let prerouting = chain_body(&script, "prerouting");
        let output_nat = chain_body(&script, "output_nat");

        assert!(prerouting.contains("meta nfproto ipv4 meta l4proto tcp"));
        assert!(prerouting.contains("tproxy ip6 to :7891 accept"));
        assert!(!output_nat.contains("meta nfproto ipv6 return"));
        assert!(output_nat.contains("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return"));

        let bypass = prerouting
            .find("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return")
            .expect("IPv6 bypass set");
        let tproxy = prerouting
            .find("tproxy ip6 to :7891")
            .expect("IPv6 TPROXY rule");
        assert!(bypass < tproxy);

        let bypass = output_nat
            .find("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return")
            .expect("IPv6 bypass set");
        let redirect = output_nat
            .find("meta l4proto tcp redirect to :7891")
            .expect("TCP redirect");
        assert!(bypass < redirect);
    }

    #[test]
    fn ipv4_only_capture_keeps_ipv6_uncaptured() {
        let script = script(7891, Some(dns(1053, false)), false, false, Some(capture()));
        let prerouting = chain_body(&script, "prerouting");
        let output_nat = chain_body(&script, "output_nat");

        assert!(prerouting.contains("tproxy ip to :7891"));
        assert!(!prerouting.contains("tproxy ip6"));
        assert!(output_nat.contains("meta nfproto ipv6 return"));
    }

    #[test]
    fn ipv6_dns_bypasses_a_v4_only_listener_before_tcp_redirect() {
        let script = script(7891, Some(dns(1053, false)), false, true, Some(capture()));
        let output_nat = chain_body(&script, "output_nat");
        let prerouting = chain_body(&script, "prerouting");
        let output_udp = chain_body(&script, "output_udp");

        assert!(!output_nat.contains("meta nfproto ipv6 meta l4proto tcp th dport 53 redirect"));
        let dns_bypass = output_nat
            .find("meta nfproto ipv6 meta l4proto tcp th dport 53 return")
            .expect("IPv6 TCP DNS bypass");
        let redirect = output_nat
            .find("meta l4proto tcp redirect to :7891")
            .expect("TCP redirect");
        assert!(dns_bypass < redirect);

        let dns_bypass = prerouting
            .find("meta nfproto ipv6 meta l4proto udp udp dport 53 return")
            .expect("forwarded IPv6 DNS bypass");
        let udp_mark = prerouting
            .find("meta l4proto udp meta mark set 0x2")
            .expect("UDP mark");
        assert!(dns_bypass < udp_mark);
        assert!(prerouting.contains("meta nfproto ipv6 meta l4proto udp udp sport 53 return"));

        let dns_bypass = output_udp
            .find("meta nfproto ipv6 meta l4proto udp udp dport 53 return")
            .expect("local IPv6 DNS bypass");
        let udp_mark = output_udp
            .find("meta l4proto udp meta mark set 0x2")
            .expect("UDP mark");
        assert!(dns_bypass < udp_mark);
    }

    #[test]
    fn ipv6_dns_is_redirected_only_with_an_ipv6_listener() {
        let script = script(7891, Some(dns(1053, true)), false, true, Some(capture()));
        let output_nat = chain_body(&script, "output_nat");
        let prerouting = chain_body(&script, "prerouting");

        assert!(
            output_nat.contains("meta nfproto ipv6 meta l4proto udp th dport 53 redirect to :1053")
        );
        assert!(
            output_nat.contains("meta nfproto ipv6 meta l4proto tcp th dport 53 redirect to :1053")
        );
        assert!(
            prerouting.contains(
                "meta nfproto ipv6 meta l4proto udp udp dport 53 meta mark set 0x2 accept"
            )
        );
        assert!(!prerouting.contains("meta nfproto ipv6 meta l4proto udp udp dport 53 return"));
    }

    #[test]
    fn script_bypasses_tcp_dns_without_dns_service() {
        let script = script(7891, None, false, true, None);
        assert!(script.contains("tcp th dport 53 return"));
        assert!(!script.contains("redirect to :1053"));
        assert!(!script.contains("udp dport 443 drop"));
    }

    #[test]
    fn hybrid_script_marks_and_routes_udp() {
        let script = script(7891, Some(dns(1053, false)), true, true, Some(capture()));
        assert!(script.contains("type route hook output priority mangle"));
        assert!(script.contains("meta mark set 0x2"));
        assert!(script.contains("iifname \"xudao0\" return"));
        assert!(script.contains("udp dport 53 meta mark set 0x2 accept"));
        assert!(script.contains("udp dport 1053 return"));
        let tun_return = script
            .find("iifname \"xudao0\" return")
            .expect("tun return");
        let quic_drop = script.find("udp dport 443 drop").expect("quic drop");
        let udp_mark = script
            .find("meta l4proto udp meta mark set 0x2")
            .expect("udp mark");
        assert!(tun_return < quic_drop);
        assert!(quic_drop < udp_mark);
    }

    #[test]
    fn route_excludes_are_added_to_both_families() {
        let excludes: Vec<IpNet> = vec![
            "203.0.113.0/24".parse().expect("v4"),
            "2001:db8::/32".parse().expect("v6"),
        ];
        let udp = UdpCapture {
            device: "xudao0",
            dns_hijack_udp: false,
            route_exclude: &excludes,
        };
        let script = script(7891, Some(dns(1053, false)), false, true, Some(udp));
        assert!(script.contains("203.0.113.0/24"));
        assert!(script.contains("2001:db8::/32"));
        assert!(script.contains("meta l4proto udp udp dport 53 return"));
    }

    #[test]
    fn bypass_sets_include_private_ranges() {
        let v4 = bypass_v4(None);
        assert!(v4.contains("10.0.0.0/8"));
        assert!(v4.contains("192.168.0.0/16"));
        let v6 = bypass_v6(None);
        assert!(v6.contains("fc00::/7"));
    }
}
