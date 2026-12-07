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
    dns_port: Option<u16>,
    block_quic: bool,
    udp: Option<UdpCapture<'_>>,
) -> Result<Guard, DataPathError> {
    if port == 0 {
        return Err(DataPathError::ZeroPort);
    }

    cleanup_quiet();
    run_nft(&script(port, dns_port, block_quic, udp))?;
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

    // IPv6 is optional; do not fail the whole datapath if it is disabled.
    let _ = run_ip6(&[
        "route",
        "replace",
        "local",
        "::/0",
        "dev",
        "lo",
        "table",
        TCP_ROUTE_TABLE,
    ]);
    let _ = run_ip6(&[
        "rule",
        "add",
        "fwmark",
        &format!("{MARK:#x}/{MARK:#x}"),
        "table",
        TCP_ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);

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
    dns_port: Option<u16>,
    block_quic: bool,
    udp: Option<UdpCapture<'_>>,
) -> String {
    let dns_rules = match dns_port {
        Some(dns_port) => format!(
            "        meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :{dns_port}\n        meta nfproto ipv4 meta l4proto tcp th dport 53 redirect to :{dns_port}\n"
        ),
        None => "        meta l4proto tcp th dport 53 return\n".to_string(),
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
        Some(udp) => {
            let dns_bypass = match dns_port {
                Some(dns_port) => format!(
                    "        meta nfproto ipv4 meta l4proto udp udp dport 53 return\n        meta l4proto udp udp dport {dns_port} return\n"
                ),
                None => "        meta l4proto udp udp dport 53 return\n".to_string(),
            };
            let dns_prerouting = if udp.dns_hijack_udp && dns_port.is_some() {
                format!(
                    "        meta nfproto ipv4 meta l4proto udp udp dport 53 meta mark set {UDP_MARK:#x} accept\n"
                )
            } else {
                "        meta l4proto udp udp dport 53 return\n".to_string()
            };
            (
                format!(
                    "{dns_prerouting}        meta l4proto udp meta mark set {UDP_MARK:#x} accept\n"
                ),
                format!("        iifname \"{device}\" return\n", device = udp.device),
                format!(
                    "\n    chain output_udp {{\n        type route hook output priority mangle; policy accept;\n        meta mark {MARK:#x} return\n        meta mark {OUTBOUND_MARK:#x} return\n        ip daddr {{ {v4} }} return\n        ip6 daddr {{ {v6} }} return\n{dns_bypass}        meta l4proto udp meta mark set {UDP_MARK:#x}\n    }}\n",
                    v4 = bypass_v4(Some(udp)),
                    v6 = bypass_v6(Some(udp)),
                ),
            )
        }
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
{quic_prerouting}{udp_prerouting}        meta l4proto tcp meta mark set {MARK:#x} tproxy to :{port} accept
    }}

    chain output_nat {{
        type nat hook output priority -100; policy accept;
        meta mark {MARK:#x} return
        meta mark {OUTBOUND_MARK:#x} return
{dns_rules}        meta nfproto ipv6 return
        ip daddr {{ {v4} }} return
        ip6 daddr {{ {v6} }} return
        meta l4proto tcp redirect to :{port}
    }}
{udp_output}{quic_output}}}
"#,
        v4 = bypass_v4(udp),
        v6 = bypass_v6(udp),
    )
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
            args: display_args(args),
            source,
        })?;

    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program: "ip",
            args: display_args(args),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn display_args(args: &[&str]) -> String {
    args.join(" ")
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
        let script = script(7891, Some(1053), true, Some(capture()));
        for chain in ["prerouting", "output_nat", "output_filter", "output_udp"] {
            let body = chain_body(&script, chain);
            assert!(
                body.contains("meta mark 0x4 return"),
                "chain {chain} must bypass outbound traffic: {body}"
            );
        }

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
        let script = script(7891, Some(1053), true, None);
        assert!(script.contains("tproxy to :7891"));
        assert!(script.contains("redirect to :7891"));
        assert!(script.contains("redirect to :1053"));
        assert!(script.contains("meta mark 0x1 return"));
        assert!(script.contains("meta mark 0x4 return"));
        assert!(script.contains("udp dport 443 drop"));
        assert!(!script.contains("meta mark set 0x2"));
    }

    #[test]
    fn script_bypasses_tcp_dns_without_dns_service() {
        let script = script(7891, None, false, None);
        assert!(script.contains("tcp th dport 53 return"));
        assert!(!script.contains("redirect to :1053"));
        assert!(!script.contains("udp dport 443 drop"));
    }

    #[test]
    fn hybrid_script_marks_and_routes_udp() {
        let script = script(7891, Some(1053), true, Some(capture()));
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
        let script = script(7891, Some(1053), false, Some(udp));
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
