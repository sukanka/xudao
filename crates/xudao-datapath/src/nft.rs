use std::io::Write;
use std::process::{Command, Stdio};

use crate::DataPathError;

const TABLE_NAME: &str = "xudao";
const ROUTE_TABLE: &str = "2023";
const RULE_PRIORITY: &str = "100";
const MARK: &str = "0x1";

const BYPASS_V4: &str = "0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4";
const BYPASS_V6: &str = "::1/128, fc00::/7, fe80::/10, ff00::/8";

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
) -> Result<Guard, DataPathError> {
    if port == 0 {
        return Err(DataPathError::ZeroPort);
    }

    cleanup_quiet();
    let guard = Guard;
    run_nft(&script(port, dns_port, block_quic))?;

    run_ip(&[
        "rule",
        "add",
        "fwmark",
        &format!("{MARK}/{MARK}"),
        "table",
        ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ])?;
    run_ip(&[
        "route",
        "replace",
        "local",
        "0.0.0.0/0",
        "dev",
        "lo",
        "table",
        ROUTE_TABLE,
    ])?;

    // IPv6 is optional; do not fail the whole datapath if it is disabled.
    let _ = run_ip6(&[
        "rule",
        "add",
        "fwmark",
        &format!("{MARK}/{MARK}"),
        "table",
        ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);
    let _ = run_ip6(&[
        "route",
        "replace",
        "local",
        "::/0",
        "dev",
        "lo",
        "table",
        ROUTE_TABLE,
    ]);

    Ok(guard)
}

fn script(port: u16, dns_port: Option<u16>, block_quic: bool) -> String {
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
                "\n    chain output_filter {{\n        type filter hook output priority mangle; policy accept;\n        meta mark {MARK} return\n        ip daddr {{ {BYPASS_V4} }} return\n        ip6 daddr {{ {BYPASS_V6} }} return\n        meta l4proto udp udp dport 443 drop\n    }}\n"
            ),
        )
    } else {
        ("", String::new())
    };

    format!(
        r#"table inet {TABLE_NAME} {{
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        meta mark {MARK} return
        ip daddr {{ {BYPASS_V4} }} return
        ip6 daddr {{ {BYPASS_V6} }} return
{quic_prerouting}        meta l4proto tcp meta mark set {MARK} tproxy to :{port} accept
    }}

    chain output_nat {{
        type nat hook output priority -100; policy accept;
        meta mark {MARK} return
{dns_rules}        meta nfproto ipv6 return
        ip daddr {{ {BYPASS_V4} }} return
        ip6 daddr {{ {BYPASS_V6} }} return
        meta l4proto tcp redirect to :{port}
    }}
{quic_output}}}
"#
    )
}

fn cleanup_quiet() {
    let _ = run_nft(&format!("delete table inet {TABLE_NAME}\n"));
    let _ = run_ip(&[
        "rule",
        "del",
        "fwmark",
        &format!("{MARK}/{MARK}"),
        "table",
        ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);
    let _ = run_ip(&["route", "flush", "table", ROUTE_TABLE]);
    let _ = run_ip6(&[
        "rule",
        "del",
        "fwmark",
        &format!("{MARK}/{MARK}"),
        "table",
        ROUTE_TABLE,
        "priority",
        RULE_PRIORITY,
    ]);
    let _ = run_ip6(&["route", "flush", "table", ROUTE_TABLE]);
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

fn run_ip(args: &[&str]) -> Result<(), DataPathError> {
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

    #[test]
    fn script_contains_expected_rules() {
        let script = script(7891, Some(1053), true);
        assert!(script.contains("tproxy to :7891"));
        assert!(script.contains("redirect to :7891"));
        assert!(script.contains("redirect to :1053"));
        assert!(script.contains("meta mark 0x1 return"));
        assert!(script.contains("udp dport 443 drop"));
    }

    #[test]
    fn script_bypasses_tcp_dns_without_dns_service() {
        let script = script(7891, None, false);
        assert!(script.contains("tcp th dport 53 return"));
        assert!(!script.contains("redirect to :1053"));
        assert!(!script.contains("udp dport 443 drop"));
    }
}
