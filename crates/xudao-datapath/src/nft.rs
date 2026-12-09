use std::ffi::OsStr;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use ipnet::IpNet;

use crate::{DIRECT_MARK, DataPathError, MARK, OUTBOUND_MARK, UDP_MARK};

const NFT_PROGRAM: &str = "nft";
const TABLE_NAME: &str = "xudao";
const PREROUTING_CHAIN: &str = "prerouting";
const DIRECT_CHAIN: &str = "direct";
const TCP_ROUTE_TABLE: &str = "2023";
const UDP_ROUTE_TABLE: &str = "2024";
const RULE_PRIORITY: &str = "100";
const UDP_RULE_PRIORITY: &str = "110";

/// Loader-owned jump inserted at the top of `prerouting`. It is deliberately
/// absent from the generated table so a failed eBPF attach cannot leave stale
/// conntrack marks effective.
const INSERT_DIRECT_JUMP_ARGS: [&str; 7] = [
    "insert",
    "rule",
    "inet",
    TABLE_NAME,
    PREROUTING_CHAIN,
    "jump",
    DIRECT_CHAIN,
];

/// Handle listing used to find and delete the exact jump rule. `-a` makes nft
/// append `# handle N` to every rule in the chain.
const LIST_PREROUTING_ARGS: [&str; 6] =
    ["-a", "list", "chain", "inet", TABLE_NAME, PREROUTING_CHAIN];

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
    let direct = direct_rules();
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
    chain {DIRECT_CHAIN} {{
{direct}    }}

    chain {PREROUTING_CHAIN} {{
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

/// ADR 0010 section 6. The chain is regular (no hook) and unreachable until
/// the eBPF loader inserts `jump direct` at the top of `prerouting` after a
/// successful attach. The first rule preserves an existing direct conntrack
/// decision, including WAN-side replies; the second only activates DIRECT for
/// a new flow so a map update cannot split an established proxied flow. A
/// marked packet that is not `ct state new` falls through to the normal
/// capture path and keeps the decision its flow started with.
///
/// The matching rules use the `accept` verdict, not `return`: `return` from a
/// jumped regular chain only resumes the caller, so the packet would continue
/// into the TPROXY and UDP/TUN capture rules below the jump. `accept` ends
/// evaluation of the `prerouting` base chain, which is the documented "return
/// before capture" behavior.
fn direct_rules() -> String {
    format!(
        "        ct mark & {DIRECT_MARK:#x} == {DIRECT_MARK:#x} accept\n        meta mark & {DIRECT_MARK:#x} == {DIRECT_MARK:#x} ct state new ct mark set ct mark | {DIRECT_MARK:#x} accept\n"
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

/// Insert the eBPF-owned `jump direct` at the top of `prerouting`.
///
/// Call this only after the eBPF links attached and before enabling the map
/// state. If the jump is already present, this succeeds without adding a
/// duplicate. The rule is a fixed spec; no caller-provided text is involved.
pub fn insert_direct_jump() -> Result<(), DataPathError> {
    if !direct_jump_handles()?.is_empty() {
        return Ok(());
    }
    run_nft_args(&INSERT_DIRECT_JUMP_ARGS)
}

/// Remove the eBPF `jump direct` from `prerouting`.
///
/// Rules are deleted by handle after matching the exact `jump direct` spec, so
/// unrelated rules cannot be removed. A missing table, chain, or jump is
/// success, which makes cleanup idempotent.
pub fn remove_direct_jump() -> Result<(), DataPathError> {
    for handle in direct_jump_handles()? {
        let args = delete_direct_jump_args(handle);
        match run_nft_args(&args) {
            Ok(()) => {}
            Err(DataPathError::CommandFailed { ref stderr, .. }) if is_missing_object(stderr) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn direct_jump_handles() -> Result<Vec<u64>, DataPathError> {
    let output = nft_command(&LIST_PREROUTING_ARGS)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if is_missing_object(&stderr) {
            return Ok(Vec::new());
        }
        return Err(DataPathError::CommandFailed {
            program: NFT_PROGRAM,
            args: display_nft_args(&LIST_PREROUTING_ARGS),
            stderr,
        });
    }
    Ok(parse_direct_jump_handles(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

fn parse_direct_jump_handles(output: &str) -> Vec<u64> {
    output
        .lines()
        .filter_map(|line| {
            let rule = line.trim().strip_prefix("jump ")?;
            let rule = rule.strip_prefix(DIRECT_CHAIN)?;
            let handle = rule.trim().strip_prefix("# handle ")?;
            handle.parse().ok()
        })
        .collect()
}

fn delete_direct_jump_args(handle: u64) -> [String; 7] {
    [
        "delete".to_string(),
        "rule".to_string(),
        "inet".to_string(),
        TABLE_NAME.to_string(),
        PREROUTING_CHAIN.to_string(),
        "handle".to_string(),
        handle.to_string(),
    ]
}

/// nft reports missing tables or chains with this message. Under `LC_ALL=C` it
/// is stable and lets cleanup treat "already gone" as success.
fn is_missing_object(stderr: &str) -> bool {
    stderr.contains("No such file or directory")
}

fn nft_command<S: AsRef<OsStr>>(args: &[S]) -> Result<Output, DataPathError> {
    Command::new(NFT_PROGRAM)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|source| DataPathError::Command {
            program: NFT_PROGRAM,
            args: display_nft_args(args),
            source,
        })
}

fn run_nft_args<S: AsRef<OsStr>>(args: &[S]) -> Result<(), DataPathError> {
    let output = nft_command(args)?;
    if output.status.success() {
        return Ok(());
    }
    Err(DataPathError::CommandFailed {
        program: NFT_PROGRAM,
        args: display_nft_args(args),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

fn display_nft_args<S: AsRef<OsStr>>(args: &[S]) -> String {
    let mut display = String::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            display.push(' ');
        }
        display.push_str(&arg.as_ref().to_string_lossy());
    }
    display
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
        let marks = [MARK, UDP_MARK, OUTBOUND_MARK, DIRECT_MARK];
        for (index, mark) in marks.iter().enumerate() {
            assert!(mark.is_power_of_two(), "{mark:#x} must be one bit");
            for other in &marks[index + 1..] {
                assert_eq!(mark & other, 0, "{mark:#x} overlaps {other:#x}");
            }
        }
    }

    #[test]
    fn direct_mark_has_no_policy_route() {
        // `apply` installs fwmark policy routes only for these marks. A direct
        // packet must use the normal routing table, so DIRECT_MARK must stay
        // out of this list. Keep it in sync with the `ip rule add fwmark`
        // calls in `apply`.
        let policy_route_marks = [MARK, UDP_MARK];
        assert!(!policy_route_marks.contains(&DIRECT_MARK));
    }

    #[test]
    fn direct_chain_matches_adr_semantics_and_is_unreachable() {
        let script = script(7891, Some(dns(1053, false)), true, true, Some(capture()));
        let direct = chain_body(&script, "direct");

        let existing = direct
            .find("ct mark & 0x8 == 0x8 accept")
            .expect("existing direct conntrack bypass");
        let activation = direct
            .find("meta mark & 0x8 == 0x8 ct state new ct mark set ct mark | 0x8 accept")
            .expect("new-flow direct activation");
        assert!(existing < activation);
        assert_eq!(direct.matches("ct mark set").count(), 1);
        // `return` would only resume the caller chain and fall through to the
        // TPROXY/UDP capture rules after the jump.
        assert!(!direct.contains("return"));

        // The loader owns activation: the generated table must not jump to
        // the direct chain before eBPF attached successfully.
        assert!(!script.contains("jump direct"));

        // Chains must be defined before any rule can reference them, and the
        // existing prerouting rule order must not change.
        let direct_pos = script.find("chain direct {").expect("direct chain defined");
        let prerouting_pos = script
            .find("chain prerouting {")
            .expect("prerouting chain defined");
        assert!(direct_pos < prerouting_pos);

        let prerouting = chain_body(&script, "prerouting");
        let rules = prerouting
            .split_once("policy accept;")
            .expect("prerouting hook")
            .1;
        let first_rule = rules
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .expect("prerouting rule");
        assert_eq!(first_rule, "meta mark 0x1 return");
    }

    #[test]
    fn direct_jump_command_arguments_are_fixed() {
        assert_eq!(
            INSERT_DIRECT_JUMP_ARGS,
            [
                "insert",
                "rule",
                "inet",
                "xudao",
                "prerouting",
                "jump",
                "direct",
            ]
        );
        assert_eq!(
            LIST_PREROUTING_ARGS,
            ["-a", "list", "chain", "inet", "xudao", "prerouting"]
        );
        assert_eq!(
            delete_direct_jump_args(42),
            [
                "delete",
                "rule",
                "inet",
                "xudao",
                "prerouting",
                "handle",
                "42",
            ]
        );
    }

    #[test]
    fn direct_jump_handles_are_parsed_exactly() {
        let listing = "\
table inet xudao {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        jump direct # handle 3
        ip daddr 0.0.0.0/8 return
        jump direct # handle 7
    }
}";
        assert_eq!(parse_direct_jump_handles(listing), vec![3, 7]);
        assert!(parse_direct_jump_handles("        meta mark 0x1 return # handle 1\n").is_empty());
        assert!(parse_direct_jump_handles("        jump directly # handle 9\n").is_empty());
        assert!(parse_direct_jump_handles("        jump direct0 # handle 9\n").is_empty());
    }

    #[test]
    fn missing_nft_tables_are_treated_as_absent() {
        assert!(is_missing_object(
            "Error: No such file or directory; did you mean table 'xudao' in family inet?"
        ));
        assert!(!is_missing_object("Error: Permission denied"));
        assert!(!is_missing_object(""));
    }

    /// Ignored by default: mutates nftables state and needs root. Run inside a
    /// disposable network namespace, for example:
    ///
    /// `sudo ip netns exec xudao-nft-test <test-binary> nft::tests::direct_jump_round_trip --ignored --exact`
    #[test]
    #[ignore = "formats the datapath nft table; requires root and a disposable network namespace"]
    fn direct_jump_round_trip() {
        cleanup_quiet();
        run_nft(&script(7891, None, false, false, None)).expect("install table");
        insert_direct_jump().expect("insert jump");
        insert_direct_jump().expect("second insert must not duplicate");
        let handles = direct_jump_handles().expect("list jumps");
        assert_eq!(handles.len(), 1, "insert must be idempotent");

        let output = nft_command(&LIST_PREROUTING_ARGS).expect("list prerouting");
        let listing = String::from_utf8_lossy(&output.stdout);
        let first_rule = listing
            .split_once("policy accept;")
            .expect("prerouting hook")
            .1
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .expect("first prerouting rule");
        assert!(
            first_rule.starts_with("jump direct"),
            "jump must be inserted at the top of prerouting: {first_rule}"
        );

        remove_direct_jump().expect("remove jump");
        assert!(
            direct_jump_handles().expect("list after remove").is_empty(),
            "remove must delete the jump"
        );
        remove_direct_jump().expect("second remove must be idempotent");
        cleanup_quiet();
        assert!(
            direct_jump_handles()
                .expect("list after cleanup")
                .is_empty(),
            "cleanup must remove the table"
        );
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
