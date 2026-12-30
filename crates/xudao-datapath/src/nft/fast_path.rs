use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use aya::programs::tc::{SchedClassifier, TcAttachType};
use serde_json::Value;
use xudao_common::{FastPathAction, FastPathPlan, FastPathRule, FastPathTcp};
use xudao_ebpf::abi::PROXY_UDP4_MARK;

use super::*;
use crate::ebpf::EbpfError;

const REQUEST_CHAIN: &str = "ebpf_udp4";
const DIRECT_JUMP: &str = "xudao eBPF direct";
const REQUEST_JUMP: &str = "xudao eBPF request";
const ADMIT_RULE: &str = "xudao eBPF admission";
const CLEAR_RULE: &str = "xudao eBPF clear request";
const REQUEST_DIRECT: &str = "xudao eBPF request direct";
const COMMIT_RULE: &str = "xudao eBPF commit";
const MISS_RULE: &str = "xudao eBPF fallthrough";

pub(crate) struct FastPathHook {
    table_handle: u64,
    has_request: bool,
    redirect_active: bool,
}

impl FastPathHook {
    pub(crate) fn install(request_ingress: Option<&[u32]>) -> Result<Self, EbpfError> {
        let table_handle = owned_table_handle().map_err(hook_error)?;
        let mut script = delete_rules(ADMISSION_CHAIN, ADMIT_RULE)?;
        script.push_str(&delete_rules(PREROUTING_CHAIN, DIRECT_JUMP)?);
        let _ = writeln!(
            script,
            "insert rule inet {TABLE_NAME} {PREROUTING_CHAIN} jump {DIRECT_CHAIN} comment \"{DIRECT_JUMP}\""
        );
        if let Some(ingress) = request_ingress {
            script.push_str(&request_dispatch());
            script.push_str(&request_delivery(ingress));
        }
        run_nft(&script).map_err(hook_error)?;
        Ok(Self {
            table_handle,
            has_request: request_ingress.is_some(),
            redirect_active: request_ingress.is_some(),
        })
    }

    pub(crate) fn install_request(&mut self, ingress: &[u32]) -> Result<(), EbpfError> {
        if self.redirect_active {
            return self.revalidate();
        }
        let mut script = if self.has_request {
            String::new()
        } else {
            request_dispatch()
        };
        script.push_str(&request_delivery(ingress));
        run_nft(&script).map_err(hook_error)?;
        self.has_request = true;
        self.redirect_active = true;
        Ok(())
    }

    pub(crate) fn disable_redirect(&mut self) -> Result<(), EbpfError> {
        if self.redirect_active {
            let mut script = delete_rules(REQUEST_CHAIN, COMMIT_RULE)?;
            script.push_str(&delete_rules(REQUEST_CHAIN, MISS_RULE)?);
            if !script.is_empty() {
                run_nft(&script).map_err(hook_error)?;
            }
            self.redirect_active = false;
        }
        Ok(())
    }

    pub(crate) fn revalidate(&self) -> Result<(), EbpfError> {
        let prerouting = rules_in(PREROUTING_CHAIN)?;
        let mut comments = prerouting.iter().map(|rule| rule["comment"].as_str());
        if (self.has_request && comments.next() != Some(Some(REQUEST_JUMP)))
            || comments.next() != Some(Some(DIRECT_JUMP))
        {
            return Err(hook_error(
                "prerouting dispatch is missing or has changed order",
            ));
        }
        if self.has_request {
            let request = rules_in(REQUEST_CHAIN)?;
            let expected: &[&str] = if self.redirect_active {
                &[CLEAR_RULE, REQUEST_DIRECT, COMMIT_RULE, MISS_RULE]
            } else {
                &[CLEAR_RULE, REQUEST_DIRECT]
            };
            if !request
                .iter()
                .map(|rule| rule["comment"].as_str())
                .eq(expected.iter().copied().map(Some))
            {
                return Err(hook_error("the IPv4 UDP request chain has changed"));
            }
        }
        Ok(())
    }

    pub(crate) fn set_admissions(
        &self,
        plan: &FastPathPlan,
        ingress: &[u32],
        allow_udp: bool,
    ) -> Result<(), EbpfError> {
        let mut script = delete_rules(ADMISSION_CHAIN, ADMIT_RULE)?;
        script.push_str(&admission_rules(plan, ingress, allow_udp));
        if !script.is_empty() {
            run_nft(&script).map_err(hook_error)?;
        }
        Ok(())
    }

    pub(crate) fn check_admissions(
        &self,
        plan: &FastPathPlan,
        ingress: &[u32],
    ) -> Result<(), EbpfError> {
        let script = admission_rules(plan, ingress, false);
        if !script.is_empty() {
            run_nft_batch(&["-c", "-f", "-"], &script).map_err(hook_error)?;
        }
        Ok(())
    }

    pub(crate) fn suspend_admissions(&self) -> Result<(), EbpfError> {
        let script = delete_rules(ADMISSION_CHAIN, ADMIT_RULE)?;
        if !script.is_empty() {
            run_nft(&script).map_err(hook_error)?;
        }
        Ok(())
    }

    pub(crate) fn counters(&self) -> Result<(u64, u64), EbpfError> {
        if !self.redirect_active {
            return Ok((0, 0));
        }
        let rules = rules_in(REQUEST_CHAIN)?;
        let packets = |comment| {
            rules
                .iter()
                .find(|rule| rule["comment"] == comment)
                .and_then(|rule| rule["expr"].as_array())
                .and_then(|expr| {
                    expr.iter()
                        .find_map(|stmt| stmt["counter"]["packets"].as_u64())
                })
                .ok_or_else(|| hook_error(format!("missing nft counter `{comment}`")))
        };
        Ok((packets(COMMIT_RULE)?, packets(MISS_RULE)?))
    }

    pub(crate) fn shutdown(&mut self, drained: bool) -> Result<(), EbpfError> {
        if owned_table_handle().map_err(hook_error)? != self.table_handle {
            return Err(hook_error("inet xudao was replaced"));
        }
        let mut script = delete_rules(ADMISSION_CHAIN, ADMIT_RULE)?;
        script.push_str(&delete_rules(PREROUTING_CHAIN, DIRECT_JUMP)?);
        if self.has_request {
            script.push_str(&delete_rules(REQUEST_CHAIN, COMMIT_RULE)?);
            script.push_str(&delete_rules(REQUEST_CHAIN, MISS_RULE)?);
            if drained {
                script.push_str(&delete_rules(PREROUTING_CHAIN, REQUEST_JUMP)?);
                script.push_str(&delete_rules(REQUEST_CHAIN, CLEAR_RULE)?);
                script.push_str(&delete_rules(REQUEST_CHAIN, REQUEST_DIRECT)?);
            }
        }
        if !script.is_empty() {
            run_nft(&script).map_err(hook_error)?;
        }
        Ok(())
    }
}

// These LAN writers can appear and disappear during reload after the socket
// guard has recorded its base rules. Verify every mutation in the private
// chains so a copied comment cannot hide a request or connlabel writer.
pub(super) fn is_lan_writer(rule: &Value) -> bool {
    let Some(expr) = rule["expr"].as_array() else {
        return false;
    };
    let lan_gates = |gates: &[Value]| {
        let tests = gates.iter().map(|gate| &gate["match"]);
        tests.clone().all(Value::is_object)
            && tests
                .clone()
                .any(|test| test["left"]["meta"]["key"] == "iif" && test["op"] == "==")
            && tests.clone().any(|test| {
                test["left"]["ct"]["key"] == "direction"
                    && test["op"] == "=="
                    && test["right"] == "original"
            })
    };
    let mark = |stmt: &Value, value: u32| {
        stmt["mangle"]["key"]["meta"]["key"] == "mark" && stmt["mangle"]["value"] == value
    };
    match (
        rule["chain"].as_str(),
        rule["comment"].as_str(),
        expr.as_slice(),
    ) {
        (Some(REQUEST_CHAIN), Some(CLEAR_RULE), [clear]) => mark(clear, 0),
        (Some(REQUEST_CHAIN), Some(COMMIT_RULE), [gates @ .., counter, set, accept]) => {
            lan_gates(gates)
                && gates
                    .iter()
                    .any(|gate| gate["match"]["left"]["payload"]["protocol"] == "udp")
                && counter.get("counter").is_some()
                && mark(set, UDP_MARK)
                && accept.get("accept").is_some()
        }
        (Some(ADMISSION_CHAIN), Some(ADMIT_RULE), [gates @ .., set, clear, accept]) => {
            lan_gates(gates)
                && set["mangle"]["key"]["ct"]["key"] == "mark"
                && set["mangle"]["value"]
                    == serde_json::json!({"|": [{"ct":{"key":"mark"}}, DIRECT_MARK]})
                && mark(clear, 0)
                && accept.get("accept").is_some()
        }
        _ => false,
    }
}

fn request_dispatch() -> String {
    format!(
        "add chain inet {TABLE_NAME} {REQUEST_CHAIN}\n\
         add rule inet {TABLE_NAME} {REQUEST_CHAIN} meta mark set 0 comment \"{CLEAR_RULE}\"\n\
         add rule inet {TABLE_NAME} {REQUEST_CHAIN} jump {DIRECT_CHAIN} comment \"{REQUEST_DIRECT}\"\n\
         insert rule inet {TABLE_NAME} {PREROUTING_CHAIN} meta mark {PROXY_UDP4_MARK:#x} jump {REQUEST_CHAIN} comment \"{REQUEST_JUMP}\"\n"
    )
}

fn request_delivery(ingress: &[u32]) -> String {
    let iif = ingress
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    // The reservation check excludes preceding foreign mutating hooks.
    // Original-direction conntrack without NAT therefore proves tuple identity.
    format!(
        "add rule inet {TABLE_NAME} {REQUEST_CHAIN} iif {{ {iif} }} meta nfproto ipv4 meta l4proto udp \
         ct direction original ct state {{ new, established }} ct status & (dnat | snat) == 0 \
         ip hdrlength 5 ip frag-off & 0xbfff == 0 fib daddr type unicast ip daddr != @{BYPASS4_SET} \
         udp sport != {{ 0, 53 }} udp dport != {{ 0, 53, 443 }} counter meta mark set {UDP_MARK:#x} accept comment \"{COMMIT_RULE}\"\n\
         add rule inet {TABLE_NAME} {REQUEST_CHAIN} counter comment \"{MISS_RULE}\"\n"
    )
}

fn admission_rules(plan: &FastPathPlan, ingress: &[u32], allow_udp: bool) -> String {
    let iif = ingress
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let transport = if allow_udp {
        "meta l4proto { tcp, udp }"
    } else {
        "tcp flags & (syn | ack) == syn"
    };
    let mut script = String::new();
    for (family, rules) in [("ip", plan.v4_rules()), ("ip6", plan.v6_rules())] {
        if !rules.iter().any(|rule| rule.action.is_direct()) {
            continue;
        }
        // A mark can outlive the generation that produced it: TC samples one
        // plan and nftables evaluates the admission set of a later one. Return
        // on every non-DIRECT prefix first, so a stale DIRECT mark can never be
        // admitted where the current plan is a punt. Compiler output keeps the
        // explicit prefixes disjoint; the exception set therefore only removes
        // the synthesized /0 shadow and cannot hide an eligible destination.
        let default = rules
            .iter()
            .any(|rule| rule.action.is_direct() && rule.prefix.is_default());
        let set = |direct| {
            rules
                .iter()
                .filter(|rule| rule.action.is_direct() == direct)
                .map(prefix_text)
                .collect::<Vec<_>>()
                .join(", ")
        };
        // The conditional TCP action is not a punt: its own admission below
        // checks the transport and port predicate, so it must not return here.
        let exceptions = rules
            .iter()
            .filter(|rule| {
                !rule.action.is_direct() && !matches!(rule.action, FastPathAction::DirectTcp4(_))
            })
            .map(prefix_text)
            .collect::<Vec<_>>()
            .join(", ");
        if !exceptions.is_empty() {
            let _ = writeln!(
                script,
                "add rule inet {TABLE_NAME} {ADMISSION_CHAIN} {family} daddr {{ {exceptions} }} return comment \"{ADMIT_RULE}\""
            );
        }
        let prefixes = if default {
            format!(
                "meta nfproto {}",
                if family == "ip" { "ipv4" } else { "ipv6" }
            )
        } else {
            format!("{family} daddr {{ {} }}", set(true))
        };
        let _ = writeln!(
            script,
            "add rule inet {TABLE_NAME} {ADMISSION_CHAIN} iif {{ {iif} }} {prefixes} {transport} ct direction original ct mark set ct mark | {DIRECT_MARK:#x} meta mark set 0 accept comment \"{ADMIT_RULE}\""
        );
    }
    if let Some(selector) = plan.tcp_direct()
        && let Some(endpoints) = plan.tcp_excluded_v4()
        && let Some((_, cidrs)) = plan.v4_rules().split_last()
    {
        tcp_admission(&mut script, &iif, selector, endpoints, cidrs);
    }
    script
}

fn tcp_admission(
    script: &mut String,
    iif: &str,
    selector: FastPathTcp,
    endpoints: &[Ipv4Addr],
    cidrs: &[FastPathRule],
) {
    // Reservation protects the TC header checks through prerouting. A previously
    // confirmed connection can already belong to the transparent listener.
    let mut guard = format!(
        "iif {{ {iif} }} meta nfproto ipv4 meta pkttype host ct state new \
         ct direction original ct status & (confirmed | dnat | snat) == 0 \
         ip version 4 ip hdrlength 5 ip frag-off & 0xbfff == 0 \
         ip daddr != 224.0.0.0/3 ct original ip daddr != 224.0.0.0/3 \
         fib daddr type unicast ip daddr != @{BYPASS4_SET} ct original ip daddr != @{BYPASS4_SET} \
         meta l4proto tcp ct original protocol tcp ip length >= 40 tcp doff >= 5 \
         tcp sport != {{ 0, 53 }} tcp dport != {{ 0, 53 }} \
         ct original proto-src != {{ 0, 53 }} ct original proto-dst != {{ 0, 53 }} \
         tcp flags & (fin | syn | rst | psh | ack | urg) == syn "
    );
    if !endpoints.is_empty() {
        let endpoints = endpoints
            .iter()
            .map(Ipv4Addr::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            guard,
            "ip daddr != {{ {endpoints} }} ct original ip daddr != {{ {endpoints} }} "
        );
    }
    if !cidrs.is_empty() {
        let prefixes = cidrs.iter().map(prefix_text).collect::<Vec<_>>().join(", ");
        let _ = write!(
            guard,
            "ip daddr != {{ {prefixes} }} ct original ip daddr != {{ {prefixes} }} "
        );
    }
    if let FastPathTcp::DstPort(port) = selector {
        let _ = write!(guard, "tcp dport {port} ct original proto-dst {port} ");
    }
    let _ = writeln!(
        script,
        "add rule inet {TABLE_NAME} {ADMISSION_CHAIN} {guard}ct mark set ct mark | {DIRECT_MARK:#x} meta mark set 0 accept comment \"{ADMIT_RULE}\""
    );
}

fn prefix_text(rule: &FastPathRule) -> String {
    let bytes = rule.prefix.bytes();
    let addr = if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Ipv4Addr::from(octets).to_string()
    } else if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
        Ipv6Addr::from(octets).to_string()
    } else {
        unreachable!("FastPathPrefix has a fixed width for each family");
    };
    format!("{}/{}", addr, rule.prefix.prefix_len())
}

fn rules_in(chain: &str) -> Result<Vec<Value>, EbpfError> {
    let output = nft_command(&["-j", "-a", "list", "chain", "inet", TABLE_NAME, chain])
        .map_err(hook_error)?;
    if !output.status.success() {
        return Err(hook_error(String::from_utf8_lossy(&output.stderr)));
    }
    let json: Value = serde_json::from_slice(&output.stdout).map_err(hook_error)?;
    let entries = json["nftables"]
        .as_array()
        .ok_or_else(|| hook_error("invalid nft output"))?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.get("rule").cloned())
        .collect())
}

fn delete_rules(chain: &str, comment: &str) -> Result<String, EbpfError> {
    let mut script = String::new();
    for rule in rules_in(chain)? {
        if rule["comment"] == comment {
            let handle = rule["handle"]
                .as_u64()
                .ok_or_else(|| hook_error("nft rule handle missing"))?;
            let _ = writeln!(
                script,
                "delete rule inet {TABLE_NAME} {chain} handle {handle}"
            );
        }
    }
    Ok(script)
}

pub(crate) fn interface_indices(interfaces: &[String]) -> Result<Vec<u32>, EbpfError> {
    interfaces
        .iter()
        .map(|name| {
            let c_name = std::ffi::CString::new(name.as_str()).map_err(hook_error)?;
            // SAFETY: if_nametoindex reads a valid NUL-terminated name in our namespace.
            let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if index == 0 {
                Err(EbpfError::AttachInterface {
                    interface: name.clone(),
                    message: "cannot resolve interface index".into(),
                })
            } else {
                Ok(index)
            }
        })
        .collect()
}

pub(crate) fn validate_redirect(
    device: &str,
    interfaces: &[String],
    program_id: Option<u32>,
    reserve_direct: bool,
) -> Result<(), EbpfError> {
    let routes = json_command(
        "ip",
        &["-4", "-j", "route", "show", "table", UDP_ROUTE_TABLE],
    )
    .map_err(route_error)?;
    let routes = routes
        .as_array()
        .ok_or_else(|| route_error("invalid IPv4 TUN route output"))?;
    if !routes
        .iter()
        .any(|rule| rule["dst"] == "default" && rule["dev"] == device)
        || routes.iter().any(|rule| {
            rule["dev"] != device || rule.get("type").is_some_and(|kind| kind != "unicast")
        })
    {
        return Err(route_error(
            "table 2024 does not exclusively deliver its IPv4 routes to the TUN",
        ));
    }
    let v4 = json_command("ip", &["-4", "-j", "rule", "show"]).map_err(route_error)?;
    let v6 = json_command("ip", &["-6", "-j", "rule", "show"]).map_err(mark_error)?;
    let v4 = v4
        .as_array()
        .ok_or_else(|| route_error("invalid IPv4 policy rule output"))?;
    let v6 = v6
        .as_array()
        .ok_or_else(|| mark_error("invalid IPv6 policy rule output"))?;
    if v4.iter().chain(v6).any(request_in_policy) {
        return Err(mark_error("a policy rule uses request bit 0x10"));
    }
    if reserve_direct {
        validate_direct_policy(v4)?;
    }
    if !valid_udp_policy(v4) {
        return Err(route_error(
            "the IPv4 UDP TUN policy rule is absent or can be shadowed",
        ));
    }
    let link = link(device).map_err(route_error)?;
    if link["linkinfo"]["info_kind"] != "tun"
        || !link["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|flag| flag == "UP"))
    {
        return Err(route_error("the IPv4 UDP TUN is missing or down"));
    }
    if !forwarding("all") {
        return Err(route_error("namespace IPv4 forwarding is disabled"));
    }
    for interface in interfaces {
        if interface == device || !forwarding(interface) {
            return Err(route_error(format!(
                "IPv4 forwarding is unavailable on `{interface}`"
            )));
        }
    }
    validate_reservation(interfaces, program_id, reserve_direct)
}

pub(crate) fn validate_transport_admission(
    interfaces: &[String],
    program_id: Option<u32>,
) -> Result<(), EbpfError> {
    if !forwarding("all") || interfaces.iter().any(|interface| !forwarding(interface)) {
        return Err(mark_error(
            "IPv4 forwarding is unavailable on the configured ingress",
        ));
    }
    let policy = json_command("ip", &["-4", "-j", "rule", "show"]).map_err(mark_error)?;
    let policy = policy
        .as_array()
        .ok_or_else(|| mark_error("invalid IPv4 policy rule output"))?;
    validate_direct_policy(policy)?;
    validate_reservation(interfaces, program_id, true)
}

fn validate_reservation(
    interfaces: &[String],
    program_id: Option<u32>,
    reserve_direct: bool,
) -> Result<(), EbpfError> {
    for interface in interfaces {
        validate_ingress(interface, program_id)?;
    }
    for table_file in ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"] {
        match fs::read_to_string(table_file) {
            Ok(tables) if !tables.trim().is_empty() => {
                return Err(mark_error("legacy xtables tables are active"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(mark_error(error)),
        }
    }
    let nft = json_command("nft", &["-j", "list", "ruleset"]).map_err(mark_error)?;
    validate_nft_reservation(&nft, reserve_direct)
}

fn forwarding(interface: &str) -> bool {
    fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{interface}/forwarding"))
        .is_ok_and(|value| value.trim() == "1")
}

fn link(interface: &str) -> Result<Value, String> {
    let links = json_command("ip", &["-j", "-d", "link", "show", "dev", interface])?;
    links
        .get(0)
        .cloned()
        .ok_or_else(|| format!("cannot inspect `{interface}`"))
}

fn validate_ingress(interface: &str, program_id: Option<u32>) -> Result<(), EbpfError> {
    let link = link(interface).map_err(mark_error)?;
    if link["link_type"] != "ether"
        || link.get("master").is_some()
        || link["linkinfo"]["info_kind"] == "vlan"
    {
        return Err(mark_error(format!(
            "unsupported ingress layout on `{interface}`"
        )));
    }
    let tc = json_command("tc", &["-j", "filter", "show", "dev", interface, "ingress"])
        .map_err(mark_error)?;
    let filters = tc
        .as_array()
        .ok_or_else(|| mark_error("invalid TC filter output"))?;
    let mut attached = 0;
    for filter in filters {
        if program_id.is_none() || filter["kind"] != "bpf" || filter["pref"] != 0x8000 {
            return Err(mark_error(format!(
                "foreign TC ingress filter on `{interface}`"
            )));
        }
        // iproute2 also reports a priority/chain header without options.
        if let Some(options) = filter.get("options") {
            if mark_number(&options["prog"]["id"]).or_else(|| mark_number(&options["id"]))
                != program_id
                || mark_number(&options["handle"]) != Some(0x8000_0000)
            {
                return Err(mark_error(format!(
                    "foreign TC ingress filter on `{interface}`"
                )));
            }
            attached += 1;
        }
    }
    if attached != usize::from(program_id.is_some()) {
        return Err(mark_error(format!(
            "expected classifier is missing or duplicated on `{interface}`"
        )));
    }
    let interface = std::ffi::CString::new(interface).map_err(mark_error)?;
    let (_, programs) = SchedClassifier::query_tcx(interface.as_c_str(), TcAttachType::Ingress)
        .map_err(mark_error)?;
    if !programs.is_empty() {
        return Err(mark_error("foreign TCX ingress program"));
    }
    Ok(())
}

fn request_in_policy(rule: &Value) -> bool {
    policy_uses_bit(rule, PROXY_UDP4_MARK)
}

fn policy_uses_bit(rule: &Value, bit: u32) -> bool {
    rule.get("fwmark").is_some() && (mark_number(&rule["fwmask"]).unwrap_or(u32::MAX) & bit != 0)
}

fn validate_direct_policy(rules: &[Value]) -> Result<(), EbpfError> {
    if rules.iter().any(|rule| policy_uses_bit(rule, DIRECT_MARK)) {
        return Err(mark_error("an IPv4 policy rule uses DIRECT bit 0x8"));
    }
    Ok(())
}

fn valid_udp_policy(rules: &[Value]) -> bool {
    let priority = 110;
    let mut udp_rules = 0;
    for rule in rules {
        let Some(pref) = rule["priority"].as_u64() else {
            return false;
        };
        let mark = mark_number(&rule["fwmark"]);
        let mask = mark_number(&rule["fwmask"]).unwrap_or(u32::MAX);
        let table = &rule["table"];
        if pref == priority {
            if (table != UDP_ROUTE_TABLE && table != 2024)
                || mark != Some(UDP_MARK)
                || mask != UDP_MARK
                || rule["src"] != "all"
                || rule.get("dst").is_some()
                || rule.as_object().is_none_or(|fields| {
                    fields.keys().any(|name| {
                        !matches!(
                            name.as_str(),
                            "priority" | "src" | "table" | "fwmark" | "fwmask" | "protocol"
                        )
                    })
                })
            {
                return false;
            }
            udp_rules += 1;
        } else if pref < priority
            && !(pref == 0 && table == "local")
            && (rule.get("not").is_some() || mark.is_none_or(|mark| UDP_MARK & mask == mark))
        {
            return false;
        }
    }
    udp_rules == 1
}

fn validate_nft_reservation(nft: &Value, reserve_direct: bool) -> Result<(), EbpfError> {
    let entries = nft["nftables"]
        .as_array()
        .ok_or_else(|| mark_error("invalid nft ruleset output"))?;
    let mut own_prerouting = false;
    for entry in entries {
        if entry.get("flowtable").is_some() {
            return Err(mark_error(
                "an nftables flowtable can bypass the request consumer",
            ));
        }
        if let Some(chain) = entry.get("chain") {
            let hook = chain["hook"].as_str();
            if owns(chain) && chain["name"] == PREROUTING_CHAIN {
                own_prerouting = hook == Some("prerouting") && chain["prio"] == -150i64;
            } else if (!owns(chain) || reserve_direct)
                && (hook == Some("ingress")
                    || (hook == Some("prerouting")
                        && (reserve_direct || chain["prio"].as_i64().is_none_or(|p| p <= -150))))
            {
                return Err(mark_error(if reserve_direct {
                    "another netfilter hook can change the forwarded tuple before routing"
                } else {
                    "an external netfilter hook can run before the request consumer"
                }));
            }
        }
        if let Some(rule) = entry.get("rule") {
            // Foreign mark expressions can read, write, or copy the request
            // bit with an opaque set/map. Fail closed for all such expressions.
            if !owns(rule) && contains_mark(&rule["expr"]) {
                return Err(mark_error(
                    "an external nftables rule uses packet or conntrack marks",
                ));
            }
        }
    }
    if !own_prerouting {
        return Err(hook_error(
            "expected the hybrid prerouting chain at priority -150",
        ));
    }
    Ok(())
}

fn owns(object: &Value) -> bool {
    object["family"] == "inet" && object["table"] == TABLE_NAME
}

fn contains_mark(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(contains_mark),
        Value::Object(object) => object.iter().any(|(key, value)| {
            (matches!(key.as_str(), "meta" | "ct") && value["key"] == "mark")
                || contains_mark(value)
        }),
        _ => false,
    }
}

fn json_command(program: &str, args: &[&str]) -> Result<Value, String> {
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("invalid {program} output: {e}"))
}

fn hook_error(error: impl ToString) -> EbpfError {
    EbpfError::NftHook {
        message: error.to_string(),
    }
}

fn route_error(error: impl ToString) -> EbpfError {
    EbpfError::RedirectRoute {
        message: error.to_string(),
    }
}

fn mark_error(error: impl ToString) -> EbpfError {
    EbpfError::MarkConflict {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_clears_before_direct_and_uses_the_ordinary_bypass_set() {
        let script = request_dispatch() + &request_delivery(&[3, 5]);
        let rule = |index| script.lines().nth(index).expect("rule line");
        assert!(rule(1).contains("meta mark set 0"));
        assert!(rule(2).contains("jump direct"));
        let guard = rule(4);
        for condition in [
            "iif { 3, 5 }",
            "ct direction original",
            "ct status & (dnat | snat) == 0",
            "fib daddr type unicast",
            "ip daddr != @bypass4",
            "udp sport != { 0, 53 }",
            "udp dport != { 0, 53, 443 }",
            "counter meta mark set 0x2 accept",
        ] {
            assert!(guard.contains(condition), "missing {condition}");
        }
        assert!(rule(3).contains("meta mark 0x10 jump ebpf_udp4"));
    }

    #[test]
    fn foreign_early_hooks_and_mark_expressions_are_rejected() {
        let base = json!({"chain": {"family": "inet", "table": "xudao", "name": "prerouting", "hook": "prerouting", "prio": -150}});
        let later = json!({"chain": {"family": "inet", "table": "firewall", "hook": "prerouting", "prio": -100}});
        let early = json!({"chain": {"family": "inet", "table": "firewall", "hook": "prerouting", "prio": -150}});
        let mark = json!({"rule": {"family": "inet", "table": "firewall", "expr": [{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 16}}]}});
        assert!(validate_nft_reservation(&json!({"nftables": [base, later]}), false).is_ok());
        for conflict in [early, mark] {
            let error = validate_nft_reservation(&json!({"nftables": [base, conflict]}), false)
                .unwrap_err();
            assert_eq!(error.code(), "ebpf.redirect.mark_conflict");
        }
    }

    #[test]
    fn transport_reservation_rejects_even_later_prerouting_but_allows_forwarding_filters() {
        let base = json!({"chain": {"family": "inet", "table": "xudao", "name": "prerouting", "hook": "prerouting", "prio": -150}});
        let late_nat = json!({"chain": {"family": "ip", "table": "firewall", "hook": "prerouting", "prio": -100}});
        let late_owned = json!({"chain": {"family": "inet", "table": "xudao", "name": "other", "hook": "prerouting", "prio": -50}});
        let forward =
            json!({"chain": {"family": "inet", "table": "firewall", "hook": "forward", "prio": 0}});
        assert!(validate_nft_reservation(&json!({"nftables": [base, forward]}), true).is_ok());
        for conflict in [late_nat, late_owned] {
            let error =
                validate_nft_reservation(&json!({"nftables": [base, conflict]}), true).unwrap_err();
            assert_eq!(error.code(), "ebpf.redirect.mark_conflict");
        }
    }

    #[test]
    fn tcp_fallback_guards_both_tuples_and_preserves_legacy_cidr_admissions() {
        use xudao_common::{FastPathAction, FastPathPrefix};

        let rule = |octet, len, action, rule_id| FastPathRule {
            prefix: FastPathPrefix::v4([octet, 0, 0, 0], len).expect("valid prefix"),
            action,
            rule_id,
        };
        let plan = FastPathPlan::new(
            vec![
                rule(20, 8, FastPathAction::Direct, 0),
                rule(21, 8, FastPathAction::Punt, 1),
                rule(22, 8, FastPathAction::ProxyUdp4, 2),
                rule(
                    0,
                    0,
                    FastPathAction::DirectTcp4(FastPathTcp::DstPort(9000)),
                    3,
                ),
            ],
            vec![],
        )
        .with_tcp_excluded_v4(vec![Ipv4Addr::new(192, 0, 2, 6)]);
        let at_startup = admission_rules(&plan, &[3], true);
        let after_reload = admission_rules(&plan, &[3], false);
        let [exceptions, legacy, tcp]: [&str; 3] =
            at_startup.lines().collect::<Vec<_>>().try_into().unwrap();
        assert!(
            exceptions.contains("ip daddr { 21.0.0.0/8, 22.0.0.0/8 } return"),
            "the current plan must never admit a stale mark on a punt prefix: {exceptions}"
        );
        assert!(!exceptions.contains("0.0.0.0/0"));
        assert!(legacy.contains("ip daddr { 20.0.0.0/8 } meta l4proto { tcp, udp }"));
        for check in [
            "iif { 3 } meta nfproto ipv4 meta pkttype host ct state new",
            "ct direction original ct status & (confirmed | dnat | snat) == 0",
            "ip version 4 ip hdrlength 5 ip frag-off & 0xbfff == 0",
            "fib daddr type unicast",
            "ip daddr != @bypass4 ct original ip daddr != @bypass4",
            "ip daddr != { 192.0.2.6 } ct original ip daddr != { 192.0.2.6 }",
            "ip daddr != { 20.0.0.0/8, 21.0.0.0/8, 22.0.0.0/8 }",
            "ct original ip daddr != { 20.0.0.0/8, 21.0.0.0/8, 22.0.0.0/8 }",
            "meta l4proto tcp ct original protocol tcp ip length >= 40 tcp doff >= 5",
            "tcp sport != { 0, 53 } tcp dport != { 0, 53 }",
            "ct original proto-src != { 0, 53 } ct original proto-dst != { 0, 53 }",
            "tcp flags & (fin | syn | rst | psh | ack | urg) == syn",
            "tcp dport 9000 ct original proto-dst 9000",
            "ct mark set ct mark | 0x8 meta mark set 0 accept",
        ] {
            assert!(tcp.contains(check), "missing {check}");
        }
        assert_eq!(after_reload.lines().next(), Some(exceptions));
        assert!(
            after_reload
                .lines()
                .nth(1)
                .is_some_and(|line| line.contains("tcp flags & (syn | ack) == syn"))
        );
        assert_eq!(after_reload.lines().nth(2), Some(tcp));
    }

    #[test]
    fn reload_admits_delayed_tcp_marks_using_only_the_current_selector() {
        use xudao_common::{FastPathAction, FastPathPrefix};

        let plan = |selector| {
            FastPathPlan::new(
                vec![FastPathRule {
                    prefix: FastPathPrefix::v4([0; 4], 0).expect("default prefix"),
                    action: FastPathAction::DirectTcp4(selector),
                    rule_id: 0,
                }],
                vec![],
            )
        };
        let old = plan(FastPathTcp::DstPort(9000)).with_tcp_excluded_v4(vec![]);
        let next = plan(FastPathTcp::DstPort(9001)).with_tcp_excluded_v4(vec![]);
        assert!(
            admission_rules(&old, &[3], false)
                .contains("tcp dport 9000 ct original proto-dst 9000")
        );
        let current = admission_rules(&next, &[3], false);
        assert!(current.contains("tcp dport 9001 ct original proto-dst 9001"));
        assert!(!current.contains("9000"));
        assert!(admission_rules(&FastPathPlan::default(), &[3], false).is_empty());

        let wildcard = plan(FastPathTcp::AnyPort);
        assert!(admission_rules(&wildcard, &[3], true).is_empty());
        let current = admission_rules(&wildcard.with_tcp_excluded_v4(vec![]), &[3], true);
        assert_eq!(current.lines().count(), 1);
        assert!(current.contains("meta l4proto tcp ct original protocol tcp"));
        assert!(!current.contains("udp"));
    }

    #[test]
    fn stale_direct_marks_cannot_admit_a_prefix_the_current_plan_punts() {
        use xudao_common::{FastPathAction, FastPathPrefix};

        // Compiler output is disjoint, but admission must stay safe even if a
        // plan carried a narrower punt prefix inside a broader DIRECT prefix:
        // a mark sampled from an older plan must be returned before the broad
        // DIRECT admission can commit.
        let plan = FastPathPlan::new(
            vec![
                FastPathRule {
                    prefix: FastPathPrefix::v4([10, 0, 0, 0], 8).expect("prefix"),
                    action: FastPathAction::Direct,
                    rule_id: 0,
                },
                FastPathRule {
                    prefix: FastPathPrefix::v4([10, 1, 0, 0], 16).expect("prefix"),
                    action: FastPathAction::Punt,
                    rule_id: 1,
                },
            ],
            vec![],
        );
        let script = admission_rules(&plan, &[3], false);
        let lines = script.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2, "{script}");
        assert!(
            lines[0].contains("ip daddr { 10.1.0.0/16 } return"),
            "the narrower punt must be decided first: {}",
            lines[0]
        );
        assert!(
            lines[1].contains("ip daddr { 10.0.0.0/8 }"),
            "the broader DIRECT admission follows: {}",
            lines[1]
        );
    }

    #[test]
    fn ipv4_policy_requires_an_unshadowed_tun_rule() {
        let local = json!({"priority": 0, "src": "all", "table": "local"});
        let tcp = json!({"priority": 100, "src": "all", "fwmark": "0x1", "fwmask": "0x1", "table": "2023"});
        let tun = json!({"priority": 110, "src": "all", "fwmark": "0x2", "fwmask": "0x2", "table": "2024"});
        assert!(valid_udp_policy(&[local.clone(), tcp.clone(), tun.clone()]));
        assert!(!valid_udp_policy(&[local.clone(), tcp]));
        assert!(!valid_udp_policy(&[
            local,
            json!({"priority": 99, "table": "main"}),
            tun
        ]));
        assert!(request_in_policy(&json!({"fwmark": "0", "fwmask": "0x10"})));
        assert!(!request_in_policy(
            &json!({"fwmark": "0x2", "fwmask": "0x2"})
        ));
    }

    #[test]
    fn a_guarded_tcp_plan_reserves_the_direct_mark_in_ipv4_policy_routing() {
        assert!(validate_direct_policy(&[json!({"fwmark": "0x2", "fwmask": "0x2"})]).is_ok());
        for policy in [
            json!({"fwmark": "0", "fwmask": "0x8"}),
            json!({"fwmark": 0}),
        ] {
            assert_eq!(
                validate_direct_policy(&[policy]).unwrap_err().code(),
                "ebpf.redirect.mark_conflict"
            );
        }
    }
}
