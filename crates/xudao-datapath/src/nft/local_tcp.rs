//! Local-output TCP DIRECT admission through `nft_compat` `xt_bpf`.
//!
//! The private `local_tcp_direct` chain is reachable only from two jumps in
//! `output_nat`, immediately before TCP socket selection or REDIRECT. It contains one
//! `xt_bpf` revision 1 `FD_ELF` match, a counter, and `accept`. A successful
//! match ends the `output_nat` base chain. A miss falls through to capture.
//!
//! The rule is inserted while the classifier publication state is zero. The
//! caller enables the generation only after userspace state is published.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use serde_json::Value;

use crate::ebpf::EbpfError;

use super::{
    TABLE_NAME, TCP_REDIRECT_COMMENT, is_missing_object, nft_command, owned_table_handle, run_nft,
    tcp_socket,
};

const LOCAL_CHAIN: &str = "local_tcp_direct";
const OUTPUT_NAT_CHAIN: &str = "output_nat";
const OUTPUT_NAT_PRIORITY: i64 = -100;
const JUMP_V4_COMMENT: &str = "xudao local tcp direct v4";
const JUMP_V6_COMMENT: &str = "xudao local tcp direct v6";

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWRULE: u16 = 6;
const NFPROTO_INET: u8 = 1;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;

const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_MATCH_NAME: u16 = 1;
const NFTA_MATCH_REV: u16 = 2;
const NFTA_MATCH_INFO: u16 = 3;
const NFTA_IMM_DREG: u16 = 1;
const NFTA_IMM_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NF_ACCEPT: u32 = 1;
const XT_BPF_MODE_FD_ELF: u16 = 2;

#[repr(C)]
struct XtBpfInfoV1 {
    mode: u16,
    bpf_program_num_elem: u16,
    fd: i32,
    program: [u8; 512],
    filter: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<XtBpfInfoV1>() == 528);
const _: () = assert!(std::mem::offset_of!(XtBpfInfoV1, fd) == 4);
const _: () = assert!(std::mem::offset_of!(XtBpfInfoV1, filter) == 520);

/// Owned local-output TCP DIRECT hook.
pub(crate) struct LocalTcpHook {
    table_handle: u64,
    capture_tail: Vec<Value>,
    installed: bool,
}

impl LocalTcpHook {
    /// Install the private chain, its two dispatch jumps, and the one
    /// `xt_bpf` match rule from `fd`.
    ///
    /// The caller must invoke this while the classifier publication state is
    /// zero. The rule is inert until the generation is enabled after the
    /// userspace snapshot is published.
    pub(crate) fn install(fd: BorrowedFd<'_>) -> Result<Self, EbpfError> {
        let table_handle = owned_table_handle().map_err(nft_error)?;
        validate_reservation()?;
        if chain_exists(LOCAL_CHAIN)? {
            return Err(hook_error(format!(
                "private chain `{LOCAL_CHAIN}` already exists"
            )));
        }
        let mut rules = rules_in(OUTPUT_NAT_CHAIN)?;
        let index = capture_anchor(&rules)?;
        let anchor = rules[index]["handle"]
            .as_u64()
            .ok_or_else(|| hook_error("missing TCP capture rule handle"))?;
        let capture_tail = rules.split_off(index);
        // Create the chain in its own transaction. If this fails, including a
        // race that reveals a foreign chain, this attempt created nothing and
        // must not clean anything up.
        if let Err(error) = run_nft(&chain_create_script()) {
            return Err(nft_error(error));
        }
        // The dispatch insert is atomic. On failure only the empty chain
        // created above belongs to this attempt.
        if let Err(error) = run_nft(&dispatch_script(anchor)) {
            let _ = cleanup_empty_chain();
            return Err(nft_error(error));
        }
        if let Err(error) = add_match_rule(fd.as_raw_fd()) {
            let _ = cleanup_resources();
            return Err(error);
        }
        let mut hook = Self {
            table_handle,
            capture_tail,
            installed: true,
        };
        if let Err(error) = hook.revalidate() {
            let _ = hook.shutdown();
            return Err(error);
        }
        Ok(hook)
    }

    /// Re-check ownership, the conservative output reservation, the dispatch
    /// position and gates, the private rule shape, and every chain reference.
    pub(crate) fn revalidate(&self) -> Result<(), EbpfError> {
        if !self.installed {
            return Err(hook_error("local TCP hook is not installed"));
        }
        self.verify_table_owner()?;
        validate_reservation()?;
        verify_dispatch(&rules_in(OUTPUT_NAT_CHAIN)?, &self.capture_tail)?;
        verify_chain()?;
        verify_references()
    }

    fn verify_table_owner(&self) -> Result<(), EbpfError> {
        if owned_table_handle().map_err(nft_error)? != self.table_handle {
            return Err(hook_error("inet xudao was replaced"));
        }
        Ok(())
    }

    /// Remove the two dispatch jumps and the private chain. Idempotent and
    /// scoped to the exact comments and chain this hook owns.
    pub(crate) fn shutdown(&mut self) -> Result<(), EbpfError> {
        if !self.installed {
            return Ok(());
        }
        self.verify_table_owner()?;
        match cleanup_resources() {
            Ok(()) => {
                self.installed = false;
                Ok(())
            }
            Err(error) => {
                if !resources_present().unwrap_or(true) {
                    self.installed = false;
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }
}

impl Drop for LocalTcpHook {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn chain_create_script() -> String {
    format!("create chain inet {TABLE_NAME} {LOCAL_CHAIN}\n")
}

fn dispatch_script(anchor: u64) -> String {
    format!(
        "insert rule inet {TABLE_NAME} {OUTPUT_NAT_CHAIN} position {anchor} {v4} jump {LOCAL_CHAIN} comment \"{JUMP_V4_COMMENT}\"\n\
         insert rule inet {TABLE_NAME} {OUTPUT_NAT_CHAIN} position {anchor} {v6} jump {LOCAL_CHAIN} comment \"{JUMP_V6_COMMENT}\"\n",
        v4 = gate("ipv4"),
        v6 = gate("ipv6"),
    )
}

fn gate(family: &str) -> String {
    format!(
        "meta mark 0 meta nfproto {family} meta l4proto tcp ct state new \
         ct direction original ct status & (confirmed | dnat | snat) == 0 \
         fib daddr type unicast tcp sport != 53 tcp dport != 53 \
         ct original protocol tcp ct original proto-src != 53 \
         ct original proto-dst != 53"
    )
}

fn chain_exists(chain: &str) -> Result<bool, EbpfError> {
    let output =
        nft_command(&["-j", "list", "chain", "inet", TABLE_NAME, chain]).map_err(nft_error)?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if is_missing_object(&stderr) {
        Ok(false)
    } else {
        Err(hook_error(format!(
            "cannot inspect nft chain `{chain}`: {}",
            stderr.trim()
        )))
    }
}

fn rules_in_opt(chain: &str) -> Result<Option<Vec<Value>>, EbpfError> {
    let output = nft_command(&["-j", "-a", "list", "chain", "inet", TABLE_NAME, chain])
        .map_err(nft_error)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if is_missing_object(&stderr) {
            return Ok(None);
        }
        return Err(hook_error(format!(
            "cannot inspect nft chain `{chain}`: {}",
            stderr.trim()
        )));
    }
    let json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| hook_error(format!("invalid nft output: {error}")))?;
    let entries = json["nftables"]
        .as_array()
        .ok_or_else(|| hook_error("invalid nft output"))?;
    Ok(Some(
        entries
            .iter()
            .filter_map(|entry| entry.get("rule").cloned())
            .collect(),
    ))
}

fn rules_in(chain: &str) -> Result<Vec<Value>, EbpfError> {
    rules_in_opt(chain)?.ok_or_else(|| hook_error(format!("nft chain `{chain}` is missing")))
}

// The only valid tail is [v4 selection] [v6 selection] generic redirect.
// Inserting at REDIRECT unconditionally would let socket selection steal DIRECT.
fn capture_anchor(rules: &[Value]) -> Result<usize, EbpfError> {
    let mut index = index_of_comment(rules, TCP_REDIRECT_COMMENT)?;
    let redirect = rules[index]["expr"].as_array().map(Vec::as_slice);
    if index + 1 != rules.len()
        || !matches!(redirect, Some([protocol, action])
        if protocol["match"]["left"]["meta"]["key"] == "l4proto"
        && protocol["match"]["op"] == "==" && protocol["match"]["right"] == "tcp"
        && action["redirect"]["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)))
    {
        return Err(hook_error("invalid terminal TCP redirect"));
    }
    for (tag, proto) in [
        (tcp_socket::SELECT_V6, "ip6"),
        (tcp_socket::SELECT_V4, "ip"),
    ] {
        if count_comment(rules, tag) == 0 {
            continue;
        }
        let position = index_of_comment(rules, tag)?;
        if position + 1 != index || !socket_selector(&rules[position], proto) {
            return Err(hook_error("invalid TCP socket selection before redirect"));
        }
        index = position;
    }
    if rules[..index].iter().any(|rule| {
        rule["expr"].as_array().is_some_and(|exprs| {
            exprs.iter().any(|expr| {
                matches!(
                    expr["mangle"]["key"]["ct"]["key"].as_str(),
                    Some("mark" | "label")
                )
            })
        })
    }) {
        return Err(hook_error("untagged conntrack writer before TCP capture"));
    }
    Ok(index)
}

fn socket_selector(rule: &Value, proto: &str) -> bool {
    let Some([gates @ .., zero, label, verify, set, verdict]) =
        rule["expr"].as_array().map(Vec::as_slice)
    else {
        return false;
    };
    // nft can elide the explicit nfproto/l4proto tests when a payload match
    // already implies them. Check the family-specific header and TCP flags.
    let matches = gates.iter().map(|gate| &gate["match"]);
    let signature = serde_json::json!({"|": super::TCP_LABELS});
    let check = &verify["match"];
    gates.iter().all(|gate| gate.get("match").is_some())
        && matches
            .clone()
            .any(|m| m["left"]["payload"]["protocol"] == proto)
        && matches
            .clone()
            .any(|m| m["left"]["meta"]["key"] == "mark" && m["op"] == "==" && m["right"] == 0)
        && matches
            .clone()
            .any(|m| m["left"]["ct"]["key"] == "state" && m["right"] == "new")
        && matches.clone().any(|m| {
            m["left"]["ct"]["key"] == "direction" && m["op"] == "==" && m["right"] == "original"
        })
        && matches.clone().any(|m| {
            m["left"]["&"][0]["payload"]["field"] == "flags"
                && m["op"] == "=="
                && m["right"] == "syn"
        })
        && zero["match"]["left"]["ct"]["key"] == "mark"
        && zero["match"]["op"] == "=="
        && zero["match"]["right"] == 0
        && label["mangle"]["key"]["ct"]["key"] == "label"
        && label["mangle"]["value"] == signature
        && check["op"] == "=="
        && check["left"]["&"][0]["ct"]["key"] == "label"
        && check["left"]["&"][1] == signature
        && check["right"] == signature
        && set["mangle"]["key"]["ct"]["key"] == "mark"
        && set["mangle"]["value"] == tcp_socket::CONNTRACK_MARK
        && verdict.get("return").is_some()
}

fn validate_reservation() -> Result<(), EbpfError> {
    // nftables cannot compare the current tuple to `ct original` (there is no
    // register-to-register comparison), so enforce the ADR 0039 control-plane
    // reservation instead of pretending to prove tuple equality per packet.
    check_legacy_xtables()?;
    let output = nft_command(&["-j", "list", "ruleset"]).map_err(nft_error)?;
    if !output.status.success() {
        return Err(hook_error(format!(
            "cannot inspect nft ruleset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| hook_error(format!("invalid nft ruleset output: {error}")))?;
    validate_reservation_ruleset(&json)
}

pub(super) fn check_legacy_xtables() -> Result<(), EbpfError> {
    for path in ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"] {
        match std::fs::read_to_string(path) {
            Ok(tables) if !tables.trim().is_empty() => {
                return Err(hook_error("legacy xtables tables are active"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(hook_error(format!(
                    "cannot inspect legacy xtables state at {path}: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_reservation_ruleset(nft: &Value) -> Result<(), EbpfError> {
    let entries = nft["nftables"]
        .as_array()
        .ok_or_else(|| hook_error("invalid nft ruleset output"))?;
    for entry in entries {
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        if owns(chain) || chain["hook"].as_str() != Some("output") {
            continue;
        }
        let priority = chain["prio"]
            .as_i64()
            .ok_or_else(|| hook_error("foreign output hook priority is not numeric"))?;
        if priority <= OUTPUT_NAT_PRIORITY {
            return Err(hook_error(
                "a foreign output hook can rewrite the tuple before local TCP admission",
            ));
        }
    }
    Ok(())
}

fn owns(object: &Value) -> bool {
    object["family"] == "inet" && object["table"] == TABLE_NAME
}

fn verify_dispatch(rules: &[Value], capture_tail: &[Value]) -> Result<(), EbpfError> {
    let anchor = capture_anchor(rules)?;
    if anchor < 2 || &rules[anchor..] != capture_tail {
        return Err(hook_error(
            "local TCP capture rules changed after dispatch installation",
        ));
    }
    if count_comment(rules, JUMP_V4_COMMENT) != 1 || count_comment(rules, JUMP_V6_COMMENT) != 1 {
        return Err(hook_error(
            "local TCP dispatch rules are missing or duplicated",
        ));
    }
    verify_jump(&rules[anchor - 2], JUMP_V4_COMMENT, "ipv4")?;
    verify_jump(&rules[anchor - 1], JUMP_V6_COMMENT, "ipv6")
}

fn index_of_comment(rules: &[Value], comment: &str) -> Result<usize, EbpfError> {
    let mut found = None;
    for (index, rule) in rules.iter().enumerate() {
        if rule["comment"] == comment {
            if found.is_some() {
                return Err(hook_error(format!("multiple `{comment}` rules")));
            }
            found = Some(index);
        }
    }
    found.ok_or_else(|| hook_error(format!("missing `{comment}` rule")))
}

fn count_comment(rules: &[Value], comment: &str) -> usize {
    rules
        .iter()
        .filter(|rule| rule["comment"] == comment)
        .count()
}

fn verify_jump(rule: &Value, comment: &str, family: &str) -> Result<(), EbpfError> {
    if rule["comment"] != comment {
        return Err(hook_error(format!("missing `{comment}` dispatch rule")));
    }
    let exprs = rule["expr"]
        .as_array()
        .ok_or_else(|| hook_error("dispatch rule has no expressions"))?;
    fn has(exprs: &[Value], predicate: impl Fn(&Value) -> bool) -> bool {
        exprs.iter().any(predicate)
    }
    let required = [
        (
            "terminal jump target",
            exprs.split_last().is_some_and(|(last, gates)| {
                last["jump"]["target"] == LOCAL_CHAIN
                    && gates.iter().all(|expr| expr.get("match").is_some())
            }),
        ),
        (
            "zero mark",
            has(exprs, |expr| {
                expr["match"]["left"]["meta"]["key"] == "mark"
                    && expr["match"]["right"].as_u64() == Some(0)
            }),
        ),
        (
            "family",
            has(exprs, |expr| {
                expr["match"]["left"]["meta"]["key"] == "nfproto"
                    && expr["match"]["right"] == family
            }),
        ),
        (
            "new conntrack",
            has(exprs, |expr| {
                expr["match"]["left"]["ct"]["key"] == "state" && expr["match"]["right"] == "new"
            }),
        ),
        (
            "original direction",
            has(exprs, |expr| {
                expr["match"]["left"]["ct"]["key"] == "direction"
                    && expr["match"]["right"] == "original"
            }),
        ),
        (
            "unconfirmed non-NAT status",
            has(exprs, |expr| {
                let op = expr["match"]["op"].as_str();
                expr["match"]["left"]["ct"]["key"] == "status"
                    && matches!(op, Some("!" | "!="))
                    && expr["match"]["right"].as_array().is_some_and(|values| {
                        ["confirmed", "snat", "dnat"]
                            .iter()
                            .all(|required| values.iter().any(|value| value == required))
                    })
            }),
        ),
        (
            "unicast destination",
            has(exprs, |expr| {
                expr["match"]["left"]["fib"]["result"] == "type"
                    && expr["match"]["right"] == "unicast"
            }),
        ),
        (
            "non-DNS source port",
            has(exprs, |expr| {
                expr["match"]["left"]["payload"]["protocol"] == "tcp"
                    && expr["match"]["left"]["payload"]["field"] == "sport"
                    && expr["match"]["op"] == "!="
                    && expr["match"]["right"].as_u64() == Some(53)
            }),
        ),
        (
            "non-DNS destination port",
            has(exprs, |expr| {
                expr["match"]["left"]["payload"]["protocol"] == "tcp"
                    && expr["match"]["left"]["payload"]["field"] == "dport"
                    && expr["match"]["op"] == "!="
                    && expr["match"]["right"].as_u64() == Some(53)
            }),
        ),
        (
            "original TCP protocol",
            has(exprs, |expr| {
                expr["match"]["left"]["ct"]["key"] == "protocol" && expr["match"]["right"] == "tcp"
            }),
        ),
        (
            "original non-DNS source port",
            has(exprs, |expr| {
                expr["match"]["left"]["ct"]["key"] == "proto-src"
                    && expr["match"]["left"]["ct"]["dir"] == "original"
                    && expr["match"]["op"] == "!="
                    && expr["match"]["right"].as_u64() == Some(53)
            }),
        ),
        (
            "original non-DNS destination port",
            has(exprs, |expr| {
                expr["match"]["left"]["ct"]["key"] == "proto-dst"
                    && expr["match"]["left"]["ct"]["dir"] == "original"
                    && expr["match"]["op"] == "!="
                    && expr["match"]["right"].as_u64() == Some(53)
            }),
        ),
    ];
    for (name, present) in required {
        if !present {
            return Err(hook_error(format!(
                "dispatch `{comment}` is missing the {name} gate"
            )));
        }
    }
    Ok(())
}

fn verify_chain() -> Result<(), EbpfError> {
    chain_is_regular(LOCAL_CHAIN)?;
    let rules = rules_in(LOCAL_CHAIN)?;
    if rules.len() != 1 {
        return Err(hook_error("private local TCP chain must contain one rule"));
    }
    if !chain_rule_is_ours(&rules[0]) {
        return Err(hook_error(
            "private local TCP chain rule has an unexpected shape",
        ));
    }
    Ok(())
}

fn chain_is_regular(chain: &str) -> Result<(), EbpfError> {
    let output =
        nft_command(&["-j", "list", "chain", "inet", TABLE_NAME, chain]).map_err(nft_error)?;
    if !output.status.success() {
        return Err(hook_error(format!(
            "cannot inspect nft chain `{chain}`: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| hook_error(format!("invalid nft output: {error}")))?;
    let entries = json["nftables"]
        .as_array()
        .ok_or_else(|| hook_error("invalid nft output"))?;
    let object = entries
        .iter()
        .find_map(|entry| entry.get("chain"))
        .ok_or_else(|| hook_error(format!("nft chain `{chain}` is missing")))?;
    if object.get("hook").is_some() || object.get("type").is_some() {
        return Err(hook_error(format!(
            "nft chain `{chain}` is not a private regular chain"
        )));
    }
    Ok(())
}

fn chain_rule_is_ours(rule: &Value) -> bool {
    let Some(exprs) = rule["expr"].as_array() else {
        return false;
    };
    exprs.len() == 3
        && exprs[0]["xt"]["type"] == "match"
        && exprs[0]["xt"]["name"] == "bpf"
        && exprs[1].get("counter").is_some()
        && exprs[2].get("accept").is_some()
}

fn verify_references() -> Result<(), EbpfError> {
    let output = nft_command(&["-j", "list", "ruleset"]).map_err(nft_error)?;
    if !output.status.success() {
        return Err(hook_error(format!(
            "cannot inspect nft ruleset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| hook_error(format!("invalid nft ruleset output: {error}")))?;
    validate_references(&json)
}

fn validate_references(nft: &Value) -> Result<(), EbpfError> {
    let entries = nft["nftables"]
        .as_array()
        .ok_or_else(|| hook_error("invalid nft ruleset output"))?;
    let mut jumps = 0usize;
    let mut gotos = 0usize;
    for entry in entries {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        // nft chain names are scoped to one table. A jump or goto to a
        // same-named chain in another table is unrelated to this hook.
        if rule["family"] != "inet" || rule["table"] != TABLE_NAME {
            continue;
        }
        let Some(exprs) = rule["expr"].as_array() else {
            continue;
        };
        let chain = rule["chain"].as_str().unwrap_or_default();
        let comment = rule["comment"].as_str();
        for expr in exprs {
            if expr["jump"]["target"] == LOCAL_CHAIN {
                jumps += 1;
                if chain != OUTPUT_NAT_CHAIN
                    || !matches!(comment, Some(JUMP_V4_COMMENT | JUMP_V6_COMMENT))
                {
                    return Err(hook_error(
                        "an unexpected chain references the private local TCP chain",
                    ));
                }
            }
            if expr["goto"]["target"] == LOCAL_CHAIN {
                gotos += 1;
            }
        }
    }
    if jumps != 2 || gotos != 0 {
        return Err(hook_error(format!(
            "private local TCP chain references are not the two owned jumps (jump={jumps}, goto={gotos})"
        )));
    }
    Ok(())
}

fn cleanup_empty_chain() -> Result<(), EbpfError> {
    if let Some(rules) = rules_in_opt(LOCAL_CHAIN)? {
        if !rules.is_empty() {
            return Err(hook_error("private chain is not empty; left untouched"));
        }
        run_nft(&format!("delete chain inet {TABLE_NAME} {LOCAL_CHAIN}\n")).map_err(nft_error)?;
    }
    Ok(())
}

fn cleanup_resources() -> Result<(), EbpfError> {
    let mut script = String::new();
    if let Some(rules) = rules_in_opt(OUTPUT_NAT_CHAIN)? {
        for rule in rules {
            let comment = rule["comment"].as_str();
            if matches!(comment, Some(JUMP_V4_COMMENT | JUMP_V6_COMMENT)) {
                let handle = rule["handle"]
                    .as_u64()
                    .ok_or_else(|| hook_error("nft rule handle missing"))?;
                script.push_str(&format!(
                    "delete rule inet {TABLE_NAME} {OUTPUT_NAT_CHAIN} handle {handle}\n"
                ));
            }
        }
    }
    let mut foreign_chain = false;
    if let Some(rules) = rules_in_opt(LOCAL_CHAIN)? {
        if rules.is_empty() {
            script.push_str(&format!("delete chain inet {TABLE_NAME} {LOCAL_CHAIN}\n"));
        } else if rules.len() == 1 && chain_rule_is_ours(&rules[0]) {
            let handle = rules[0]["handle"]
                .as_u64()
                .ok_or_else(|| hook_error("nft rule handle missing"))?;
            script.push_str(&format!(
                "delete rule inet {TABLE_NAME} {LOCAL_CHAIN} handle {handle}\n"
            ));
            script.push_str(&format!("delete chain inet {TABLE_NAME} {LOCAL_CHAIN}\n"));
        } else {
            foreign_chain = true;
        }
    }
    if !script.is_empty() {
        run_nft(&script).map_err(nft_error)?;
    }
    if foreign_chain {
        return Err(hook_error(
            "private local TCP chain contains foreign rules; left untouched",
        ));
    }
    Ok(())
}

fn resources_present() -> Result<bool, EbpfError> {
    let jumps = rules_in_opt(OUTPUT_NAT_CHAIN)?.is_some_and(|rules| {
        rules.iter().any(|rule| {
            matches!(
                rule["comment"].as_str(),
                Some(JUMP_V4_COMMENT | JUMP_V6_COMMENT)
            )
        })
    });
    let chain = rules_in_opt(LOCAL_CHAIN)?.is_some();
    Ok(jumps || chain)
}

fn add_match_rule(fd: i32) -> Result<(), EbpfError> {
    send_netlink(&build_rule_batch(fd))
}

fn build_rule_batch(fd: i32) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(1024);
    let begin = start_message(
        &mut buffer,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        1,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_message(&mut buffer, begin);

    let rule = start_message(
        &mut buffer,
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
        2,
        NFPROTO_INET,
        0,
    );
    let table = format!("{TABLE_NAME}\0");
    let chain = format!("{LOCAL_CHAIN}\0");
    put_attr(&mut buffer, NFTA_RULE_TABLE, table.as_bytes());
    put_attr(&mut buffer, NFTA_RULE_CHAIN, chain.as_bytes());
    let expressions = start_nest(&mut buffer, NFTA_RULE_EXPRESSIONS);
    put_expression(&mut buffer, b"match\0", |buffer| {
        put_attr(buffer, NFTA_MATCH_NAME, b"bpf\0");
        put_attr(buffer, NFTA_MATCH_REV, &1u32.to_be_bytes());
        let info = XtBpfInfoV1 {
            mode: XT_BPF_MODE_FD_ELF,
            bpf_program_num_elem: 0,
            fd,
            program: [0; 512],
            filter: [0; 8],
        };
        let mut bytes = [0u8; std::mem::size_of::<XtBpfInfoV1>()];
        let mode = std::mem::offset_of!(XtBpfInfoV1, mode);
        let count = std::mem::offset_of!(XtBpfInfoV1, bpf_program_num_elem);
        let descriptor = std::mem::offset_of!(XtBpfInfoV1, fd);
        let program = std::mem::offset_of!(XtBpfInfoV1, program);
        let filter = std::mem::offset_of!(XtBpfInfoV1, filter);
        bytes[mode..mode + 2].copy_from_slice(&info.mode.to_ne_bytes());
        bytes[count..count + 2].copy_from_slice(&info.bpf_program_num_elem.to_ne_bytes());
        bytes[descriptor..descriptor + 4].copy_from_slice(&info.fd.to_ne_bytes());
        bytes[program..program + info.program.len()].copy_from_slice(&info.program);
        bytes[filter..filter + info.filter.len()].copy_from_slice(&info.filter);
        put_attr(buffer, NFTA_MATCH_INFO, &bytes);
    });
    put_expression(&mut buffer, b"counter\0", |_| {});
    put_expression(&mut buffer, b"immediate\0", |buffer| {
        put_attr(buffer, NFTA_IMM_DREG, &0u32.to_be_bytes());
        let data = start_nest(buffer, NFTA_IMM_DATA);
        let verdict = start_nest(buffer, NFTA_DATA_VERDICT);
        put_attr(buffer, NFTA_DATA_VALUE, &NF_ACCEPT.to_be_bytes());
        end_nest(buffer, verdict);
        end_nest(buffer, data);
    });
    end_nest(&mut buffer, expressions);
    end_message(&mut buffer, rule);

    let end = start_message(
        &mut buffer,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST | NLM_F_ACK,
        3,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_message(&mut buffer, end);
    buffer
}

fn start_message(
    buffer: &mut Vec<u8>,
    message_type: u16,
    flags: u16,
    sequence: u32,
    family: u8,
    resource: u16,
) -> usize {
    let start = buffer.len();
    put_u32(buffer, 0);
    put_u16(buffer, message_type);
    put_u16(buffer, flags);
    put_u32(buffer, sequence);
    put_u32(buffer, 0);
    buffer.push(family);
    buffer.push(0);
    put_u16_be(buffer, resource);
    debug_assert_eq!(buffer.len() - start, NLMSG_HDRLEN + NFGENMSG_LEN);
    start
}

fn end_message(buffer: &mut Vec<u8>, start: usize) {
    pad4(buffer);
    let length = u32::try_from(buffer.len() - start).unwrap_or(u32::MAX);
    buffer[start..start + 4].copy_from_slice(&length.to_ne_bytes());
}

fn put_expression(buffer: &mut Vec<u8>, name: &[u8], fill: impl FnOnce(&mut Vec<u8>)) {
    let element = start_nest(buffer, NFTA_LIST_ELEM);
    put_attr(buffer, NFTA_EXPR_NAME, name);
    let data = start_nest(buffer, NFTA_EXPR_DATA);
    fill(buffer);
    end_nest(buffer, data);
    end_nest(buffer, element);
}

fn put_attr(buffer: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let length = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    put_u16(buffer, length);
    put_u16(buffer, kind);
    buffer.extend_from_slice(data);
    pad4(buffer);
}

fn start_nest(buffer: &mut Vec<u8>, kind: u16) -> usize {
    let start = buffer.len();
    put_u16(buffer, 0);
    put_u16(buffer, kind);
    start
}

fn end_nest(buffer: &mut Vec<u8>, start: usize) {
    let length = u16::try_from(buffer.len() - start).unwrap_or(u16::MAX);
    buffer[start..start + 2].copy_from_slice(&length.to_ne_bytes());
    pad4(buffer);
}

fn put_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_ne_bytes());
}

fn put_u16_be(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_ne_bytes());
}

fn pad4(buffer: &mut Vec<u8>) {
    while !buffer.len().is_multiple_of(4) {
        buffer.push(0);
    }
}

fn send_netlink(buffer: &[u8]) -> Result<(), EbpfError> {
    // SAFETY: socket returns a fresh descriptor owned by this function.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if raw < 0 {
        return Err(netlink_io("socket", io::Error::last_os_error()));
    }
    // SAFETY: raw is a fresh descriptor and is not used elsewhere.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: the descriptor is valid and timeout points to a valid timeval.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(netlink_io("setsockopt", io::Error::last_os_error()));
    }
    // SAFETY: sockaddr_nl is plain data; zeroing is a valid initial value.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_pid = 0;
    address.nl_groups = 0;
    // SAFETY: buffer and address are valid for the duration of the call.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            buffer.as_ptr() as *const _,
            buffer.len(),
            0,
            &address as *const _ as *const _,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(netlink_io("sendto", io::Error::last_os_error()));
    }
    if sent as usize != buffer.len() {
        return Err(hook_error("short netlink send"));
    }

    let mut reply = [0u8; 8192];
    loop {
        let mut iov = libc::iovec {
            iov_base: reply.as_mut_ptr() as *mut _,
            iov_len: reply.len(),
        };
        // SAFETY: a zeroed msghdr is a valid starting point; iov is valid.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        // SAFETY: the descriptor and message are valid for the call.
        let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                return Err(hook_error("timed out waiting for nftables acknowledgement"));
            }
            return Err(netlink_io("recvmsg", error));
        }
        if message.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(hook_error("truncated netlink reply"));
        }
        let mut remaining = received as usize;
        let mut offset = 0usize;
        let mut acknowledged = false;
        while remaining >= NLMSG_HDRLEN {
            let header = &reply[offset..offset + NLMSG_HDRLEN];
            let length = u32::from_ne_bytes(
                header[0..4]
                    .try_into()
                    .map_err(|_| hook_error("invalid netlink reply length"))?,
            ) as usize;
            if length < NLMSG_HDRLEN || length > remaining {
                return Err(hook_error("invalid netlink reply length"));
            }
            let kind = u16::from_ne_bytes(
                header[4..6]
                    .try_into()
                    .map_err(|_| hook_error("invalid netlink reply type"))?,
            );
            let sequence = u32::from_ne_bytes(
                header[8..12]
                    .try_into()
                    .map_err(|_| hook_error("invalid netlink sequence"))?,
            );
            if kind == NLMSG_ERROR {
                if length < NLMSG_HDRLEN + 4 {
                    return Err(hook_error("truncated netlink error"));
                }
                let code = i32::from_ne_bytes(
                    reply[offset + NLMSG_HDRLEN..offset + NLMSG_HDRLEN + 4]
                        .try_into()
                        .map_err(|_| hook_error("invalid netlink error"))?,
                );
                if code != 0 {
                    return Err(hook_error(format!(
                        "nftables rejected the xt_bpf rule: {}",
                        io::Error::from_raw_os_error(-code)
                    )));
                }
                if !matches!(sequence, 2 | 3) {
                    return Err(hook_error(format!(
                        "unexpected nftables acknowledgement sequence {sequence}"
                    )));
                }
                if sequence == 3 {
                    acknowledged = true;
                }
            }
            let aligned = (length + 3) & !3;
            if aligned > remaining {
                return Err(hook_error("invalid netlink reply alignment"));
            }
            offset += aligned;
            remaining -= aligned;
        }
        if acknowledged {
            return Ok(());
        }
    }
}

fn netlink_io(context: &str, error: io::Error) -> EbpfError {
    hook_error(format!("{context}: {error}"))
}

fn nft_error(error: impl std::fmt::Display) -> EbpfError {
    hook_error(format!("nft: {error}"))
}

fn hook_error(message: impl Into<String>) -> EbpfError {
    EbpfError::NftHook {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfInsn {
        code: u8,
        regs: u8,
        off: i16,
        imm: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BpfProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
        prog_btf_fd: u32,
        func_info_rec_size: u32,
        func_info: u64,
        func_info_cnt: u32,
        line_info_rec_size: u32,
        line_info: u64,
        line_info_cnt: u32,
        attach_btf_id: u32,
        attach_prog_fd: u32,
        core_relo_cnt: u32,
        fd_array: u64,
        core_relos: u64,
        core_relo_rec_size: u32,
        log_true_size: u32,
        prog_token_fd: u32,
        fd_array_cnt: u32,
    }

    fn foreign_chain_exists() -> bool {
        super::super::nft_command(&["-j", "list", "chain", "inet", "foreign", LOCAL_CHAIN])
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    fn foreign_rule_count() -> usize {
        let Ok(output) =
            super::super::nft_command(&["-j", "list", "chain", "inet", "foreign", "out"])
        else {
            return 0;
        };
        if !output.status.success() {
            return 0;
        }
        let Ok(json): Result<Value, _> = serde_json::from_slice(&output.stdout) else {
            return 0;
        };
        json["nftables"]
            .as_array()
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| entry.get("rule").is_some())
                    .count()
            })
            .unwrap_or(0)
    }

    fn load_socket_filter() -> std::io::Result<OwnedFd> {
        let instructions = [
            BpfInsn {
                code: 0xb7, // r0 = 0xffff
                regs: 0,
                off: 0,
                imm: 0xffff,
            },
            BpfInsn {
                code: 0x95, // exit
                regs: 0,
                off: 0,
                imm: 0,
            },
        ];
        let license = b"GPL\0";
        let attr = BpfProgLoad {
            prog_type: 1, // BPF_PROG_TYPE_SOCKET_FILTER
            insn_cnt: instructions.len() as u32,
            insns: instructions.as_ptr() as u64,
            license: license.as_ptr() as u64,
            ..BpfProgLoad::default()
        };
        // SAFETY: attr points to a valid UAPI prefix for BPF_PROG_LOAD and both
        // the instruction and license buffers outlive the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                5, // BPF_PROG_LOAD
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfProgLoad>(),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the syscall returned a fresh descriptor owned by this function.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    fn attrs(data: &[u8]) -> Vec<(u16, &[u8])> {
        let mut result = Vec::new();
        let mut offset = 0usize;
        while offset + 4 <= data.len() {
            let length = u16::from_ne_bytes([data[offset], data[offset + 1]]) as usize;
            let kind = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]);
            if length < 4 || offset + length > data.len() {
                break;
            }
            result.push((kind, &data[offset + 4..offset + length]));
            offset += (length + 3) & !3;
        }
        result
    }

    fn expression_data<'a>(expressions: &'a [u8], name: &[u8]) -> &'a [u8] {
        for (_, element) in attrs(expressions) {
            let fields = attrs(element);
            let Some((_, expression_name)) =
                fields.iter().find(|(kind, _)| *kind == NFTA_EXPR_NAME)
            else {
                continue;
            };
            if *expression_name != name {
                continue;
            }
            if let Some((_, data)) = fields.iter().find(|(kind, _)| *kind == NFTA_EXPR_DATA) {
                return data;
            }
        }
        panic!("missing expression");
    }

    #[test]
    fn uapi_layout_matches_the_xt_bpf_v1_contract() {
        assert_eq!(std::mem::size_of::<XtBpfInfoV1>(), 528);
        assert_eq!(std::mem::offset_of!(XtBpfInfoV1, filter), 520);
        assert_eq!(std::mem::offset_of!(XtBpfInfoV1, fd), 4);
    }

    #[test]
    fn batch_encodes_fd_elf_match_counter_and_accept() {
        let buffer = build_rule_batch(7);
        let mut offset = 0usize;
        let mut newrule = None;
        while offset + NLMSG_HDRLEN <= buffer.len() {
            let length = u32::from_ne_bytes(
                buffer[offset..offset + 4]
                    .try_into()
                    .expect("netlink length"),
            ) as usize;
            let kind = u16::from_ne_bytes(
                buffer[offset + 4..offset + 6]
                    .try_into()
                    .expect("netlink type"),
            );
            if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE {
                newrule = Some(&buffer[offset + NLMSG_HDRLEN + NFGENMSG_LEN..offset + length]);
                break;
            }
            offset += (length + 3) & !3;
        }
        let rule = newrule.expect("new rule message");
        let expressions = attrs(rule)
            .into_iter()
            .find(|(kind, _)| *kind == NFTA_RULE_EXPRESSIONS)
            .expect("expressions")
            .1;

        let match_data = expression_data(expressions, b"match\0");
        let match_fields = attrs(match_data);
        let revision = match_fields
            .iter()
            .find(|(kind, _)| *kind == NFTA_MATCH_REV)
            .expect("match revision")
            .1;
        assert_eq!(revision, &1u32.to_be_bytes());
        let info = match_fields
            .iter()
            .find(|(kind, _)| *kind == NFTA_MATCH_INFO)
            .expect("match info")
            .1;
        assert_eq!(info.len(), 528);
        assert_eq!(u16::from_ne_bytes(info[0..2].try_into().expect("mode")), 2);
        assert_eq!(i32::from_ne_bytes(info[4..8].try_into().expect("fd")), 7);

        let counter_data = expression_data(expressions, b"counter\0");
        assert!(attrs(counter_data).is_empty());

        let immediate_data = expression_data(expressions, b"immediate\0");
        let immediate = attrs(immediate_data);
        let data = immediate
            .iter()
            .find(|(kind, _)| *kind == NFTA_IMM_DATA)
            .expect("immediate data")
            .1;
        let verdict = attrs(data)
            .into_iter()
            .find(|(kind, _)| *kind == NFTA_DATA_VERDICT)
            .expect("verdict")
            .1;
        let value = attrs(verdict)
            .into_iter()
            .find(|(kind, _)| *kind == NFTA_DATA_VALUE)
            .expect("verdict value")
            .1;
        assert_eq!(value, &NF_ACCEPT.to_be_bytes());
    }

    #[test]
    fn dispatch_gates_are_strict_for_both_families() {
        for family in ["ipv4", "ipv6"] {
            let gate = gate(family);
            for required in [
                "meta mark 0",
                &format!("meta nfproto {family}"),
                "meta l4proto tcp",
                "ct state new",
                "ct direction original",
                "ct status & (confirmed | dnat | snat) == 0",
                "fib daddr type unicast",
                "tcp sport != 53",
                "tcp dport != 53",
                "ct original protocol tcp",
                "ct original proto-src != 53",
                "ct original proto-dst != 53",
            ] {
                assert!(gate.contains(required), "missing {required}");
            }
        }
    }

    #[test]
    fn dispatch_targets_the_first_contiguous_socket_selector_or_redirect() {
        let redirect = json!({"comment":TCP_REDIRECT_COMMENT,"expr":[
            {"match":{"left":{"meta":{"key":"l4proto"}},"op":"==","right":"tcp"}},
            {"redirect":{"port":7891}}
        ]});
        let selector = |tag: &str, family: &str| {
            json!({"comment":tag,"expr":[
                {"match":{"left":{"payload":{"protocol":family}}}},
                {"match":{"left":{"meta":{"key":"mark"}},"op":"==","right":0}},
                {"match":{"left":{"ct":{"key":"state"}},"op":"in","right":"new"}},
                {"match":{"left":{"ct":{"key":"direction"}},"op":"==","right":"original"}},
                {"match":{"left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},15]},"op":"==","right":"syn"}},
                {"match":{"left":{"ct":{"key":"mark"}},"op":"==","right":0}},
                {"mangle":{"key":{"ct":{"key":"label"}},"value":{"|":super::super::TCP_LABELS}}},
                {"match":{"left":{"&":[{"ct":{"key":"label"}},{"|":super::super::TCP_LABELS}]},"op":"==","right":{"|":super::super::TCP_LABELS}}},
                {"mangle":{"key":{"ct":{"key":"mark"}},"value":64}},
                {"return":null}
            ]})
        };
        let v4 = selector(tcp_socket::SELECT_V4, "ip");
        let v6 = selector(tcp_socket::SELECT_V6, "ip6");
        for mut rules in [
            vec![],
            vec![v4.clone()],
            vec![v6.clone()],
            vec![v4.clone(), v6.clone()],
        ] {
            rules.insert(0, json!({"expr":[{"return":null}]}));
            rules.push(redirect.clone());
            assert_eq!(capture_anchor(&rules).unwrap(), 1);
        }
        let mut wrong_mark = v4.clone();
        wrong_mark["expr"][8]["mangle"]["value"] = json!(8);
        let mut wrong_labels = v4.clone();
        wrong_labels["expr"][6]["mangle"]["value"] = json!(47);
        let mut any_bit = v4.clone();
        any_bit["expr"][7]["match"]["op"] = json!("in");
        let mut untagged = v4.clone();
        untagged["comment"] = json!("other");
        for rules in [
            vec![wrong_mark, redirect.clone()],
            vec![wrong_labels, redirect.clone()],
            vec![any_bit, redirect.clone()],
            vec![untagged, redirect.clone()],
            vec![v4.clone(), json!({}), redirect.clone()],
            vec![v4.clone(), v4.clone(), redirect.clone()],
            vec![v6.clone(), v4, redirect.clone()],
            vec![redirect.clone(), v6],
            vec![redirect.clone(), redirect],
        ] {
            assert!(capture_anchor(&rules).is_err(), "{rules:?}");
        }
    }

    #[test]
    fn opt_out_base_script_has_no_private_chain_or_dispatch() {
        let script = super::super::script(7891, None, false, true, super::super::Capture::Tcp);
        assert!(script.contains(&format!(
            "meta l4proto tcp redirect to :7891 comment \"{TCP_REDIRECT_COMMENT}\""
        )));
        assert!(!script.contains(LOCAL_CHAIN));
    }

    #[test]
    fn chain_create_script_is_exclusive() {
        assert_eq!(
            chain_create_script(),
            format!("create chain inet {TABLE_NAME} {LOCAL_CHAIN}\n")
        );
    }

    #[test]
    fn foreign_early_or_equal_output_hooks_are_rejected() {
        let own = json!({"chain": {"family": "inet", "table": "xudao", "name": "output_nat", "hook": "output", "prio": -100}});
        let early = json!({"chain": {"family": "inet", "table": "firewall", "hook": "output", "prio": -150}});
        let equal =
            json!({"chain": {"family": "ip", "table": "nat", "hook": "output", "prio": -100}});
        let later =
            json!({"chain": {"family": "inet", "table": "firewall", "hook": "output", "prio": 0}});
        assert!(validate_reservation_ruleset(&json!({"nftables": [own.clone(), later]})).is_ok());
        for conflict in [early, equal] {
            let error = validate_reservation_ruleset(&json!({"nftables": [own.clone(), conflict]}))
                .unwrap_err();
            assert_eq!(error.code(), "ebpf.nft.hook");
        }
    }

    #[test]
    fn private_rule_shape_is_exact() {
        let rule = json!({"expr": [
            {"xt": {"type": "match", "name": "bpf"}},
            {"counter": {"packets": 0, "bytes": 0}},
            {"accept": null}
        ]});
        assert!(chain_rule_is_ours(&rule));
        for changed in [
            json!({"expr": [{"counter": {}}, {"accept": null}]}),
            json!({"expr": [
                {"xt": {"type": "match", "name": "bpf"}},
                {"counter": {}},
                {"return": null}
            ]}),
            json!({"expr": [
                {"xt": {"type": "match", "name": "bpf"}},
                {"counter": {}},
                {"accept": null},
                {"counter": {}}
            ]}),
        ] {
            assert!(!chain_rule_is_ours(&changed));
        }
    }

    #[test]
    fn references_are_scoped_to_inet_xudao() {
        let ours = |comment| {
            json!({"rule": {"family": "inet", "table": "xudao", "chain": "output_nat",
                "comment": comment, "expr": [{"jump": {"target": LOCAL_CHAIN}}]}})
        };
        let foreign_same_name = json!({"rule": {"family": "inet", "table": "foreign",
            "chain": "out", "comment": "foreign", "expr": [{"jump": {"target": LOCAL_CHAIN}}]}});
        let foreign_family = json!({"rule": {"family": "ip", "table": "xudao",
            "chain": "out", "comment": "foreign", "expr": [{"jump": {"target": LOCAL_CHAIN}}]}});
        assert!(
            validate_references(&json!({"nftables": [
                ours(JUMP_V4_COMMENT),
                ours(JUMP_V6_COMMENT),
                foreign_same_name,
                foreign_family,
            ]}))
            .is_ok()
        );

        let extra_owned_jump = json!({"rule": {"family": "inet", "table": "xudao",
            "chain": "other", "comment": JUMP_V4_COMMENT,
            "expr": [{"jump": {"target": LOCAL_CHAIN}}]}});
        assert!(
            validate_references(&json!({"nftables": [
                ours(JUMP_V4_COMMENT),
                ours(JUMP_V6_COMMENT),
                extra_owned_jump,
            ]}))
            .is_err()
        );

        let owned_goto = json!({"rule": {"family": "inet", "table": "xudao",
            "chain": "output_nat", "comment": JUMP_V4_COMMENT,
            "expr": [{"goto": {"target": LOCAL_CHAIN}}]}});
        assert!(
            validate_references(&json!({"nftables": [
                ours(JUMP_V4_COMMENT),
                ours(JUMP_V6_COMMENT),
                owned_goto,
            ]}))
            .is_err()
        );
    }

    #[test]
    #[ignore = "requires root, xt_bpf prerequisites, and a disposable network namespace"]
    fn netns_dispatch_shape_and_cleanup() {
        if std::env::var("XUDAO_LOCAL_TCP_NETNS").as_deref() != Ok("1") {
            return;
        }
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let self_net = std::fs::read_link("/proc/self/ns/net").ok();
        let init_net = std::fs::read_link("/proc/1/ns/net").ok();
        if self_net == init_net {
            return;
        }
        let pid = std::process::id();
        let setup = format!(
            "add table inet {TABLE_NAME} {{ comment \"{owner} pid={pid} tun=\"; }}\n\
             add chain inet {TABLE_NAME} {OUTPUT_NAT_CHAIN} {{ type nat hook output priority -100; policy accept; \
             meta mark 0x1 return; meta mark 0x4 return; \
             meta l4proto tcp redirect to :7893 comment \"{TCP_REDIRECT_COMMENT}\"; }}\n",
            owner = super::super::TABLE_OWNER,
        );
        super::super::run_nft(&setup).expect("create probe table");
        let foreign = format!(
            "add table inet foreign\n\
             add chain inet foreign {LOCAL_CHAIN}\n\
             add chain inet foreign out {{ type filter hook output priority 0; policy accept; }}\n\
             add rule inet foreign out jump {LOCAL_CHAIN} comment foreign_same_name\n"
        );
        super::super::run_nft(&foreign).expect("create foreign same-name table");
        owned_table_handle().expect("ownership");
        validate_reservation().expect("reservation");
        assert!(!chain_exists(LOCAL_CHAIN).expect("chain absent"));
        assert!(foreign_chain_exists());
        assert_eq!(foreign_rule_count(), 1);
        let filter = load_socket_filter().expect("load socket filter");

        // Exclusive create: the first create succeeds and a duplicate fails.
        super::super::run_nft(&chain_create_script()).expect("exclusive chain create");
        assert!(
            super::super::run_nft(&chain_create_script()).is_err(),
            "duplicate private chain creation must fail"
        );
        assert!(chain_exists(LOCAL_CHAIN).expect("exclusive chain exists"));
        super::super::run_nft(&format!("delete chain inet {TABLE_NAME} {LOCAL_CHAIN}\n"))
            .expect("remove exclusive chain");

        // A pre-existing private chain with a foreign rule is a collision and
        // must be left untouched, including its rule.
        super::super::run_nft(&format!(
            "add chain inet {TABLE_NAME} {LOCAL_CHAIN}\n\
             add rule inet {TABLE_NAME} {LOCAL_CHAIN} counter comment foreign_collision\n"
        ))
        .expect("pre-existing chain");
        assert!(LocalTcpHook::install(filter.as_fd()).is_err());
        assert!(chain_exists(LOCAL_CHAIN).expect("collision chain retained"));
        assert_eq!(
            rules_in(LOCAL_CHAIN)
                .expect("collision chain readable")
                .len(),
            1
        );
        super::super::run_nft(&format!(
            "flush chain inet {TABLE_NAME} {LOCAL_CHAIN}\n\
             delete chain inet {TABLE_NAME} {LOCAL_CHAIN}\n"
        ))
        .expect("remove collision fixture");
        assert!(foreign_chain_exists());
        assert_eq!(foreign_rule_count(), 1);

        // A non-BPF descriptor makes the raw xt_bpf insertion fail; the
        // dispatch jumps and the empty chain must be rolled back.
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(LocalTcpHook::install(null.as_fd()).is_err());
        assert!(!chain_exists(LOCAL_CHAIN).expect("chain rolled back"));
        assert!(
            rules_in(OUTPUT_NAT_CHAIN)
                .expect("output_nat readable")
                .iter()
                .all(|rule| !matches!(
                    rule["comment"].as_str(),
                    Some(JUMP_V4_COMMENT | JUMP_V6_COMMENT)
                ))
        );
        assert!(foreign_chain_exists());
        assert_eq!(foreign_rule_count(), 1);

        let mut hook = LocalTcpHook::install(filter.as_fd()).expect("install local TCP hook");
        hook.revalidate().expect("revalidate");
        verify_chain().expect("private chain rule");
        hook.shutdown().expect("shutdown");
        assert!(!chain_exists(LOCAL_CHAIN).expect("chain removed"));
        assert!(foreign_chain_exists());
        assert_eq!(foreign_rule_count(), 1);

        use crate::nft::{
            CaptureScope, CaptureSwitches, Families, FastPathHook, SocketCapture, TcpSocketCapture,
            TcpSocketUdp, prepare_tcp_socket,
        };
        run_nft("delete table inet xudao\n").unwrap();
        super::super::run_ip(&["link", "set", "lo", "up"]).unwrap();
        for (v4_port, v6_port) in [
            (Some(31001), None),
            (None, Some(31002)),
            (Some(31001), Some(31002)),
        ] {
            let tcp = TcpSocketCapture { v4_port, v6_port };
            let udp = TcpSocketUdp::Socket(SocketCapture {
                v4_port: 31003,
                v6_port: None,
                dns_targets: Default::default(),
                route_exclude: &[],
            });
            let families = Families {
                v4: v4_port.is_some(),
                v6: v6_port.is_some(),
            };
            let guard = prepare_tcp_socket(
                7891,
                None,
                false,
                families,
                udp,
                tcp,
                CaptureSwitches::default(),
                &CaptureScope::default(),
            )
            .unwrap()
            .activate()
            .unwrap();
            let mut lan = FastPathHook::install(None).unwrap();
            let mut hook = LocalTcpHook::install(filter.as_fd()).unwrap();
            hook.revalidate().unwrap();
            lan.revalidate().unwrap();
            guard.check_capture().unwrap();
            let rules = rules_in(OUTPUT_NAT_CHAIN).unwrap();
            let anchor = capture_anchor(&rules).unwrap();
            assert_eq!(rules[anchor - 2]["comment"], JUMP_V4_COMMENT);
            assert_eq!(rules[anchor - 1]["comment"], JUMP_V6_COMMENT);
            assert_eq!(
                rules[anchor]["comment"],
                if v4_port.is_some() {
                    tcp_socket::SELECT_V4
                } else {
                    tcp_socket::SELECT_V6
                }
            );
            let handle = rules[anchor]["handle"].as_u64().unwrap();
            run_nft(&format!(
                "insert rule inet xudao output_nat position {handle} counter\n"
            ))
            .unwrap();
            assert!(hook.revalidate().is_err());
            hook.shutdown().unwrap();
            lan.shutdown(true).unwrap();
            drop(guard);
        }
        assert_eq!(foreign_rule_count(), 1);
    }
}
