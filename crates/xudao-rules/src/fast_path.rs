//! Pure compiler for the first eBPF fast-path rule subset.
//!
//! The compiler implements section 4 of
//! `docs/adr/0010-ebpf-fast-path.md` and ADR 0027. It extracts a leading run
//! of `IP-CIDR`, `ipcidr` `RULE-SET` and expanded `GEOIP` rules and optionally
//! applies a terminal DIRECT fallback from `MATCH`, or a guarded TCP fallback
//! from `DST-PORT` or `NETWORK,tcp` when the caller supplies endpoint proof.
//!
//! Compilation never validates or mutates the userspace rule set. A stop is a
//! fast-path limitation, not a configuration error: callers keep the partial
//! plan when it contains an actionable entry and continue to use TPROXY/TUN
//! otherwise. Only unrepresentable plans (the configured rule limit is
//! exceeded, or `max_rules` is above [`MAX_RULES_HARD`]) return an error, and
//! those errors are also fast-path-only.
//!
//! # Kernel first-match proof
//!
//! The datapath decides one packet with a single longest-prefix lookup, so the
//! plan is only safe when the longest-prefix action equals the userspace
//! first-match action for every address the kernel acts on. This compiler
//! keeps that equality constructively:
//!
//! - Each family keeps a disjoint map of the addresses already decided by an
//!   earlier rule. The map records both actionable and punt decisions.
//! - A rule whose prefix is already decided is unreachable in userspace
//!   first-match order (an earlier rule always matches first), so it is
//!   skipped instead of stopping the run.
//! - A rule that reaches further than the decided map is compiled only on the
//!   remaining addresses, decomposed into disjoint CIDR prefixes. Every point
//!   of every emitted prefix therefore has this rule as its userspace
//!   first match.
//! - Entries of one family are disjoint, except for the single synthesized
//!   `/0` terminal, which relies on longest-prefix matching and on narrower
//!   entries that stop the kernel at every earlier punt decision.
//!
//! Exclusions supplied by the caller (for example an active Fake-IP pool, whose
//! destinations userspace maps to a domain name instead of matching IP rules)
//! are decided as punt before any rule is walked, subtracted from every later
//! actionable region, and materialized as punt entries whenever a synthesized
//! `/0` could otherwise capture them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use thiserror::Error;
use xudao_common::{
    FastPathAction, FastPathFamily, FastPathPlan, FastPathPrefix, FastPathRule, FastPathTcp,
    MAX_RULES_HARD,
};

use crate::{Network, Rule, RuleSetBehavior, RuleSetMatcher};

/// The built-in target that the kernel may apply directly.
const DIRECT_TARGET: &str = "DIRECT";

/// The built-in target that always rejects, so it never qualifies for capture.
const REJECT_TARGET: &str = "REJECT";

/// Diagnostic rule id for entries synthesized from caller-provided exclusions.
///
/// Exclusions have no rule in the validated userspace list. The datapath only
/// reports the value; it never interprets it.
const EXCLUDED_RULE_ID: u32 = u32::MAX;

/// Result of compiling the supported fast-path subset.
///
/// `plan` is always a valid, internally consistent plan, even when `stop` is
/// set. Callers should publish it only when [`FastPathPlan::should_attach`]
/// returns `true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastPathCompileOutcome {
    plan: FastPathPlan,
    stop: Option<FastPathStopReason>,
}

impl FastPathCompileOutcome {
    /// The compiled plan, which may be partial.
    pub fn plan(&self) -> &FastPathPlan {
        &self.plan
    }

    /// Consume the outcome and return the compiled plan.
    pub fn into_plan(self) -> FastPathPlan {
        self.plan
    }

    /// Why the compiler stopped before the end of the rule list.
    ///
    /// `None` means the rules ran out or the compiler reached its terminal
    /// `MATCH` or TCP DIRECT fallback.
    pub fn stop(&self) -> Option<FastPathStopReason> {
        self.stop
    }

    /// Whether the partial plan contains an actionable decision and can be attached.
    pub fn should_attach(&self) -> bool {
        self.plan.should_attach()
    }

    fn new(plan: FastPathPlan, stop: Option<FastPathStopReason>) -> Self {
        Self { plan, stop }
    }
}

/// Why the leading fast-path run ended before the userspace rule list did.
///
/// Every variant describes a fast-path limitation. The userspace rule set
/// remains valid and authoritative; the partial plan stays usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathStopReason {
    /// The first rule after the compiled run cannot provide a fallback.
    Unsupported {
        /// Zero-based index of the stopping rule in the validated rule list.
        rule_id: u32,
        /// Stable rule kind reported by [`Rule::kind`].
        rule_kind: &'static str,
    },
    /// A multi-prefix IP rule ran out of the remaining per-family plan
    /// capacity. The compiled prefixes before the overflow remain usable and
    /// every later rule is ignored, exactly like an unsupported barrier.
    Capacity {
        /// Zero-based index of the rule that ran out of capacity.
        rule_id: u32,
        /// Stable rule kind reported by [`Rule::kind`].
        rule_kind: &'static str,
    },
}

/// A plan that cannot be represented within the configured bound.
///
/// This is not a configuration validation error. Callers disable or skip the
/// fast path for this reload and keep the userspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FastPathPlanError {
    /// The requested `max_rules` value exceeds the supported hard cap.
    #[error("fast-path rule limit {limit} exceeds the hard limit {hard}")]
    LimitAboveHard {
        /// The requested per-family limit.
        limit: u32,
        /// [`MAX_RULES_HARD`].
        hard: u32,
    },
    /// The plan would contain more than `limit` rules in one family.
    #[error("fast-path {family} plan exceeds the {limit}-rule limit")]
    TooManyRules {
        /// The family whose limit was exceeded.
        family: FastPathFamily,
        /// The active per-family limit.
        limit: u32,
    },
    /// An internal prefix conversion failed. Validated `ipnet` values cannot
    /// trigger this; the variant keeps the compiler panic-free.
    #[error("fast-path rule {rule_id} has an invalid prefix length")]
    InvalidPrefix {
        /// Zero-based index of the offending rule.
        rule_id: u32,
    },
}

/// Compile the leading fast-path subset of `rules`.
///
/// Procedure (ADRs 0010 and 0027):
///
/// 1. Walk `rules` in order and collect `IP-CIDR` entries plus the prefixes of
///    compiled `ipcidr` rule sets and expanded `GEOIP` sets. `no-resolve` is
///    irrelevant here and accepted either way: the kernel always has a literal
///    destination address, which is all these predicates test.
/// 2. Stop at the first non-IP rule. A terminal `MATCH,DIRECT` adds a `/0`
///    DIRECT default for each family that does not already have a `/0` entry;
///    any other `MATCH` adds no default. Other rules stop the run with no
///    default. Later rules are ignored.
/// 3. A prefix already decided by an earlier rule is unreachable in userspace
///    first-match order and is skipped. A prefix that reaches beyond the
///    decided addresses is compiled as disjoint CIDR pieces, so the kernel's
///    longest-prefix action always equals the userspace first match.
/// 4. A CIDR targeting the built-in `DIRECT` becomes [`FastPathAction::Direct`].
///    This entry point compiles other CIDR targets as [`FastPathAction::Punt`].
///
/// `max_rules` is the per-family limit. It must not exceed
/// [`MAX_RULES_HARD`], and a plan that would exceed it is rejected rather than
/// truncated.
///
/// A returned plan with [`FastPathPlan::should_attach`] equal to `false`
/// contains only punt decisions and must not be attached.
pub fn compile_fast_path(
    rules: &[Rule],
    max_rules: u32,
) -> Result<FastPathCompileOutcome, FastPathPlanError> {
    compile_fast_path_with_exclusions(rules, max_rules, |_, _| false, None, &[])
}

/// Compile with an engine-supplied proof that a literal IPv4 prefix targets
/// a fixed UDP-capable proxy and excludes its infrastructure endpoints.
/// Call [`compile_fast_path_with_endpoints`] to supply endpoint exclusions for
/// the TCP fallback.
pub fn compile_fast_path_with_proxy_udp4(
    rules: &[Rule],
    max_rules: u32,
    proxy_udp4: impl Fn(&ipnet::Ipv4Net, &str) -> bool,
) -> Result<FastPathCompileOutcome, FastPathPlanError> {
    compile_fast_path_with_exclusions(rules, max_rules, proxy_udp4, None, &[])
}

/// Compile a forwarded plan with the engine's known IPv4 infrastructure
/// destinations. With a complete set, a literal DIRECT `DST-PORT` or
/// `NETWORK,tcp` rule can supply a conditional IPv4 TCP `/0`. Without it,
/// either rule is a barrier.
pub fn compile_fast_path_with_endpoints(
    rules: &[Rule],
    max_rules: u32,
    proxy_udp4: impl Fn(&ipnet::Ipv4Net, &str) -> bool,
    tcp_endpoints: Option<&BTreeSet<Ipv4Addr>>,
) -> Result<FastPathCompileOutcome, FastPathPlanError> {
    compile_fast_path_with_exclusions(rules, max_rules, proxy_udp4, tcp_endpoints, &[])
}

/// Compile with caller-provided destination exclusions.
///
/// Every prefix in `excluded` is decided as punt before the rule walk starts
/// and is subtracted from every later actionable region. A terminal synthesized
/// `/0` is then preceded by explicit punt entries for the exclusions, so the
/// kernel can never act directly on an excluded destination.
///
/// The exclusions are address families, not IPv4 only: an active Fake-IP pool
/// may be IPv4 or IPv6, and a configuration may carry more than one range.
pub fn compile_fast_path_with_exclusions(
    rules: &[Rule],
    max_rules: u32,
    proxy_udp4: impl Fn(&ipnet::Ipv4Net, &str) -> bool,
    tcp_endpoints: Option<&BTreeSet<Ipv4Addr>>,
    excluded: &[FastPathPrefix],
) -> Result<FastPathCompileOutcome, FastPathPlanError> {
    if max_rules > MAX_RULES_HARD {
        return Err(FastPathPlanError::LimitAboveHard {
            limit: max_rules,
            hard: MAX_RULES_HARD,
        });
    }

    let mut v4 = FamilyPlan::new(FastPathFamily::V4, max_rules);
    let mut v6 = FamilyPlan::new(FastPathFamily::V6, max_rules);
    v4.add_exclusions(excluded);
    v6.add_exclusions(excluded);

    let (stop, tcp_fallback) = compile_rules(rules, &proxy_udp4, tcp_endpoints, &mut v4, &mut v6)?;
    let mut plan = FastPathPlan::new(v4.into_rules(), v6.into_rules());
    if let Some(condition) = tcp_fallback
        && plan.tcp_direct() == Some(condition)
        && let Some(endpoints) = tcp_endpoints
    {
        plan = plan.with_tcp_excluded_v4(endpoints.iter().copied().collect());
    }
    Ok(FastPathCompileOutcome::new(plan, stop))
}

fn compile_rules(
    rules: &[Rule],
    proxy_udp4: &impl Fn(&ipnet::Ipv4Net, &str) -> bool,
    tcp_endpoints: Option<&BTreeSet<Ipv4Addr>>,
    v4: &mut FamilyPlan,
    v6: &mut FamilyPlan,
) -> Result<(Option<FastPathStopReason>, Option<FastPathTcp>), FastPathPlanError> {
    for (index, rule) in rules.iter().enumerate() {
        let rule_id = rule_id_for_index(index);
        match rule {
            Rule::IpCidr { value, target, .. } => {
                let prefix = prefix_from_net(value, rule_id)?;
                let action = unit_action(*value, target, proxy_udp4);
                family_plan(prefix.family(), v4, v6).compile_exhaustive(prefix, action, rule_id)?;
            }
            Rule::RuleSet {
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(matcher),
                target,
                ..
            }
            | Rule::GeoIpSet {
                matcher, target, ..
            } => {
                if let Some(stop) = compile_ip_set(
                    matcher.prefixes(),
                    target,
                    rule_id,
                    rule.kind(),
                    proxy_udp4,
                    v4,
                    v6,
                )? {
                    return Ok((Some(stop), None));
                }
            }
            Rule::Match { target } => {
                if target.eq_ignore_ascii_case(DIRECT_TARGET) {
                    v4.finish_default(rule_id, FastPathAction::Direct)?;
                    v6.finish_default(rule_id, FastPathAction::Direct)?;
                }
                return Ok((None, None));
            }
            other => {
                if let Some(condition) = tcp_condition(other)
                    && let Some(endpoints) = tcp_endpoints
                    && endpoints.len() <= MAX_RULES_HARD as usize
                {
                    // Every earlier punt decision must shadow the conditional
                    // default, including caller-provided exclusions.
                    let terminal = FastPathAction::DirectTcp4(condition);
                    v4.finish_default(rule_id, terminal)?;
                    return Ok((None, Some(condition)));
                }
                return Ok((
                    Some(FastPathStopReason::Unsupported {
                        rule_id,
                        rule_kind: other.kind(),
                    }),
                    None,
                ));
            }
        }
    }

    Ok((None, None))
}

/// Compile every prefix of one `ipcidr` rule set or expanded `GEOIP` rule.
///
/// The prefixes keep the insertion order of the matcher, so the walk observes
/// them in the same order as userspace matching. A rule that runs out of
/// per-family capacity stops the run instead of rejecting the whole plan: the
/// prefixes already compiled are still active decisions, and the remaining
/// destinations stay with userspace.
fn compile_ip_set(
    prefixes: &[ipnet::IpNet],
    target: &str,
    rule_id: u32,
    rule_kind: &'static str,
    proxy_udp4: &impl Fn(&ipnet::Ipv4Net, &str) -> bool,
    v4: &mut FamilyPlan,
    v6: &mut FamilyPlan,
) -> Result<Option<FastPathStopReason>, FastPathPlanError> {
    for value in prefixes {
        let prefix = prefix_from_net(value, rule_id)?;
        let action = unit_action(*value, target, proxy_udp4);
        let result = family_plan(prefix.family(), v4, v6).compile_bulk(prefix, action, rule_id);
        if let Err(error) = result {
            return match error {
                FastPathPlanError::TooManyRules { .. } => {
                    Ok(Some(FastPathStopReason::Capacity { rule_id, rule_kind }))
                }
                other => Err(other),
            };
        }
    }
    Ok(None)
}

fn family_plan<'a>(
    family: FastPathFamily,
    v4: &'a mut FamilyPlan,
    v6: &'a mut FamilyPlan,
) -> &'a mut FamilyPlan {
    match family {
        FastPathFamily::V4 => v4,
        FastPathFamily::V6 => v6,
    }
}

fn unit_action(
    value: ipnet::IpNet,
    target: &str,
    proxy_udp4: &impl Fn(&ipnet::Ipv4Net, &str) -> bool,
) -> FastPathAction {
    if target.eq_ignore_ascii_case(DIRECT_TARGET) {
        return FastPathAction::Direct;
    }
    if let ipnet::IpNet::V4(network) = value.trunc()
        && network.prefix_len() != 0
        && !target.eq_ignore_ascii_case(REJECT_TARGET)
        && proxy_udp4(&network, target)
    {
        return FastPathAction::ProxyUdp4;
    }
    FastPathAction::Punt
}

fn tcp_condition(rule: &Rule) -> Option<FastPathTcp> {
    if !rule.target().eq_ignore_ascii_case(DIRECT_TARGET) {
        return None;
    }
    match rule {
        Rule::DstPort { value, .. } if !matches!(value, 0 | 53) => {
            Some(FastPathTcp::DstPort(*value))
        }
        Rule::Network {
            value: Network::Tcp,
            ..
        } => Some(FastPathTcp::AnyPort),
        _ => None,
    }
}

fn rule_id_for_index(index: usize) -> u32 {
    // Plans are bounded to MAX_RULES_HARD entries per family, so a validated
    // rule list cannot reach this saturation in practice. Saturating keeps the
    // conversion panic-free for an untrusted oversized slice.
    u32::try_from(index).unwrap_or(u32::MAX)
}

fn prefix_from_net(
    value: &ipnet::IpNet,
    rule_id: u32,
) -> Result<FastPathPrefix, FastPathPlanError> {
    let prefix = match value.trunc() {
        ipnet::IpNet::V4(net) => FastPathPrefix::v4(net.addr().octets(), net.prefix_len()),
        ipnet::IpNet::V6(net) => FastPathPrefix::v6(net.addr().octets(), net.prefix_len()),
    };
    prefix.ok_or(FastPathPlanError::InvalidPrefix { rule_id })
}

fn prefix_range(prefix: &FastPathPrefix) -> (u128, u128) {
    let bytes = prefix.bytes();
    let mut raw = [0u8; 16];
    raw[16 - bytes.len()..].copy_from_slice(bytes);
    let start = u128::from_be_bytes(raw);
    let host_bits = prefix.family().bits() - prefix.prefix_len();
    let end = if host_bits == 128 {
        u128::MAX
    } else {
        start | ((1u128 << host_bits) - 1)
    };
    (start, end)
}

/// One family's disjoint decided map and emitted entries.
struct FamilyPlan {
    family: FastPathFamily,
    max_rules: u32,
    rules: Vec<FastPathRule>,
    /// A rule with a `/0` prefix was already walked. Any later `MATCH` or
    /// TCP fallback is unreachable in userspace first-match order.
    default_seen: bool,
    /// Address intervals already decided, including punt decisions.
    decided: BTreeMap<u128, u128>,
    /// Caller exclusions, normalized to disjoint intervals.
    exclusions: Vec<(u128, u128)>,
    exclusions_materialized: bool,
}

impl FamilyPlan {
    fn new(family: FastPathFamily, max_rules: u32) -> Self {
        Self {
            family,
            max_rules,
            rules: Vec::new(),
            default_seen: false,
            decided: BTreeMap::new(),
            exclusions: Vec::new(),
            exclusions_materialized: false,
        }
    }

    fn into_rules(self) -> Vec<FastPathRule> {
        self.rules
    }

    fn limit(&self) -> usize {
        usize::try_from(self.max_rules).unwrap_or(usize::MAX)
    }

    /// Decide every exclusion interval as punt before the rule walk.
    fn add_exclusions(&mut self, excluded: &[FastPathPrefix]) {
        for prefix in excluded
            .iter()
            .filter(|prefix| prefix.family() == self.family)
        {
            let (start, end) = prefix_range(prefix);
            for (piece_start, piece_end) in self.remainder(start, end) {
                self.decided.insert(piece_start, piece_end);
                self.exclusions.push((piece_start, piece_end));
            }
        }
    }

    /// Addresses of `[start, end]` not already decided by an earlier rule.
    fn remainder(&self, start: u128, end: u128) -> Vec<(u128, u128)> {
        let mut pieces = Vec::new();
        let mut overlaps: Vec<(u128, u128)> = Vec::new();
        if let Some((&other_start, &other_end)) = self.decided.range(..start).next_back()
            && other_end >= start
        {
            overlaps.push((other_start, other_end));
        }
        for (&other_start, &other_end) in self.decided.range(start..=end) {
            if other_start > end {
                break;
            }
            overlaps.push((other_start, other_end));
        }

        let mut cursor = start;
        for (other_start, other_end) in overlaps {
            if other_start > cursor {
                pieces.push((cursor, other_start - 1));
            }
            if other_end == u128::MAX {
                return pieces;
            }
            cursor = other_end + 1;
            if cursor > end {
                return pieces;
            }
        }
        if cursor <= end {
            pieces.push((cursor, end));
        }
        pieces
    }

    /// Compile one literal rule prefix. Exceeding the limit rejects the plan.
    fn compile_exhaustive(
        &mut self,
        prefix: FastPathPrefix,
        action: FastPathAction,
        rule_id: u32,
    ) -> Result<(), FastPathPlanError> {
        if prefix.is_default() {
            self.default_seen = true;
        }
        let (start, end) = prefix_range(&prefix);
        for (piece_start, piece_end) in self.remainder(start, end) {
            self.push_range(piece_start, piece_end, action, rule_id)?;
        }
        Ok(())
    }

    /// Compile one prefix of a multi-prefix rule. Exceeding the limit stops
    /// the run but keeps the pieces already emitted.
    fn compile_bulk(
        &mut self,
        prefix: FastPathPrefix,
        action: FastPathAction,
        rule_id: u32,
    ) -> Result<(), FastPathPlanError> {
        self.compile_exhaustive(prefix, action, rule_id)
    }

    fn push_range(
        &mut self,
        start: u128,
        end: u128,
        action: FastPathAction,
        rule_id: u32,
    ) -> Result<(), FastPathPlanError> {
        for (prefix, piece_start, piece_end) in range_prefixes(self.family, start, end) {
            if self.rules.len() >= self.limit() {
                return Err(FastPathPlanError::TooManyRules {
                    family: self.family,
                    limit: self.max_rules,
                });
            }
            self.rules.push(FastPathRule {
                prefix,
                action,
                rule_id,
            });
            self.decided.insert(piece_start, piece_end);
        }
        Ok(())
    }

    /// Append a terminal `/0` after materializing exclusions.
    fn finish_default(
        &mut self,
        rule_id: u32,
        action: FastPathAction,
    ) -> Result<(), FastPathPlanError> {
        if self.default_seen {
            return Ok(());
        }
        if !self.materialize_exclusions() {
            // Capacity ran out before the exclusions could shield the default.
            // Omitting the default keeps every emitted decision truthful and
            // leaves the remaining destinations to userspace.
            return Ok(());
        }
        if self.rules.iter().any(|rule| rule.prefix.is_default()) {
            return Ok(());
        }
        if self.rules.iter().any(|rule| rule.prefix.is_default()) {
            return Ok(());
        }
        if self.rules.len() >= self.limit() {
            return Err(FastPathPlanError::TooManyRules {
                family: self.family,
                limit: self.max_rules,
            });
        }
        let prefix = match self.family {
            FastPathFamily::V4 => FastPathPrefix::v4([0; 4], 0),
            FastPathFamily::V6 => FastPathPrefix::v6([0; 16], 0),
        };
        let Some(prefix) = prefix else {
            return Err(FastPathPlanError::InvalidPrefix { rule_id });
        };
        self.rules.push(FastPathRule {
            prefix,
            action,
            rule_id,
        });
        self.decided.insert(0, u128::MAX);
        Ok(())
    }

    /// Emit the excluded intervals as punt entries. Returns whether all of
    /// them fit within the limit.
    fn materialize_exclusions(&mut self) -> bool {
        if self.exclusions_materialized {
            return true;
        }
        let mut exclusions = std::mem::take(&mut self.exclusions);
        exclusions.sort_unstable();
        let mut complete = true;
        for (start, end) in exclusions {
            if self.rules.len() >= self.limit() {
                complete = false;
                self.exclusions.push((start, end));
                continue;
            }
            // Recomputing the decomposition of a previously recorded interval
            // yields the exact same prefixes; the decided map is unchanged.
            if self
                .push_range(start, end, FastPathAction::Punt, EXCLUDED_RULE_ID)
                .is_err()
            {
                complete = false;
            }
        }
        self.exclusions_materialized = true;
        complete
    }
}

/// Decompose `[start, end]` into disjoint CIDR prefixes of one family.
fn range_prefixes(
    family: FastPathFamily,
    start: u128,
    end: u128,
) -> Vec<(FastPathPrefix, u128, u128)> {
    let mut prefixes = Vec::new();
    let mut cursor = start;
    while cursor <= end {
        let Some((prefix_len, next)) = aligned_block(family, cursor, end) else {
            break;
        };
        let prefix = match family {
            FastPathFamily::V4 => u32::try_from(cursor)
                .ok()
                .and_then(|address| FastPathPrefix::v4(address.to_be_bytes(), prefix_len)),
            FastPathFamily::V6 => FastPathPrefix::v6(cursor.to_be_bytes(), prefix_len),
        };
        let Some(prefix) = prefix else {
            break;
        };
        let block_end = match next {
            Some(next) => next - 1,
            None => u128::MAX,
        };
        prefixes.push((prefix, cursor, block_end));
        cursor = match next {
            Some(next) => next,
            None => break,
        };
    }
    prefixes
}

/// Largest aligned block at `cursor` that does not pass `end`.
///
/// A `None` next cursor means the block consumes the whole remaining address
/// space, which only happens for the IPv6 `/0`.
fn aligned_block(family: FastPathFamily, cursor: u128, end: u128) -> Option<(u8, Option<u128>)> {
    let bits = u32::from(family.bits());
    if cursor == 0 && bits == 128 && end == u128::MAX {
        return Some((0, None));
    }
    // The full IPv6 space was handled above, so this length cannot overflow.
    let length = end - cursor + 1;
    let by_length = 1u128 << (127 - length.leading_zeros());
    let size = if cursor == 0 {
        by_length
    } else {
        by_length.min(cursor & cursor.wrapping_neg())
    };
    let prefix_len = u8::try_from(bits - size.trailing_zeros()).ok()?;
    Some((prefix_len, cursor.checked_add(size)))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use xudao_common::MAX_RULES_DEFAULT;

    use super::*;
    use crate::{Engine, Flow, IpMatcher, Network};

    fn parse(rules: &[&str]) -> Vec<Rule> {
        rules
            .iter()
            .map(|rule| Rule::parse_mihomo(rule).expect("valid rule"))
            .collect()
    }

    fn compile(rules: &[Rule], max_rules: u32) -> FastPathCompileOutcome {
        compile_fast_path(rules, max_rules).expect("representable plan")
    }

    fn compile_with(
        rules: &[Rule],
        max_rules: u32,
        excluded: &[FastPathPrefix],
    ) -> FastPathCompileOutcome {
        compile_fast_path_with_exclusions(rules, max_rules, |_, _| false, None, excluded)
            .expect("representable plan")
    }

    fn prefix_v4(bytes: [u8; 4], prefix_len: u8) -> FastPathPrefix {
        FastPathPrefix::v4(bytes, prefix_len).expect("valid IPv4 prefix")
    }

    fn prefix_v6(bytes: [u8; 16], prefix_len: u8) -> FastPathPrefix {
        FastPathPrefix::v6(bytes, prefix_len).expect("valid IPv6 prefix")
    }

    fn v4_default() -> FastPathPrefix {
        prefix_v4([0; 4], 0)
    }

    fn v6_default() -> FastPathPrefix {
        prefix_v6([0; 16], 0)
    }

    #[test]
    fn extracts_direct_and_punt_actions() {
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "IP-CIDR,192.168.0.0/16,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 2);
        assert_eq!(plan.v6_len(), 0);
        assert_eq!(
            plan.v4_rules(),
            &[
                FastPathRule {
                    prefix: prefix_v4([10, 0, 0, 0], 8),
                    action: FastPathAction::Direct,
                    rule_id: 0,
                },
                FastPathRule {
                    prefix: prefix_v4([192, 168, 0, 0], 16),
                    action: FastPathAction::Punt,
                    rule_id: 1,
                },
            ]
        );
    }

    #[test]
    fn direct_target_comparison_is_case_insensitive() {
        let rules = parse(&["IP-CIDR,10.0.0.0/8,Direct"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Direct);
    }

    #[test]
    fn no_resolve_is_irrelevant_for_the_leading_cidr_run() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,proxy",
            "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert_eq!(outcome.plan().v4_len(), 2);
        assert_eq!(outcome.plan().v6_len(), 1);
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Direct);
        assert_eq!(outcome.plan().v4_rules()[1].action, FastPathAction::Punt);
        assert_eq!(outcome.plan().v6_rules()[0].action, FastPathAction::Direct);
    }

    #[test]
    fn terminal_match_direct_adds_defaults() {
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,DIRECT"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 2);
        assert_eq!(
            plan.v4_rules()[1],
            FastPathRule {
                prefix: v4_default(),
                action: FastPathAction::Direct,
                rule_id: 1,
            }
        );
        assert_eq!(plan.v6_len(), 1);
        assert_eq!(
            plan.v6_rules()[0],
            FastPathRule {
                prefix: v6_default(),
                action: FastPathAction::Direct,
                rule_id: 1,
            }
        );
    }

    #[test]
    fn terminal_match_other_adds_no_default() {
        let rules = parse(&["IP-CIDR,10.0.0.0/8,proxy", "MATCH,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(!outcome.should_attach());

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 1);
        assert_eq!(plan.v4_rules()[0].action, FastPathAction::Punt);
        assert!(plan.v6_rules().is_empty());
    }

    #[test]
    fn terminal_match_ignores_later_rules() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "MATCH,DIRECT",
            "IP-CIDR,192.168.0.0/16,proxy",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 2);
        assert_eq!(
            plan.v4_rules()[1],
            FastPathRule {
                prefix: v4_default(),
                action: FastPathAction::Direct,
                rule_id: 1,
            }
        );
        assert!(
            plan.v4_rules()
                .iter()
                .all(|rule| rule.prefix != prefix_v4([192, 168, 0, 0], 16)),
            "rules after the terminal MATCH must be ignored"
        );
    }

    #[test]
    fn terminal_match_direct_does_not_overwrite_an_existing_slash_zero() {
        let rules = parse(&[
            "IP-CIDR,0.0.0.0/0,DIRECT",
            "IP-CIDR,::/0,proxy",
            "MATCH,DIRECT",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 1);
        assert_eq!(
            plan.v4_rules()[0],
            FastPathRule {
                prefix: v4_default(),
                action: FastPathAction::Direct,
                rule_id: 0,
            }
        );
        assert_eq!(plan.v6_len(), 1);
        assert_eq!(
            plan.v6_rules()[0],
            FastPathRule {
                prefix: v6_default(),
                action: FastPathAction::Punt,
                rule_id: 1,
            }
        );

        let rules = parse(&["IP-CIDR,0.0.0.0/0,proxy", "MATCH,DIRECT"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 1);
        assert_eq!(plan.v4_rules()[0].action, FastPathAction::Punt);
        assert_eq!(plan.v4_rules()[0].rule_id, 0);
        assert_eq!(plan.v6_len(), 1);
        assert_eq!(plan.v6_rules()[0].action, FastPathAction::Direct);
        assert_eq!(plan.v6_rules()[0].rule_id, 1);
        assert!(outcome.should_attach());
    }

    #[test]
    fn shadowed_narrower_rules_are_skipped_instead_of_stopping() {
        // The narrower rule is unreachable: the earlier /8 matches first.
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,10.1.0.0/16,proxy",
            "MATCH,proxy",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());
        assert_eq!(outcome.plan().v4_len(), 1);
        assert_eq!(
            outcome.plan().v4_rules()[0].prefix,
            prefix_v4([10, 0, 0, 0], 8)
        );
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Direct);

        // Equal prefixes: the first match is DIRECT and the duplicate is dead.
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "IP-CIDR,10.0.0.0/8,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert_eq!(outcome.plan().v4_len(), 1);
        assert_eq!(outcome.plan().v4_rules()[0].rule_id, 0);
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Direct);
    }

    #[test]
    fn broader_later_rules_are_split_into_disjoint_pieces() {
        // The earlier /16 stays DIRECT; the later /8 is compiled only on the
        // addresses where it is the userspace first match.
        let rules = parse(&[
            "IP-CIDR,10.1.0.0/16,DIRECT",
            "IP-CIDR,10.0.0.0/8,proxy",
            "MATCH,proxy",
        ]);
        let engine = Engine::new(rules.clone());
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        let plan = outcome.plan();
        assert_eq!(plan.v4_rules()[0].prefix, prefix_v4([10, 1, 0, 0], 16));
        assert_eq!(plan.v4_rules()[0].action, FastPathAction::Direct);
        assert!(plan.v4_len() > 2);
        assert_eq!(
            plan.v4_rules()[..plan.v4_len() - 1]
                .iter()
                .filter(|rule| prefix_v4([10, 0, 0, 0], 8).contains(&rule.prefix))
                .count(),
            plan.v4_len() - 1,
            "every later piece stays inside the broader rule"
        );
        for address in [
            "10.1.0.0",
            "10.1.255.255",
            "10.0.0.1",
            "10.2.3.4",
            "10.255.255.255",
            "11.0.0.1",
            "2001:db8::1",
        ] {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(
                plan_action(plan, address),
                userspace_action(&engine, address),
                "plan and userspace disagree for {address}"
            );
        }
        assert_plan_is_disjoint(plan);
    }

    #[test]
    fn a_leading_slash_zero_shadows_every_later_same_family_rule() {
        let rules = parse(&["IP-CIDR,0.0.0.0/0,DIRECT", "IP-CIDR,10.0.0.0/8,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert_eq!(outcome.plan().v4_len(), 1);
        assert_eq!(outcome.plan().v4_rules()[0].prefix, v4_default());
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Direct);

        // A `/0` of one family does not shadow the other family.
        let rules = parse(&[
            "IP-CIDR6,::/0,DIRECT",
            "IP-CIDR,10.0.0.0/8,proxy",
            "MATCH,DIRECT",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert_eq!(outcome.plan().v6_len(), 1);
        assert_eq!(outcome.plan().v4_len(), 2);
        assert_eq!(outcome.plan().v4_rules()[0].action, FastPathAction::Punt);
        assert_eq!(outcome.plan().v4_rules()[1].action, FastPathAction::Direct);
        assert_eq!(outcome.plan().v6_rules()[0].prefix, v6_default());
    }

    #[test]
    fn unsupported_rule_stops_the_run_without_a_default() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "DOMAIN,example.com,proxy",
            "MATCH,DIRECT",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Unsupported {
                rule_id: 1,
                rule_kind: "Domain",
            })
        );
        assert_eq!(outcome.plan().v4_len(), 1);
        assert!(outcome.plan().v6_rules().is_empty());
        assert!(outcome.should_attach());

        let rules = parse(&["DST-PORT,443,proxy", "MATCH,DIRECT"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Unsupported {
                rule_id: 0,
                rule_kind: "DstPort",
            })
        );
        assert!(outcome.plan().is_empty());
        assert!(!outcome.should_attach());
    }

    #[test]
    fn punt_only_plans_are_not_attachable() {
        let outcome = compile(&[], MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.plan().is_empty());
        assert!(!outcome.should_attach());

        let rules = parse(&["IP-CIDR,10.0.0.0/8,proxy", "MATCH,REJECT"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(!outcome.should_attach());
        assert_eq!(outcome.plan().v4_len(), 1);
        assert!(
            outcome
                .plan()
                .v4_rules()
                .iter()
                .all(|rule| { rule.action == FastPathAction::Punt })
        );
    }

    #[test]
    fn v4_and_v6_interleaving_preserves_rule_ids() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR6,2001:db8::/32,proxy",
            "IP-CIDR,192.168.0.0/16,DIRECT",
            "IP-CIDR6,2001:db9::/32,proxy",
            "MATCH,DIRECT",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        let plan = outcome.plan();
        assert_eq!(plan.v4_len(), 3);
        assert_eq!(plan.v6_len(), 3);

        let v4_ids: Vec<u32> = plan.v4_rules().iter().map(|rule| rule.rule_id).collect();
        assert_eq!(v4_ids, vec![0, 2, 4]);
        let v6_ids: Vec<u32> = plan.v6_rules().iter().map(|rule| rule.rule_id).collect();
        assert_eq!(v6_ids, vec![1, 3, 4]);

        assert_eq!(
            &plan.v6_rules()[0].prefix.bytes()[..4],
            &[0x20, 0x01, 0x0d, 0xb8]
        );
        assert_eq!(
            &plan.v6_rules()[1].prefix.bytes()[..4],
            &[0x20, 0x01, 0x0d, 0xb9]
        );
        assert!(plan.v4_rules()[2].prefix.is_default());
        assert!(plan.v6_rules()[2].prefix.is_default());
        assert_eq!(plan.v4_rules()[2].rule_id, 4);
        assert_eq!(plan.v6_rules()[2].rule_id, 4);
    }

    #[test]
    fn plan_limits_are_enforced_per_family() {
        let v4_rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,172.16.0.0/12,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT",
        ]);
        assert_eq!(
            compile_fast_path(&v4_rules, 2),
            Err(FastPathPlanError::TooManyRules {
                family: FastPathFamily::V4,
                limit: 2,
            })
        );

        let v6_rules = parse(&[
            "IP-CIDR6,2001:db8::/32,DIRECT",
            "IP-CIDR6,2001:db9::/32,DIRECT",
            "IP-CIDR6,2001:dba::/32,DIRECT",
        ]);
        assert_eq!(
            compile_fast_path(&v6_rules, 2),
            Err(FastPathPlanError::TooManyRules {
                family: FastPathFamily::V6,
                limit: 2,
            })
        );

        let mixed = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR6,2001:db8::/32,DIRECT",
            "IP-CIDR,172.16.0.0/12,DIRECT",
            "IP-CIDR6,2001:db9::/32,DIRECT",
        ]);
        let outcome = compile(&mixed, 2);
        assert_eq!(outcome.plan().v4_len(), 2);
        assert_eq!(outcome.plan().v6_len(), 2);

        let with_default = parse(&["IP-CIDR,10.0.0.0/8,proxy", "MATCH,DIRECT"]);
        assert_eq!(
            compile_fast_path(&with_default, 1),
            Err(FastPathPlanError::TooManyRules {
                family: FastPathFamily::V4,
                limit: 1,
            })
        );

        assert_eq!(
            compile_fast_path(&v4_rules, 0),
            Err(FastPathPlanError::TooManyRules {
                family: FastPathFamily::V4,
                limit: 0,
            })
        );
    }

    #[test]
    fn hard_limit_is_not_exceeded() {
        assert_eq!(
            compile_fast_path(&[], MAX_RULES_HARD + 1),
            Err(FastPathPlanError::LimitAboveHard {
                limit: MAX_RULES_HARD + 1,
                hard: MAX_RULES_HARD,
            })
        );
        let outcome = compile_fast_path(&[], MAX_RULES_HARD).expect("empty plan");
        assert!(outcome.plan().is_empty());
        assert!(!outcome.should_attach());
    }

    #[test]
    fn compiled_plan_matches_userspace_first_match() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,192.168.0.0/16,proxy",
            "IP-CIDR,203.0.113.0/24,DIRECT",
            "IP-CIDR6,2001:db8::/32,DIRECT",
            "IP-CIDR6,2001:db9::/32,proxy",
            "MATCH,DIRECT",
        ]);
        let engine = Engine::new(rules.clone());
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        let addresses = [
            "10.0.0.0",
            "10.255.255.255",
            "11.0.0.0",
            "192.168.0.1",
            "192.169.0.1",
            "203.0.113.0",
            "203.0.113.255",
            "203.0.114.1",
            "198.51.100.1",
            "255.255.255.255",
            "2001:db8::",
            "2001:db8:ffff::1",
            "2001:db9::1",
            "2001:dba::1",
            "::1",
            "ffff::",
        ];
        for address in addresses {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(
                plan_action(outcome.plan(), address),
                userspace_action(&engine, address),
                "plan and userspace disagree for {address}"
            );
        }
    }

    #[test]
    fn terminal_match_proxy_plan_matches_userspace_punt() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,192.168.0.0/16,proxy",
            "MATCH,proxy",
        ]);
        let engine = Engine::new(rules.clone());
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());

        for address in ["10.1.2.3", "192.168.1.1", "198.51.100.1", "2001:db8::1"] {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(
                plan_action(outcome.plan(), address),
                userspace_action(&engine, address),
                "plan and userspace disagree for {address}"
            );
        }
    }

    #[test]
    fn proxy_udp4_plan_respects_first_match_and_direct_default_exceptions() {
        let rules = parse(&[
            "IP-CIDR,198.51.100.0/24,fixed",
            "IP-CIDR,192.0.2.0/25,group",
            "IP-CIDR,192.0.2.128/25,REJECT",
            "IP-CIDR6,2001:db8::/32,fixed",
            "MATCH,DIRECT",
        ]);
        let engine = Engine::new(rules.clone());
        let outcome =
            compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, name| name == "fixed")
                .expect("representable plan");
        for (literal, expected, action) in [
            ("198.51.100.1", "fixed", FastPathAction::ProxyUdp4),
            ("192.0.2.1", "group", FastPathAction::Punt),
            ("192.0.2.129", "REJECT", FastPathAction::Punt),
            ("2001:db8::1", "fixed", FastPathAction::Punt),
            ("203.0.113.1", "DIRECT", FastPathAction::Direct),
        ] {
            let address = literal.parse().expect("test address");
            let mut candidate = flow(address);
            candidate.network = Network::Udp;
            assert_eq!(engine.route(&candidate), Some(expected));
            assert_eq!(plan_action(outcome.plan(), address), action);
        }
    }

    #[test]
    fn proxy_plan_stops_at_unsupported_predicates() {
        let rules = parse(&[
            "IP-CIDR,198.51.100.0/24,fixed",
            "DOMAIN,example.org,DIRECT",
            "IP-CIDR,203.0.113.0/24,fixed",
            "MATCH,fixed",
        ]);
        let outcome = compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, _| true)
            .expect("representable plan");
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Unsupported {
                rule_id: 1,
                rule_kind: "Domain",
            })
        );
        assert!(outcome.should_attach());
        assert_eq!(outcome.plan().v4_len(), 1);
        let rules = parse(&["IP-CIDR,0.0.0.0/0,fixed", "MATCH,fixed"]);
        let outcome = compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, _| true)
            .expect("representable plan");
        assert!(!outcome.should_attach());
    }

    #[test]
    fn later_broader_proxy_rule_is_split_without_stopping() {
        let rules = parse(&[
            "IP-CIDR,198.51.100.0/24,fixed",
            "IP-CIDR,198.51.0.0/16,GROUP",
            "IP-CIDR,203.0.113.0/24,fixed",
            "MATCH,fixed",
        ]);
        let engine = Engine::new(rules.clone());
        let outcome =
            compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, name| name == "fixed")
                .expect("representable plan");
        assert_eq!(outcome.stop(), None);
        let plan = outcome.plan();
        assert!(outcome.should_attach());
        assert_eq!(
            plan_action(plan, "198.51.100.1".parse().expect("address")),
            FastPathAction::ProxyUdp4
        );
        assert_eq!(
            plan_action(plan, "198.51.0.1".parse().expect("address")),
            FastPathAction::Punt
        );
        assert_eq!(
            plan_action(plan, "203.0.113.1".parse().expect("address")),
            FastPathAction::ProxyUdp4
        );
        for address in ["198.51.100.1", "198.51.0.1", "198.51.200.1", "203.0.113.1"] {
            let address: IpAddr = address.parse().expect("test address");
            let planned = plan_action(plan, address);
            if planned == FastPathAction::Punt {
                continue;
            }
            assert!(matches!(
                engine.route(&flow(address)),
                Some(target) if target.eq_ignore_ascii_case("fixed")
            ));
        }
        assert_plan_is_disjoint(plan);
    }

    #[test]
    fn transport_fallback_agrees_with_first_match_for_every_kernel_decision() {
        for predicate in [
            "DST-PORT,9000,dIrEcT",
            "NETWORK,tcp,DIRECT",
            "NETWORK,udp,DIRECT",
        ] {
            let rules = parse(&[
                "IP-CIDR,198.51.100.0/25,fixed",
                "IP-CIDR,198.51.100.128/25,REJECT",
                "IP-CIDR,192.0.2.0/24,DIRECT",
                "IP-CIDR6,2001:db8::/32,DIRECT",
                predicate,
                "IP-CIDR,203.0.113.0/24,later",
                "MATCH,REJECT",
            ]);
            let engine = Engine::new(rules.clone());
            let outcome = compile_fast_path_with_endpoints(
                &rules,
                4,
                |_, name| name == "fixed",
                Some(&BTreeSet::new()),
            )
            .expect("valid plan");
            let plan = outcome.plan();
            if predicate == "NETWORK,udp,DIRECT" {
                assert_eq!(plan.v4_len(), 3);
                assert_eq!(
                    outcome.stop(),
                    Some(FastPathStopReason::Unsupported {
                        rule_id: 4,
                        rule_kind: "Network",
                    })
                );
            } else {
                assert_eq!(plan.v4_len(), 4);
                assert_eq!(plan.v4_rules()[3].rule_id, 4);
            }
            assert_eq!(plan.v6_len(), 1);
            for (address, expectations) in [
                ("198.51.100.1", [false, false, true, true]),
                ("198.51.100.129", [false; 4]),
                ("192.0.2.1", [true; 4]),
                ("2001:db8::1", [true; 4]),
                ("2001:db9::1", [false; 4]),
                (
                    "203.0.113.1",
                    match predicate {
                        "NETWORK,tcp,DIRECT" => [true, true, false, false],
                        "NETWORK,udp,DIRECT" => [false; 4],
                        _ => [true, false, false, false],
                    },
                ),
            ] {
                let address = address.parse().expect("test address");
                let combinations = [
                    (Network::Tcp, 9000),
                    (Network::Tcp, 9001),
                    (Network::Udp, 9000),
                    (Network::Udp, 9001),
                ];
                for ((network, dst_port), accelerates) in combinations.into_iter().zip(expectations)
                {
                    let mut candidate = flow(address);
                    candidate.network = network;
                    candidate.dst_port = dst_port;
                    let predicted = match plan_action(plan, address) {
                        FastPathAction::Direct => Some(DIRECT_TARGET),
                        FastPathAction::DirectTcp4(FastPathTcp::DstPort(port))
                            if network == Network::Tcp && port == dst_port =>
                        {
                            Some(DIRECT_TARGET)
                        }
                        FastPathAction::DirectTcp4(FastPathTcp::AnyPort)
                            if network == Network::Tcp =>
                        {
                            Some(DIRECT_TARGET)
                        }
                        FastPathAction::ProxyUdp4 if network == Network::Udp => Some("fixed"),
                        _ => None,
                    };
                    assert_eq!(
                        predicted.is_some(),
                        accelerates,
                        "{predicate} {candidate:?}"
                    );
                    let actual = engine.route(&candidate).expect("userspace first match");
                    if let Some(target) = predicted {
                        assert!(actual.eq_ignore_ascii_case(target));
                    }
                    if address == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)) {
                        let direct = match predicate {
                            "NETWORK,tcp,DIRECT" => network == Network::Tcp,
                            "NETWORK,udp,DIRECT" => network == Network::Udp,
                            _ => dst_port == 9000,
                        };
                        assert!(actual.eq_ignore_ascii_case(if direct {
                            "DIRECT"
                        } else {
                            "later"
                        }));
                    }
                }
            }
        }
    }

    #[test]
    fn tcp_fallback_obeys_barriers_defaults_and_the_ipv4_limit() {
        let endpoints = BTreeSet::new();
        let compile_proven = |rules: &[Rule], limit| {
            compile_fast_path_with_endpoints(rules, limit, |_, _| false, Some(&endpoints))
        };
        for barrier in [
            "DOMAIN,example.org,REJECT",
            "NETWORK,tcp,REJECT",
            "NETWORK,udp,DIRECT",
            "DST-PORT,9000,proxy",
            "DST-PORT,53,DIRECT",
        ] {
            let outcome = compile_proven(
                &parse(&[
                    "IP-CIDR,192.0.2.0/24,DIRECT",
                    barrier,
                    "NETWORK,tcp,DIRECT",
                    "MATCH,DIRECT",
                ]),
                1,
            )
            .expect("valid plan");
            assert!(outcome.stop().is_some(), "{barrier}");
            assert!(outcome.plan().tcp_direct().is_none());
            assert_eq!(outcome.plan().v4_len(), 1);
            assert_eq!(outcome.plan().v6_len(), 0);
        }
        // A narrower later rule is dead in userspace first-match order, so it
        // no longer blocks the terminal fallback.
        let nested = compile_proven(
            &parse(&[
                "IP-CIDR,192.0.2.0/24,DIRECT",
                "IP-CIDR,192.0.2.128/25,REJECT",
                "NETWORK,tcp,DIRECT",
                "MATCH,DIRECT",
            ]),
            2,
        )
        .expect("valid plan");
        assert_eq!(nested.stop(), None);
        assert_eq!(nested.plan().v4_len(), 2);
        assert_eq!(nested.plan().tcp_direct(), Some(FastPathTcp::AnyPort));
        for (target, action) in [
            ("DIRECT", FastPathAction::Direct),
            ("REJECT", FastPathAction::Punt),
        ] {
            let default = format!("IP-CIDR,0.0.0.0/0,{target}");
            let rules = parse(&[&default, "NETWORK,tcp,DIRECT"]);
            let plan = compile_proven(&rules, 1).expect("valid plan").into_plan();
            assert_eq!(plan.v4_rules()[0].action, action);
            assert_eq!(plan.v4_len(), 1);
            assert_eq!(plan.v6_len(), 0);
        }
        let rules = parse(&["IP-CIDR,192.0.2.0/24,REJECT", "NETWORK,tcp,DIRECT"]);
        assert_eq!(
            compile_proven(&rules, 1),
            Err(FastPathPlanError::TooManyRules {
                family: FastPathFamily::V4,
                limit: 1,
            })
        );
        let plan = compile_proven(&rules, 2).expect("valid plan").into_plan();
        assert!(plan.should_attach());
        assert_eq!(plan.tcp_direct(), Some(FastPathTcp::AnyPort));
        assert_eq!(plan.tcp_excluded_v4(), Some([].as_slice()));
    }

    #[test]
    fn legacy_compiler_entry_points_stop_at_tcp_rules_without_endpoint_proof() {
        for predicate in ["DST-PORT,9000,DIRECT", "NETWORK,tcp,DIRECT"] {
            let rules = parse(&["IP-CIDR,192.0.2.0/24,DIRECT", predicate, "MATCH,DIRECT"]);
            for outcome in [
                compile_fast_path(&rules, 1),
                compile_fast_path_with_proxy_udp4(&rules, 1, |_, _| true),
                compile_fast_path_with_endpoints(&rules, 1, |_, _| true, None),
            ] {
                let outcome = outcome.expect("no TCP entry to count");
                assert!(outcome.stop().is_some());
                assert!(outcome.should_attach());
                assert_eq!(outcome.plan().v4_len(), 1);
                assert!(outcome.plan().v6_rules().is_empty());
                assert_eq!(outcome.plan().tcp_direct(), None);
                assert_eq!(outcome.plan().tcp_excluded_v4(), None);
            }
        }
    }

    #[test]
    fn excluded_destinations_are_never_direct_even_under_a_slash_zero() {
        let fake_v4 = prefix_v4([198, 18, 0, 0], 15);
        let fake_v6 = prefix_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        );
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,DIRECT"]);
        let outcome = compile_with(&rules, MAX_RULES_DEFAULT, &[fake_v4, fake_v6]);
        assert_eq!(outcome.stop(), None);
        let plan = outcome.plan();
        assert!(plan.should_attach());

        for rule in plan
            .v4_rules()
            .iter()
            .chain(plan.v6_rules())
            .filter(|rule| rule.action.is_direct() && !rule.prefix.is_default())
        {
            assert!(
                !rule.prefix.overlaps(&fake_v4) && !rule.prefix.overlaps(&fake_v6),
                "non-default direct entry {} overlaps an exclusion",
                rule.prefix.prefix_len()
            );
        }
        for (address, exclusion) in [
            ("198.18.0.1", fake_v4),
            ("198.19.255.255", fake_v4),
            ("2001:db8::1", fake_v6),
        ] {
            let address: IpAddr = address.parse().expect("test address");
            let host = host_prefix(address);
            assert!(
                plan.v4_rules()
                    .iter()
                    .chain(plan.v6_rules())
                    .any(|rule| rule.action == FastPathAction::Punt
                        && rule.prefix.contains(&host)
                        && rule.prefix.prefix_len() >= exclusion.prefix_len()),
                "no punt entry shadows the exclusion for {address}"
            );
        }
        for address in [
            "198.18.0.1",
            "198.19.255.255",
            "2001:db8::1",
            "10.1.2.3",
            "2001:db9::1",
            "203.0.113.1",
        ] {
            let address: IpAddr = address.parse().expect("test address");
            let expected = if address.to_string().starts_with("198.18.")
                || address.to_string().starts_with("198.19.")
                || address.to_string().starts_with("2001:db8:")
            {
                FastPathAction::Punt
            } else {
                FastPathAction::Direct
            };
            assert_eq!(plan_action(plan, address), expected, "{address}");
        }
        assert_plan_is_disjoint(plan);
    }

    #[test]
    fn excluded_ranges_punt_without_a_terminal_default() {
        let fake = prefix_v4([198, 18, 0, 0], 15);
        let rules = parse(&["IP-CIDR,0.0.0.0/0,DIRECT"]);
        let outcome = compile_with(&rules, MAX_RULES_DEFAULT, &[fake]);
        assert_eq!(outcome.stop(), None);
        let plan = outcome.plan();
        assert!(plan.should_attach());
        assert_eq!(
            plan_action(plan, "198.18.1.1".parse().expect("excluded")),
            FastPathAction::Punt
        );
        assert_eq!(
            plan_action(plan, "198.20.0.1".parse().expect("allowed")),
            FastPathAction::Direct
        );
        assert!(
            plan.v4_rules().iter().all(|rule| !rule.prefix.is_default()),
            "the /0 must be split around the exclusion"
        );
        assert_plan_is_disjoint(plan);
    }

    #[test]
    fn conditional_tcp_default_stays_behind_exclusion_punts() {
        let fake = prefix_v4([198, 18, 0, 0], 15);
        let endpoints = BTreeSet::new();
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "DST-PORT,9000,DIRECT"]);
        let outcome = compile_fast_path_with_exclusions(
            &rules,
            MAX_RULES_DEFAULT,
            |_, _| false,
            Some(&endpoints),
            &[fake],
        )
        .expect("representable plan");
        let plan = outcome.plan();
        assert_eq!(plan.tcp_direct(), Some(FastPathTcp::DstPort(9000)));
        assert_eq!(
            plan_action(plan, "198.18.1.1".parse().expect("excluded")),
            FastPathAction::Punt,
            "the conditional default must not cover the excluded pool"
        );
        assert_eq!(
            plan_action(plan, "203.0.113.1".parse().expect("allowed")),
            FastPathAction::DirectTcp4(FastPathTcp::DstPort(9000))
        );
        for rule in &plan.v4_rules()[..plan.v4_len() - 1] {
            if rule.action.is_direct() {
                continue;
            }
            assert!(
                !rule.prefix.overlaps(&fake) || rule.prefix.prefix_len() >= fake.prefix_len(),
                "the pool is covered by a punt entry"
            );
        }
        assert_plan_is_disjoint(plan);
    }

    #[test]
    fn ip_rule_sets_and_geoip_prefixes_preserve_first_match() {
        let mut matcher = IpMatcher::new();
        matcher.push("10.0.0.0/8".parse().expect("prefix"));
        matcher.push("10.1.0.0/16".parse().expect("nested prefix"));
        matcher.push("192.168.0.0/16".parse().expect("prefix"));
        let rules = vec![
            Rule::RuleSet {
                name: "direct-nets".into(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new(matcher)),
                target: DIRECT_TARGET.into(),
            },
            Rule::Match {
                target: "proxy".into(),
            },
        ];
        let engine = Engine::new(rules.clone());
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        assert!(outcome.should_attach());
        for address in [
            "10.0.0.1",
            "10.1.2.3",
            "10.200.0.1",
            "192.168.1.1",
            "192.169.1.1",
            "203.0.113.1",
        ] {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(
                plan_action(outcome.plan(), address),
                userspace_action(&engine, address),
                "plan and userspace disagree for {address}"
            );
        }

        let mut geo = IpMatcher::new();
        geo.push("203.0.113.0/24".parse().expect("prefix"));
        geo.push("2001:db9::/32".parse().expect("prefix"));
        let rules = vec![
            Rule::GeoIpSet {
                code: "TEST".into(),
                matcher: Arc::new(geo),
                no_resolve: true,
                target: DIRECT_TARGET.into(),
            },
            Rule::Match {
                target: DIRECT_TARGET.into(),
            },
        ];
        let engine = Engine::new(rules.clone());
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(outcome.stop(), None);
        for address in ["203.0.113.1", "2001:db9::1", "2001:dba::1", "198.51.100.1"] {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(
                plan_action(outcome.plan(), address),
                userspace_action(&engine, address),
                "plan and userspace disagree for {address}"
            );
        }
    }

    #[test]
    fn bulk_rule_capacity_stops_before_rejecting_the_plan() {
        let mut matcher = IpMatcher::new();
        for index in 0..8u32 {
            matcher.push(
                format!("10.{index}.0.0/16")
                    .parse()
                    .expect("generated prefix"),
            );
        }
        let rules = vec![
            Rule::RuleSet {
                name: "direct-nets".into(),
                behavior: RuleSetBehavior::IpCidr,
                matcher: RuleSetMatcher::Ip(Arc::new(matcher)),
                target: DIRECT_TARGET.into(),
            },
            Rule::Match {
                target: DIRECT_TARGET.into(),
            },
        ];
        let outcome = compile(&rules, 4);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Capacity {
                rule_id: 0,
                rule_kind: "RuleSet",
            })
        );
        assert!(outcome.should_attach());
        assert!(outcome.plan().v4_len() <= 4);
        assert!(outcome.plan().v6_rules().is_empty());
        for (address, expected) in [
            ("10.0.1.1", FastPathAction::Direct),
            ("10.6.1.1", FastPathAction::Punt),
        ] {
            let address: IpAddr = address.parse().expect("test address");
            assert_eq!(plan_action(outcome.plan(), address), expected);
        }
    }

    #[test]
    fn generated_rule_sets_keep_kernel_and_userspace_first_match_equal() {
        // Deterministic differential check over generated nested/disjoint
        // prefixes and targets: every actionable kernel decision must equal the
        // userspace first match, and explicit entries stay disjoint.
        let mut seed = 0x5eed_u32;
        for round in 0..48 {
            let mut rules = Vec::new();
            for _ in 0..12 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let prefix_len = 8 + (seed % 17) as u8;
                let base = match seed % 4 {
                    0 => [10, 0, 0, 0],
                    1 => [192, 168, 0, 0],
                    2 => [203, 0, 113, 0],
                    _ => [198, 18, 0, 0],
                };
                let target = match seed % 3 {
                    0 => DIRECT_TARGET,
                    1 => "proxy",
                    _ => "fixed",
                };
                rules.push(format!(
                    "IP-CIDR,{}/{prefix_len},{target}",
                    Ipv4Addr::from(base)
                ));
            }
            rules.push("MATCH,DIRECT".into());
            let parsed = parse(&rules.iter().map(String::as_str).collect::<Vec<_>>());
            let engine = Engine::new(parsed.clone());
            let outcome =
                compile_fast_path_with_proxy_udp4(&parsed, MAX_RULES_DEFAULT, |_, name| {
                    name == "fixed"
                })
                .expect("representable plan");
            assert_eq!(outcome.stop(), None, "round {round}");
            assert_plan_is_disjoint(outcome.plan());
            for candidate in 0..96u32 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let address = IpAddr::V4(Ipv4Addr::from((seed & 0xffff_ff00) | (candidate & 0xff)));
                let planned = plan_action(outcome.plan(), address);
                let target = engine.route(&flow(address));
                match planned {
                    FastPathAction::Punt => {}
                    FastPathAction::Direct | FastPathAction::DirectTcp4(_) => assert!(
                        target.is_some_and(|target| target.eq_ignore_ascii_case(DIRECT_TARGET)),
                        "round {round}: kernel DIRECT disagrees with userspace {target:?} for {address}"
                    ),
                    FastPathAction::ProxyUdp4 => assert!(
                        target.is_some_and(|target| target.eq_ignore_ascii_case("fixed")),
                        "round {round}: kernel PROXY_UDP4 disagrees with userspace {target:?} for {address}"
                    ),
                }
            }
        }
    }

    fn assert_plan_is_disjoint(plan: &FastPathPlan) {
        for rules in [plan.v4_rules(), plan.v6_rules()] {
            let defaults = rules.iter().filter(|rule| rule.prefix.is_default()).count();
            assert!(
                defaults <= 1,
                "at most one synthesized /0 per family, found {defaults}"
            );
            let mut prefixes: Vec<&FastPathPrefix> = rules
                .iter()
                .filter(|rule| !rule.prefix.is_default())
                .map(|rule| &rule.prefix)
                .collect();
            prefixes.sort_unstable_by_key(|prefix| {
                (u128::from_be_bytes(padded(prefix)), prefix.prefix_len())
            });
            for pair in prefixes.windows(2) {
                assert!(
                    !pair[0].overlaps(pair[1]),
                    "explicit entries must not overlap: {} and {}",
                    pair[0].prefix_len(),
                    pair[1].prefix_len()
                );
            }
        }
    }

    fn padded(prefix: &FastPathPrefix) -> [u8; 16] {
        let mut raw = [0u8; 16];
        let bytes = prefix.bytes();
        raw[16 - bytes.len()..].copy_from_slice(bytes);
        raw
    }

    fn host_prefix(address: IpAddr) -> FastPathPrefix {
        match address {
            IpAddr::V4(address) => FastPathPrefix::v4(address.octets(), 32),
            IpAddr::V6(address) => FastPathPrefix::v6(address.octets(), 128),
        }
        .expect("valid host prefix")
    }

    fn plan_action(plan: &FastPathPlan, address: IpAddr) -> FastPathAction {
        let rules = match address {
            IpAddr::V4(_) => plan.v4_rules(),
            IpAddr::V6(_) => plan.v6_rules(),
        };
        let host = host_prefix(address);
        let mut best: Option<&FastPathRule> = None;
        for rule in rules {
            if rule.prefix.contains(&host)
                && best.is_none_or(|current| rule.prefix.prefix_len() > current.prefix.prefix_len())
            {
                best = Some(rule);
            }
        }
        best.map_or(FastPathAction::Punt, |rule| rule.action)
    }

    fn userspace_action(engine: &Engine, address: IpAddr) -> FastPathAction {
        match engine.route(&flow(address)) {
            Some(target) if target.eq_ignore_ascii_case(DIRECT_TARGET) => FastPathAction::Direct,
            Some(_) | None => FastPathAction::Punt,
        }
    }

    fn flow(dst_ip: IpAddr) -> Flow<'static> {
        Flow {
            domain: None,
            dst_ip: Some(dst_ip),
            dst_port: 443,
            src_ip: None,
            src_port: 0,
            inbound: None,
            inbound_port: 0,
            network: Network::Tcp,
            process_name: None,
            process_path: None,
            uid: None,
        }
    }
}
