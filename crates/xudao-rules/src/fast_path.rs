//! Pure compiler for the first eBPF fast-path rule subset.
//!
//! The compiler implements section 4 of
//! `docs/adr/0010-ebpf-fast-path.md` and ADR 0027. It extracts a leading run
//! of non-overlapping `IP-CIDR` rules and optionally applies a terminal DIRECT
//! fallback from `MATCH`, or a guarded TCP fallback from `DST-PORT` or
//! `NETWORK,tcp` when the caller supplies endpoint proof.
//!
//! Compilation never validates or mutates the userspace rule set. A stop is a
//! fast-path limitation, not a configuration error: callers keep the partial
//! plan when it contains an actionable entry and continue to use TPROXY/TUN
//! otherwise. Only unrepresentable plans (the configured rule limit is
//! exceeded, or `max_rules` is above [`MAX_RULES_HARD`]) return an error, and
//! those errors are also fast-path-only.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use thiserror::Error;
use xudao_common::{
    FastPathAction, FastPathFamily, FastPathPlan, FastPathPrefix, FastPathRule, FastPathTcp,
    MAX_RULES_HARD,
};

use crate::{Network, Rule};

/// The built-in target that the kernel may apply directly.
const DIRECT_TARGET: &str = "DIRECT";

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
    /// An `IP-CIDR` rule overlaps a prefix compiled earlier in the same
    /// family. The overlapping rule and every later rule are ignored.
    Overlap {
        /// Zero-based index of the overlapping rule.
        rule_id: u32,
        /// The overlapping prefix that was not compiled.
        prefix: FastPathPrefix,
        /// Zero-based index of the earlier rule whose prefix overlaps.
        conflicting_rule_id: u32,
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
/// 1. Walk `rules` in order and collect `IP-CIDR` entries. `no-resolve` is
///    irrelevant here and accepted either way.
/// 2. Stop at the first non-`IP-CIDR` rule. A terminal `MATCH,DIRECT` adds a
///    `/0` DIRECT default for each family that does not already have a `/0`
///    entry; any other `MATCH` adds no default. Other rules stop the run
///    with no default. Later rules are ignored.
/// 3. Stop before an `IP-CIDR` rule that overlaps an earlier prefix of the
///    same family. Earlier entries remain.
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
    compile_fast_path_with_proxy_udp4(rules, max_rules, |_, _| false)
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
    compile_fast_path_with_endpoints(rules, max_rules, proxy_udp4, None)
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
    if max_rules > MAX_RULES_HARD {
        return Err(FastPathPlanError::LimitAboveHard {
            limit: max_rules,
            hard: MAX_RULES_HARD,
        });
    }

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    // Disjoint interval maps per family. Entries compiled so far never
    // overlap, so a predecessor/successor lookup detects any new overlap.
    let mut v4_ranges: BTreeMap<u128, (u128, u32)> = BTreeMap::new();
    let mut v6_ranges: BTreeMap<u128, (u128, u32)> = BTreeMap::new();

    for (index, rule) in rules.iter().enumerate() {
        let rule_id = rule_id_for_index(index);
        match rule {
            Rule::IpCidr { value, target, .. } => {
                let prefix = prefix_from_net(value, rule_id)?;
                let (start, end) = prefix_range(&prefix);

                let existing_ranges = match prefix.family() {
                    FastPathFamily::V4 => &v4_ranges,
                    FastPathFamily::V6 => &v6_ranges,
                };
                if let Some(conflicting_rule_id) = find_overlap(existing_ranges, start, end) {
                    return Ok(FastPathCompileOutcome::new(
                        FastPathPlan::new(v4, v6),
                        Some(FastPathStopReason::Overlap {
                            rule_id,
                            prefix,
                            conflicting_rule_id,
                        }),
                    ));
                }

                let family_rules = match prefix.family() {
                    FastPathFamily::V4 => &mut v4,
                    FastPathFamily::V6 => &mut v6,
                };
                check_rule_limit(family_rules.len(), prefix.family(), max_rules)?;

                let action = if target.eq_ignore_ascii_case(DIRECT_TARGET) {
                    FastPathAction::Direct
                } else if let ipnet::IpNet::V4(network) = value
                    && !prefix.is_default()
                    && !target.eq_ignore_ascii_case("REJECT")
                    && proxy_udp4(network, target)
                {
                    FastPathAction::ProxyUdp4
                } else {
                    FastPathAction::Punt
                };
                family_rules.push(FastPathRule {
                    prefix,
                    action,
                    rule_id,
                });

                let family_ranges = match prefix.family() {
                    FastPathFamily::V4 => &mut v4_ranges,
                    FastPathFamily::V6 => &mut v6_ranges,
                };
                family_ranges.insert(start, (end, rule_id));
            }
            Rule::Match { target } => {
                if target.eq_ignore_ascii_case(DIRECT_TARGET) {
                    push_default(
                        &mut v4,
                        FastPathFamily::V4,
                        rule_id,
                        max_rules,
                        FastPathAction::Direct,
                    )?;
                    push_default(
                        &mut v6,
                        FastPathFamily::V6,
                        rule_id,
                        max_rules,
                        FastPathAction::Direct,
                    )?;
                }
                return Ok(FastPathCompileOutcome::new(FastPathPlan::new(v4, v6), None));
            }
            _ => {
                if let Some(condition) = tcp_condition(rule)
                    && let Some(endpoints) = tcp_endpoints
                    && endpoints.len() <= MAX_RULES_HARD as usize
                {
                    let action = FastPathAction::DirectTcp4(condition);
                    push_default(&mut v4, FastPathFamily::V4, rule_id, max_rules, action)?;
                    let mut plan = FastPathPlan::new(v4, v6);
                    if plan.tcp_direct().is_some() {
                        plan = plan.with_tcp_excluded_v4(endpoints.iter().copied().collect());
                    }
                    return Ok(FastPathCompileOutcome::new(plan, None));
                }
                return Ok(FastPathCompileOutcome::new(
                    FastPathPlan::new(v4, v6),
                    Some(FastPathStopReason::Unsupported {
                        rule_id,
                        rule_kind: rule.kind(),
                    }),
                ));
            }
        }
    }

    Ok(FastPathCompileOutcome::new(FastPathPlan::new(v4, v6), None))
}

fn tcp_condition(rule: &Rule) -> Option<FastPathTcp> {
    if !rule.target().eq_ignore_ascii_case(DIRECT_TARGET) {
        return None;
    }
    match rule {
        Rule::DstPort { value, .. } => value
            .single()
            .filter(|port| !matches!(port, 0 | 53))
            .map(FastPathTcp::DstPort),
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

fn find_overlap(ranges: &BTreeMap<u128, (u128, u32)>, start: u128, end: u128) -> Option<u32> {
    if let Some((_, &(other_end, other_rule_id))) = ranges.range(..=start).next_back()
        && other_end >= start
    {
        return Some(other_rule_id);
    }
    if let Some((&other_start, &(_, other_rule_id))) = ranges.range(start..).next()
        && other_start <= end
    {
        return Some(other_rule_id);
    }
    None
}

fn check_rule_limit(
    len: usize,
    family: FastPathFamily,
    max_rules: u32,
) -> Result<(), FastPathPlanError> {
    if len >= usize::try_from(max_rules).unwrap_or(usize::MAX) {
        Err(FastPathPlanError::TooManyRules {
            family,
            limit: max_rules,
        })
    } else {
        Ok(())
    }
}

fn push_default(
    rules: &mut Vec<FastPathRule>,
    family: FastPathFamily,
    rule_id: u32,
    max_rules: u32,
    action: FastPathAction,
) -> Result<(), FastPathPlanError> {
    if rules.iter().any(|rule| rule.prefix.is_default()) {
        return Ok(());
    }
    check_rule_limit(rules.len(), family, max_rules)?;
    let prefix = match family {
        FastPathFamily::V4 => FastPathPrefix::v4([0; 4], 0),
        FastPathFamily::V6 => FastPathPrefix::v6([0; 16], 0),
    };
    let Some(prefix) = prefix else {
        return Err(FastPathPlanError::InvalidPrefix { rule_id });
    };
    rules.push(FastPathRule {
        prefix,
        action,
        rule_id,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use xudao_common::MAX_RULES_DEFAULT;

    use super::*;
    use crate::{Engine, Flow, Network};

    fn parse(rules: &[&str]) -> Vec<Rule> {
        rules
            .iter()
            .map(|rule| Rule::parse_mihomo(rule).expect("valid rule"))
            .collect()
    }

    fn compile(rules: &[Rule], max_rules: u32) -> FastPathCompileOutcome {
        compile_fast_path(rules, max_rules).expect("representable plan")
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
    fn overlapping_prefix_stops_before_the_later_rule() {
        let rules = parse(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,10.1.0.0/16,proxy",
            "MATCH,DIRECT",
        ]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Overlap {
                rule_id: 1,
                prefix: prefix_v4([10, 1, 0, 0], 16),
                conflicting_rule_id: 0,
            })
        );
        assert_eq!(outcome.plan().v4_len(), 1);
        assert_eq!(
            outcome.plan().v4_rules()[0].prefix,
            prefix_v4([10, 0, 0, 0], 8)
        );
        assert!(outcome.plan().v6_rules().is_empty());

        // A broader later prefix also overlaps the earlier narrower one.
        let rules = parse(&["IP-CIDR,10.1.0.0/16,DIRECT", "IP-CIDR,10.0.0.0/8,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Overlap {
                rule_id: 1,
                prefix: prefix_v4([10, 0, 0, 0], 8),
                conflicting_rule_id: 0,
            })
        );
        assert_eq!(outcome.plan().v4_len(), 1);
        assert_eq!(
            outcome.plan().v4_rules()[0].prefix,
            prefix_v4([10, 1, 0, 0], 16)
        );

        // Equal prefixes are an overlap too.
        let rules = parse(&["IP-CIDR,10.0.0.0/8,DIRECT", "IP-CIDR,10.0.0.0/8,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Overlap {
                rule_id: 1,
                prefix: prefix_v4([10, 0, 0, 0], 8),
                conflicting_rule_id: 0,
            })
        );
        assert_eq!(outcome.plan().v4_len(), 1);
    }

    #[test]
    fn leading_slash_zero_overlaps_later_same_family_rules() {
        let rules = parse(&["IP-CIDR,0.0.0.0/0,DIRECT", "IP-CIDR,10.0.0.0/8,proxy"]);
        let outcome = compile(&rules, MAX_RULES_DEFAULT);
        assert_eq!(
            outcome.stop(),
            Some(FastPathStopReason::Overlap {
                rule_id: 1,
                prefix: prefix_v4([10, 0, 0, 0], 8),
                conflicting_rule_id: 0,
            })
        );
        assert_eq!(outcome.plan().v4_len(), 1);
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
    fn proxy_plan_stops_at_unsupported_predicates_and_overlaps() {
        for stop in ["DOMAIN,example.org,DIRECT", "IP-CIDR,198.51.0.0/16,REJECT"] {
            let rules = parse(&[
                "IP-CIDR,198.51.100.0/24,fixed",
                stop,
                "IP-CIDR,203.0.113.0/24,fixed",
                "MATCH,fixed",
            ]);
            let outcome = compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, _| true)
                .expect("representable plan");
            assert!(outcome.should_attach());
            assert!(outcome.stop().is_some());
            assert_eq!(outcome.plan().v4_len(), 1);
            assert_eq!(
                plan_action(outcome.plan(), "203.0.113.1".parse().expect("test address")),
                FastPathAction::Punt
            );
        }
        let rules = parse(&["IP-CIDR,0.0.0.0/0,fixed", "MATCH,fixed"]);
        let outcome = compile_fast_path_with_proxy_udp4(&rules, MAX_RULES_DEFAULT, |_, _| true)
            .expect("representable plan");
        assert!(!outcome.should_attach());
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
            "IP-CIDR,192.0.2.128/25,REJECT",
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
            ingress: Default::default(),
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
