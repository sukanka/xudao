//! Translate the neutral [`FastPathPlan`] into LPM-trie entries.
//!
//! The datapath never sees the rule AST. Each plan entry becomes one exact
//! `(prefix_len, address)` key and one [`RuleValue`]. Entries are published as
//! a complete generation; this module performs all validation before any
//! kernel map is touched.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use aya::maps::lpm_trie::Key;
use xudao_common::{FastPathAction, FastPathFamily, FastPathPlan, FastPathRule, FastPathTcp};
use xudao_ebpf::abi::{
    ACTION_DIRECT, ACTION_DIRECT_TCP4, ACTION_PROXY_UDP4, ACTION_PUNT, AddrV4, AddrV6,
    MAX_RULES_HARD, RuleValue, TCP4_ANY_PORT,
};

use crate::ebpf::error::EbpfError;

/// One address family's validated rule entries.
pub(crate) struct CompiledFamily<K> {
    pub(crate) entries: Vec<(Key<K>, RuleValue)>,
}

/// A complete validated plan for both families.
pub(crate) struct CompiledPlan {
    pub(crate) v4: CompiledFamily<AddrV4>,
    pub(crate) v6: CompiledFamily<AddrV6>,
}

/// Validate and translate every entry in `plan`.
///
/// The plan is rejected rather than truncated when it exceeds
/// [`MAX_RULES_HARD`], contains an address family in the wrong vector, or
/// repeats an exact prefix (which would make publication order-dependent).
pub(crate) fn compile(plan: &FastPathPlan, generation: u32) -> Result<CompiledPlan, EbpfError> {
    let conditional = plan.tcp_direct().is_some();
    if conditional != plan.tcp_excluded_v4().is_some()
        || plan
            .tcp_excluded_v4()
            .is_some_and(|endpoints| endpoints.len() > RULE_LIMIT)
    {
        return Err(EbpfError::PlanUnsupported {
            message: "TCP DIRECT requires explicit, bounded IPv4 endpoint exclusions".into(),
        });
    }
    let v4 = compile_v4(plan.v4_rules(), generation)?;
    if conditional {
        check_overlaps(plan.v4_rules())?;
    }
    Ok(CompiledPlan {
        v4,
        v6: compile_v6(plan.v6_rules(), generation)?,
    })
}

const RULE_LIMIT: usize = MAX_RULES_HARD as usize;

fn compile_v4(
    rules: &[FastPathRule],
    generation: u32,
) -> Result<CompiledFamily<AddrV4>, EbpfError> {
    if rules.len() > RULE_LIMIT {
        return Err(too_many(FastPathFamily::V4, rules.len()));
    }

    let mut entries = Vec::with_capacity(rules.len());
    let mut seen = HashSet::with_capacity(rules.len());

    for (index, rule) in rules.iter().enumerate() {
        if rule.prefix.family() != FastPathFamily::V4 {
            return Err(wrong_family(FastPathFamily::V4, rule));
        }
        let Ok(address) = <AddrV4>::try_from(rule.prefix.bytes()) else {
            return Err(invalid_length(FastPathFamily::V4));
        };
        if !seen.insert((rule.prefix.prefix_len(), address)) {
            return Err(duplicate(FastPathFamily::V4, Ipv4Addr::from(address), rule));
        }

        if rule.action == FastPathAction::ProxyUdp4 && rule.prefix.is_default() {
            return Err(EbpfError::PlanUnsupported {
                message: "PROXY_UDP4 requires an explicit non-default prefix".into(),
            });
        }
        let (action, condition) = match rule.action {
            FastPathAction::DirectTcp4(selector) => {
                if !rule.prefix.is_default() || index + 1 != rules.len() {
                    return Err(EbpfError::PlanUnsupported {
                        message: "TCP DIRECT requires a terminal IPv4 default".into(),
                    });
                }
                let condition = match selector {
                    FastPathTcp::DstPort(0 | 53) => {
                        return Err(EbpfError::PlanUnsupported {
                            message: "TCP DIRECT cannot use destination port 0 or 53".into(),
                        });
                    }
                    FastPathTcp::DstPort(port) => u32::from(port),
                    FastPathTcp::AnyPort => TCP4_ANY_PORT,
                };
                (ACTION_DIRECT_TCP4, condition)
            }
            FastPathAction::Direct => (ACTION_DIRECT, 0),
            FastPathAction::Punt => (ACTION_PUNT, 0),
            FastPathAction::ProxyUdp4 => (ACTION_PROXY_UDP4, 0),
        };
        entries.push((
            Key::new(u32::from(rule.prefix.prefix_len()), address),
            RuleValue {
                action,
                rule_id: rule.rule_id,
                generation,
                condition,
            },
        ));
    }

    Ok(CompiledFamily { entries })
}

fn compile_v6(
    rules: &[FastPathRule],
    generation: u32,
) -> Result<CompiledFamily<AddrV6>, EbpfError> {
    if rules.len() > RULE_LIMIT {
        return Err(too_many(FastPathFamily::V6, rules.len()));
    }

    let mut entries = Vec::with_capacity(rules.len());
    let mut seen = HashSet::with_capacity(rules.len());

    for rule in rules {
        if rule.prefix.family() != FastPathFamily::V6 {
            return Err(wrong_family(FastPathFamily::V6, rule));
        }
        let Ok(address) = <AddrV6>::try_from(rule.prefix.bytes()) else {
            return Err(invalid_length(FastPathFamily::V6));
        };
        if !seen.insert((rule.prefix.prefix_len(), address)) {
            return Err(duplicate(FastPathFamily::V6, Ipv6Addr::from(address), rule));
        }

        let action = match rule.action {
            FastPathAction::Direct => ACTION_DIRECT,
            FastPathAction::Punt => ACTION_PUNT,
            FastPathAction::ProxyUdp4 | FastPathAction::DirectTcp4(_) => {
                return Err(EbpfError::PlanUnsupported {
                    message: "transport actions are IPv4 only".into(),
                });
            }
        };
        entries.push((
            Key::new(u32::from(rule.prefix.prefix_len()), address),
            RuleValue {
                action,
                rule_id: rule.rule_id,
                generation,
                condition: 0,
            },
        ));
    }

    Ok(CompiledFamily { entries })
}

fn check_overlaps(rules: &[FastPathRule]) -> Result<(), EbpfError> {
    let mut prefixes: Vec<_> = rules[..rules.len() - 1].iter().collect();
    prefixes.sort_unstable_by(|left, right| {
        left.prefix
            .bytes()
            .cmp(right.prefix.bytes())
            .then_with(|| left.prefix.prefix_len().cmp(&right.prefix.prefix_len()))
    });
    if prefixes
        .windows(2)
        .any(|pair| pair[0].prefix.overlaps(&pair[1].prefix))
    {
        return Err(EbpfError::PlanUnsupported {
            message: "plan contains overlapping explicit prefixes".into(),
        });
    }
    Ok(())
}

fn too_many(family: FastPathFamily, count: usize) -> EbpfError {
    EbpfError::PlanUnsupported {
        message: format!("{family} plan has {count} entries, the hard limit is {MAX_RULES_HARD}"),
    }
}

fn wrong_family(expected: FastPathFamily, rule: &FastPathRule) -> EbpfError {
    EbpfError::PlanUnsupported {
        message: format!("{expected} plan contains a {} prefix", rule.prefix.family()),
    }
}

fn invalid_length(family: FastPathFamily) -> EbpfError {
    EbpfError::PlanUnsupported {
        message: format!("{family} prefix has an invalid address length"),
    }
}

fn duplicate(
    family: FastPathFamily,
    address: impl std::fmt::Display,
    rule: &FastPathRule,
) -> EbpfError {
    EbpfError::PlanUnsupported {
        message: format!(
            "{family} plan contains the duplicate prefix {address}/{}",
            rule.prefix.prefix_len()
        ),
    }
}

#[cfg(test)]
mod tests {
    use xudao_common::fast_path::FastPathPrefix;

    use super::*;

    fn v4_rule(bytes: [u8; 4], prefix_len: u8, action: FastPathAction, id: u32) -> FastPathRule {
        FastPathRule {
            prefix: FastPathPrefix::v4(bytes, prefix_len).expect("valid IPv4 prefix"),
            action,
            rule_id: id,
        }
    }

    fn v6_rule(bytes: [u8; 16], prefix_len: u8, action: FastPathAction, id: u32) -> FastPathRule {
        FastPathRule {
            prefix: FastPathPrefix::v6(bytes, prefix_len).expect("valid IPv6 prefix"),
            action,
            rule_id: id,
        }
    }

    #[test]
    fn entries_preserve_prefix_action_and_rule_id() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, 7),
                v4_rule([198, 51, 100, 0], 24, FastPathAction::Punt, 9),
            ],
            vec![v6_rule(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
                FastPathAction::Direct,
                11,
            )],
        );

        let compiled = compile(&plan, 17).expect("compile plan");
        assert_eq!(compiled.v4.entries.len(), 2);
        assert_eq!(compiled.v6.entries.len(), 1);
        assert!(plan.should_attach());

        let (key, value) = &compiled.v4.entries[0];
        assert_eq!(key.prefix_len(), 24);
        assert_eq!(key.data(), [192, 0, 2, 0]);
        assert_eq!(value.action, ACTION_DIRECT);
        assert_eq!(value.rule_id, 7);
        assert_eq!(value.generation, 17);

        let (key, value) = &compiled.v4.entries[1];
        assert_eq!(key.prefix_len(), 24);
        assert_eq!(value.action, ACTION_PUNT);
        assert_eq!(value.rule_id, 9);

        let (key, value) = &compiled.v6.entries[0];
        assert_eq!(key.prefix_len(), 32);
        assert_eq!(
            key.data(),
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(value.action, ACTION_DIRECT);
        assert_eq!(value.rule_id, 11);
    }

    #[test]
    fn default_route_keys_are_zero_length() {
        let plan = FastPathPlan::new(
            vec![v4_rule([0, 0, 0, 0], 0, FastPathAction::Direct, 1)],
            vec![v6_rule([0; 16], 0, FastPathAction::Direct, 2)],
        );

        let compiled = compile(&plan, 17).expect("compile plan");
        assert_eq!(compiled.v4.entries[0].0.prefix_len(), 0);
        assert_eq!(compiled.v4.entries[0].0.data(), [0; 4]);
        assert_eq!(compiled.v6.entries[0].0.prefix_len(), 0);
        assert_eq!(compiled.v6.entries[0].0.data(), [0; 16]);
    }

    #[test]
    fn conditional_default_preserves_legacy_actions() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, 0),
                v4_rule([198, 51, 100, 0], 24, FastPathAction::ProxyUdp4, 1),
                v4_rule(
                    [0; 4],
                    0,
                    FastPathAction::DirectTcp4(FastPathTcp::DstPort(9000)),
                    3,
                ),
            ],
            vec![v6_rule([0; 16], 0, FastPathAction::Direct, 2)],
        )
        .with_tcp_excluded_v4(vec![]);
        let compiled = compile(&plan, 4).expect("valid conditional plan");
        let (_, direct) = compiled.v4.entries[0];
        assert_eq!((direct.action, direct.condition), (ACTION_DIRECT, 0));
        let (_, proxy) = compiled.v4.entries[1];
        assert_eq!((proxy.action, proxy.condition), (ACTION_PROXY_UDP4, 0));
        let (key, fallback) = compiled.v4.entries[2];
        assert_eq!(key.prefix_len(), 0);
        assert_eq!(
            (fallback.action, fallback.condition, fallback.generation),
            (ACTION_DIRECT_TCP4, 9000, 4)
        );
        let (_, v6) = compiled.v6.entries[0];
        assert_eq!((v6.action, v6.condition), (ACTION_DIRECT, 0));
    }

    #[test]
    fn malformed_tcp_plans_are_rejected_before_publication() {
        let conditional = FastPathAction::DirectTcp4(FastPathTcp::AnyPort);
        let missing_proof = FastPathPlan::new(vec![v4_rule([0; 4], 0, conditional, 0)], vec![]);
        assert!(!missing_proof.should_attach());
        for plan in [
            missing_proof,
            FastPathPlan::new(vec![], vec![v6_rule([0; 16], 0, conditional, 0)]),
            FastPathPlan::new(vec![v4_rule([192, 0, 2, 0], 24, conditional, 0)], vec![])
                .with_tcp_excluded_v4(vec![]),
            FastPathPlan::new(
                vec![
                    v4_rule([0; 4], 0, conditional, 0),
                    v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, 1),
                ],
                vec![],
            ),
            FastPathPlan::default().with_tcp_excluded_v4(vec![]),
        ] {
            let error = compile(&plan, 3).err().expect("invalid TCP plan");
            assert_eq!(error.code(), "ebpf.plan.unsupported");
        }
        for port in [0, 53] {
            let action = FastPathAction::DirectTcp4(FastPathTcp::DstPort(port));
            let plan = FastPathPlan::new(vec![v4_rule([0; 4], 0, action, 0)], vec![])
                .with_tcp_excluded_v4(vec![]);
            let error = compile(&plan, 3).err().expect("invalid TCP port");
            assert_eq!(error.code(), "ebpf.plan.unsupported");
        }
    }

    #[test]
    fn punt_only_plan_reports_no_direct_entry() {
        let plan = FastPathPlan::new(
            vec![v4_rule([192, 0, 2, 0], 24, FastPathAction::Punt, 1)],
            vec![],
        );
        let compiled = compile(&plan, 17).expect("compile plan");
        assert_eq!(compiled.v4.entries[0].1.action, ACTION_PUNT);
        assert!(!plan.should_attach());
    }

    #[test]
    fn nested_explicit_prefixes_are_rejected_with_a_tcp_fallback() {
        let broad = v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, 0);
        let exception = v4_rule([192, 0, 2, 128], 25, FastPathAction::ProxyUdp4, 1);
        let fallback = v4_rule(
            [0; 4],
            0,
            FastPathAction::DirectTcp4(FastPathTcp::AnyPort),
            2,
        );
        let plan = FastPathPlan::new(vec![broad, exception, fallback], vec![])
            .with_tcp_excluded_v4(vec![]);
        let error = compile(&plan, 2).err().expect("overlap must fail");
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }

    #[test]
    fn wrong_family_is_rejected() {
        let plan = FastPathPlan::new(vec![v6_rule([0; 16], 0, FastPathAction::Direct, 1)], vec![]);
        let error = match compile(&plan, 17) {
            Err(error) => error,
            Ok(_) => panic!("wrong family must be rejected"),
        };
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }

    #[test]
    fn duplicate_prefixes_are_rejected() {
        let plan = FastPathPlan::new(
            vec![
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, 1),
                v4_rule([192, 0, 2, 0], 24, FastPathAction::Punt, 2),
            ],
            vec![],
        );
        let error = match compile(&plan, 17) {
            Err(error) => error,
            Ok(_) => panic!("duplicate prefix must be rejected"),
        };
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }

    #[test]
    fn oversized_plans_are_rejected_without_truncation() {
        let rules = (0..=MAX_RULES_HARD)
            .map(|id| v4_rule([192, 0, 2, 0], 24, FastPathAction::Direct, id))
            .collect();
        let plan = FastPathPlan::new(rules, vec![]);
        let error = match compile(&plan, 17) {
            Err(error) => error,
            Ok(_) => panic!("oversized plan must be rejected"),
        };
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }
}
