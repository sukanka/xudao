//! Translate the neutral [`FastPathPlan`] into LPM-trie entries.
//!
//! The datapath never sees the rule AST. Each plan entry becomes one exact
//! `(prefix_len, address)` key and one [`RuleValue`]. Entries are published as
//! a complete generation; this module performs all validation before any
//! kernel map is touched.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use aya::maps::lpm_trie::Key;
use xudao_common::fast_path::{FastPathAction, FastPathFamily, FastPathPlan, FastPathRule};
use xudao_ebpf::abi::{ACTION_DIRECT, ACTION_PUNT, AddrV4, AddrV6, MAX_RULES_HARD, RuleValue};

use crate::ebpf::error::EbpfError;

/// One address family's validated rule entries.
pub(crate) struct CompiledFamily<K> {
    pub(crate) entries: Vec<(Key<K>, RuleValue)>,
    pub(crate) has_direct: bool,
}

/// A complete validated plan for both families.
pub(crate) struct CompiledPlan {
    pub(crate) v4: CompiledFamily<AddrV4>,
    pub(crate) v6: CompiledFamily<AddrV6>,
}

impl CompiledPlan {
    /// Whether any entry selects the DIRECT action.
    pub(crate) fn has_direct(&self) -> bool {
        self.v4.has_direct || self.v6.has_direct
    }

    /// Number of IPv4 entries.
    pub(crate) fn v4_len(&self) -> usize {
        self.v4.entries.len()
    }

    /// Number of IPv6 entries.
    pub(crate) fn v6_len(&self) -> usize {
        self.v6.entries.len()
    }
}

/// Validate and translate every entry in `plan`.
///
/// The plan is rejected rather than truncated when it exceeds
/// [`MAX_RULES_HARD`], contains an address family in the wrong vector, or
/// repeats an exact prefix (which would make publication order-dependent).
pub(crate) fn compile(plan: &FastPathPlan) -> Result<CompiledPlan, EbpfError> {
    Ok(CompiledPlan {
        v4: compile_v4(plan.v4_rules())?,
        v6: compile_v6(plan.v6_rules())?,
    })
}

const RULE_LIMIT: usize = MAX_RULES_HARD as usize;

fn compile_v4(rules: &[FastPathRule]) -> Result<CompiledFamily<AddrV4>, EbpfError> {
    if rules.len() > RULE_LIMIT {
        return Err(too_many(FastPathFamily::V4, rules.len()));
    }

    let mut entries = Vec::with_capacity(rules.len());
    let mut seen = HashSet::with_capacity(rules.len());
    let mut has_direct = false;

    for rule in rules {
        if rule.prefix.family() != FastPathFamily::V4 {
            return Err(wrong_family(FastPathFamily::V4, rule));
        }
        let Ok(address) = <AddrV4>::try_from(rule.prefix.bytes()) else {
            return Err(invalid_length(FastPathFamily::V4));
        };
        if !seen.insert((rule.prefix.prefix_len(), address)) {
            return Err(duplicate(FastPathFamily::V4, Ipv4Addr::from(address), rule));
        }

        let action = action_value(rule.action, &mut has_direct);
        entries.push((
            Key::new(u32::from(rule.prefix.prefix_len()), address),
            RuleValue {
                action,
                rule_id: rule.rule_id,
            },
        ));
    }

    Ok(CompiledFamily {
        entries,
        has_direct,
    })
}

fn compile_v6(rules: &[FastPathRule]) -> Result<CompiledFamily<AddrV6>, EbpfError> {
    if rules.len() > RULE_LIMIT {
        return Err(too_many(FastPathFamily::V6, rules.len()));
    }

    let mut entries = Vec::with_capacity(rules.len());
    let mut seen = HashSet::with_capacity(rules.len());
    let mut has_direct = false;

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

        let action = action_value(rule.action, &mut has_direct);
        entries.push((
            Key::new(u32::from(rule.prefix.prefix_len()), address),
            RuleValue {
                action,
                rule_id: rule.rule_id,
            },
        ));
    }

    Ok(CompiledFamily {
        entries,
        has_direct,
    })
}

fn action_value(action: FastPathAction, has_direct: &mut bool) -> u32 {
    match action {
        FastPathAction::Punt => ACTION_PUNT,
        FastPathAction::Direct => {
            *has_direct = true;
            ACTION_DIRECT
        }
    }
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

        let compiled = compile(&plan).expect("compile plan");
        assert_eq!(compiled.v4_len(), 2);
        assert_eq!(compiled.v6_len(), 1);
        assert!(compiled.has_direct());

        let (key, value) = &compiled.v4.entries[0];
        assert_eq!(key.prefix_len(), 24);
        assert_eq!(key.data(), [192, 0, 2, 0]);
        assert_eq!(value.action, ACTION_DIRECT);
        assert_eq!(value.rule_id, 7);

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

        let compiled = compile(&plan).expect("compile plan");
        assert_eq!(compiled.v4.entries[0].0.prefix_len(), 0);
        assert_eq!(compiled.v4.entries[0].0.data(), [0; 4]);
        assert_eq!(compiled.v6.entries[0].0.prefix_len(), 0);
        assert_eq!(compiled.v6.entries[0].0.data(), [0; 16]);
    }

    #[test]
    fn punt_only_plan_reports_no_direct_entry() {
        let plan = FastPathPlan::new(
            vec![v4_rule([192, 0, 2, 0], 24, FastPathAction::Punt, 1)],
            vec![],
        );
        let compiled = compile(&plan).expect("compile plan");
        assert!(!compiled.has_direct());
    }

    #[test]
    fn wrong_family_is_rejected() {
        let plan = FastPathPlan::new(vec![v6_rule([0; 16], 0, FastPathAction::Direct, 1)], vec![]);
        let error = match compile(&plan) {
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
        let error = match compile(&plan) {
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
        let error = match compile(&plan) {
            Err(error) => error,
            Ok(_) => panic!("oversized plan must be rejected"),
        };
        assert_eq!(error.code(), "ebpf.plan.unsupported");
    }
}
