//! Resolve isolated policy paths once against the offline profile (ADR 0064).

use std::collections::{BTreeMap, BTreeSet};

use xudao_config::{Config, GroupKind, Outbound, PathObjective, PathPolicy, PreparedConfig};

use super::{
    CoreError, Isolated, MAX_GROUP_DEPTH, SharedState, group_depth, missing_proxy, named,
    selected_member, udp_required, validate_endpoint, validate_snapshot,
};
use crate::engine::{profile::MAX_NAME_BYTES, quality};

const MAX_VISITS: usize = 4096;
const MAX_CANDIDATES: usize = 64;

#[derive(Default)]
struct Expansion<'a> {
    visits: usize,
    stack: Vec<&'a str>,
    seen: BTreeSet<&'a str>,
    leaves: Vec<(&'a str, &'a Outbound)>,
}

impl<'a> Expansion<'a> {
    fn visit(&mut self, prepared: &'a PreparedConfig, path: &str) -> Result<(), CoreError> {
        if path.len() > MAX_NAME_BYTES {
            return Err(CoreError::InvalidConfig(format!(
                "exec policy path name exceeds {MAX_NAME_BYTES} bytes [exec-policy-limit]"
            )));
        }
        // Shared subgraphs and duplicate leaves still consume the traversal budget.
        if self.visits == MAX_VISITS {
            return Err(CoreError::InvalidConfig(format!(
                "exec policy expansion exceeds {MAX_VISITS} visits [exec-policy-limit]"
            )));
        }
        self.visits += 1;
        let config = &prepared.loaded.config;
        if let Some((name, proxy)) = named(&config.outbounds, path) {
            if self.seen.insert(name) {
                self.leaves.push((name, proxy));
            }
            return Ok(());
        }
        let (name, group) = named(&config.groups, path).ok_or_else(missing_proxy)?;
        if self.stack.len() == MAX_GROUP_DEPTH || self.stack.contains(&name.as_str()) {
            return Err(group_depth());
        }
        if group.members.is_empty() {
            return Err(missing_proxy());
        }
        if group.disable_udp {
            return Err(udp_required());
        }
        self.stack.push(name);
        match group.kind {
            GroupKind::Select => self.visit(prepared, selected_member(prepared, name, group)?)?,
            GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance => {
                for member in &group.members {
                    self.visit(prepared, member)?;
                }
            }
        }
        self.stack.pop();
        Ok(())
    }
}

fn eligible_cost(policy: &PathPolicy, name: &str) -> Option<u32> {
    if let Some(required) = &policy.required_region {
        let (_, region) = named(&policy.regions, name)?;
        if !region.eq_ignore_ascii_case(required) {
            return None;
        }
    }
    if policy.max_cost.is_none() && policy.objective != PathObjective::LowestCost {
        return Some(0);
    }
    let (_, &cost) = named(&policy.costs, name)?;
    policy
        .max_cost
        .is_none_or(|max| cost <= max)
        .then_some(cost)
}

pub(super) struct FrozenPolicy {
    pub(super) config: Config,
    pub(super) objective: PathObjective,
    pub(super) candidates: Vec<(String, u32)>,
}

impl FrozenPolicy {
    pub(super) fn build(self) -> Result<Isolated, CoreError> {
        let shared = SharedState {
            isolated_exec: true,
            isolated_policy: Some(quality::Policy::new(self.objective, self.candidates)),
            ..SharedState::new()
        };
        Isolated::from_config(self.config, shared)
    }
}

pub(super) fn freeze(prepared: &PreparedConfig, name: &str) -> Result<FrozenPolicy, CoreError> {
    let config = &prepared.loaded.config;
    let policy = config.resolve_policy(name).ok_or_else(|| {
        CoreError::InvalidConfig("unknown exec policy [exec-policy-missing]".into())
    })?;
    if policy.allow_direct {
        return Err(CoreError::InvalidConfig(
            "policy allow_direct must be false [policy-direct]".into(),
        ));
    }
    validate_snapshot(prepared)?;
    config.validate_routing()?;
    for label in policy.regions.keys().chain(policy.costs.keys()) {
        if named(&config.outbounds, label)
            .is_none_or(|(_, proxy)| matches!(proxy, Outbound::Direct | Outbound::Reject))
        {
            return Err(CoreError::InvalidConfig(
                "policy metadata must name configured proxy leaves [policy-metadata]".into(),
            ));
        }
    }

    let mut expansion = Expansion::default();
    for path in &policy.allowed_paths {
        expansion.visit(prepared, path)?;
    }
    let mut outbounds = BTreeMap::new();
    let mut candidates = Vec::new();
    for (name, proxy) in expansion.leaves {
        validate_endpoint(config, name, proxy)?;
        let Some(cost) = eligible_cost(policy, name) else {
            continue;
        };
        if candidates.len() == MAX_CANDIDATES {
            return Err(CoreError::InvalidConfig(format!(
                "exec policy exceeds {MAX_CANDIDATES} eligible proxies [exec-policy-limit]"
            )));
        }
        outbounds.insert(name.to_owned(), proxy.clone());
        candidates.push((name.to_owned(), cost));
    }
    let (first, _) = candidates.first().ok_or_else(|| {
        CoreError::InvalidConfig("exec policy has no eligible proxies [exec-policy-empty]".into())
    })?;
    Ok(FrozenPolicy {
        config: Isolated::config(first.clone(), outbounds, config.max_tcp_connections),
        objective: policy.objective,
        candidates,
    })
}
