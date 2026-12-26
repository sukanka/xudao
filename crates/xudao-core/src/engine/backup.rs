//! Lifetime of a confirmed TCP backup. Pending retries always use the global revision.

use super::*;

impl GroupHealthPlan {
    pub(super) fn backup_revision(&self, name: &str, selected: &Selections) -> u64 {
        if self.scoped_backup {
            selected
                .pin_revisions
                .get(name)
                .copied()
                .unwrap_or_default()
        } else {
            selected.revision
        }
    }
}

impl EngineState {
    /// Check the whole group once at build time. A nested selector can change
    /// the effective path independently of this group's own pin.
    pub(super) fn can_scope_backup(&self, name: &str, group: &ProxyGroup) -> bool {
        group.kind == GroupKind::UrlTest
            && group.name == name
            && group.members.len() >= 2
            && group.members.iter().all(|member| {
                self.find_outbound(member).is_some_and(|(_, outbound)| {
                    !matches!(outbound, ProxyOutbound::Direct | ProxyOutbound::Reject)
                })
            })
    }

    /// Called at provider commit, after retirement, selection reconciliation
    /// and health inheritance. The new generation owns its own confirmation slot.
    pub(super) fn inherit_provider_backups(&self, previous: &Self) {
        if !Arc::ptr_eq(&self.shared, &previous.shared)
            || self.outbound_mark != previous.outbound_mark
            || !self.sockets.shares_policy(&previous.sockets)
            || self.config.unified_delay.unwrap_or(false)
                != previous.config.unified_delay.unwrap_or(false)
        {
            return;
        }
        let old_selected = previous.group_selection.load();
        let selected = self.group_selection.load();
        let mut changed_probes = None;
        for (name, plan) in &self.group_health {
            if !plan.scoped_backup {
                continue;
            }
            let Some(old) = previous
                .group_health
                .get(name)
                .filter(|old| old.scoped_backup)
            else {
                continue;
            };
            let preference = old.tcp_preference.load();
            let (Some(preference), Some(group)) = (preference.as_deref(), self.groups.get(name))
            else {
                continue;
            };
            if previous.groups.get(name) != Some(group)
                || old_selected.fixed(name) != selected.fixed(name)
                || old.settings != plan.settings
                || old.overrides != plan.overrides
                || self.live_preference(name, group, &selected).is_some()
                || preference
                    .active_member(self, group, self.group_health_view(name, group), &selected)
                    .is_none()
            {
                continue;
            }
            let changes =
                changed_probes.get_or_insert_with(|| self.changed_probe_targets(previous));
            if group
                .members
                .iter()
                .all(|member| self.same_backup_leaf(previous, member, changes))
            {
                plan.tcp_preference
                    .store(Some(Arc::new(preference.clone())));
            }
        }
    }

    // Without a provider health owner, every group probing the leaf writes
    // its shared history. Compute changed sources once per publication.
    fn changed_probe_targets<'a>(&'a self, previous: &'a Self) -> HashSet<&'a str> {
        let mut changed = HashSet::new();
        for (before, after) in [(previous, self), (self, previous)] {
            for (name, plan) in &before.group_health {
                match after.group_health.get(name) {
                    Some(other) if plan.settings == other.settings => {
                        changed.extend(plan.targets.difference(&other.targets).map(String::as_str));
                    }
                    _ => changed.extend(plan.targets.iter().map(String::as_str)),
                }
            }
        }
        changed
    }

    fn same_backup_leaf(&self, previous: &Self, member: &str, changed: &HashSet<&str>) -> bool {
        let Some((name, _)) = self.find_outbound(member) else {
            return false;
        };
        if previous.find_outbound(member).map(|(name, _)| name) != Some(name)
            || self.config.outbounds.get(name) != previous.config.outbounds.get(name)
        {
            return false;
        }
        match (
            self.provider_nodes.get(name),
            previous.provider_nodes.get(name),
        ) {
            (None, None) => !changed.contains(name),
            (Some(owner), Some(old_owner)) if owner == old_owner => self
                .provider_health
                .get(owner)
                .zip(previous.provider_health.get(owner))
                .is_some_and(|(next, old)| next.settings == old.settings),
            _ => false,
        }
    }
}
