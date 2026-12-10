use std::collections::{BTreeMap, BTreeSet};

use serde_yaml_ng::Value;

use crate::provider_update::{GuardedSelection, ProviderInputs};
use crate::{
    Config, ConfigError, GroupKind, ProviderSource, ProxyGroup, ProxyProviderKind, REJECT,
};

/// Project only the fallback needed by the regular mihomo group expander.
/// The stored source retains the original declarations for recovery.
pub(crate) fn deferred_group_fallbacks(
    text: &str,
    inputs: &ProviderInputs,
    replay_error: Option<&ConfigError>,
) -> Result<Option<String>, ConfigError> {
    // The frontend currently reports empty expansion as Invalid. Require its
    // exact diagnostic for a group this projection can repair before replaying.
    const EMPTY_GROUP: &str = "has no members after provider expansion and filtering";
    let replay_error = match replay_error {
        Some(ConfigError::Invalid(message)) if message.ends_with(EMPTY_GROUP) => Some(message),
        Some(_) => return Ok(None),
        None => None,
    };
    if !inputs
        .deferred
        .keys()
        .any(|(source, _)| *source == ProviderSource::Proxy)
    {
        return Ok(None);
    }
    let mut document: Value = serde_yaml_ng::from_str(text)?;
    let Some(groups) = document
        .get_mut("proxy-groups")
        .and_then(Value::as_sequence_mut)
    else {
        return Ok(None);
    };
    let mut changed = false;
    let mut repairable = replay_error.is_none();
    for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        let uses_deferred = group
            .get("use")
            .and_then(Value::as_sequence)
            .is_some_and(|uses| {
                uses.iter()
                    .filter_map(Value::as_str)
                    .any(|name| inputs.is_deferred(ProviderSource::Proxy, name))
            });
        if !uses_deferred {
            continue;
        }
        if group
            .get("proxies")
            .and_then(Value::as_sequence)
            .is_some_and(|members| !members.is_empty())
        {
            continue;
        }
        if group.get("empty-fallback").is_none_or(Value::is_null) {
            if let (Some(message), Some(name)) =
                (replay_error, group.get("name").and_then(Value::as_str))
            {
                repairable |= *message == format!("proxy group `{name}` {EMPTY_GROUP}");
            }
            group.insert(Value::from("empty-fallback"), Value::from(REJECT));
            changed = true;
        }
    }
    if changed && repairable {
        let projected = serde_yaml_ng::to_string(&document)?;
        if projected.len() as u64 > crate::MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid(
                "provider group projection exceeds the configuration size limit".into(),
            ));
        }
        Ok(Some(projected))
    } else {
        Ok(None)
    }
}

pub(crate) fn guard_deferred_selections(
    text: &str,
    config: &mut Config,
    inputs: &mut ProviderInputs,
    saved: Option<&BTreeMap<String, String>>,
    updated_provider: Option<&str>,
) -> Result<(), ConfigError> {
    if inputs.guarded_selections.is_empty()
        && inputs.groups_without_static_members.is_empty()
        && !inputs
            .deferred
            .keys()
            .any(|(kind, _)| *kind == ProviderSource::Proxy)
    {
        return Ok(());
    }
    let document: Value = serde_yaml_ng::from_str(text)?;
    let Some(groups) = document.get("proxy-groups").and_then(Value::as_sequence) else {
        return Ok(());
    };
    for raw in groups {
        let Some(group) = raw
            .get("name")
            .and_then(Value::as_str)
            .and_then(|name| config.groups.get_mut(name))
        else {
            continue;
        };
        if group.kind != GroupKind::Select
            || updated_provider
                .is_some_and(|updated| !group.providers.iter().any(|name| name == updated))
        {
            continue;
        }
        let pending = group
            .providers
            .iter()
            .any(|name| inputs.is_deferred(ProviderSource::Proxy, name));
        if pending
            && raw
                .get("proxies")
                .and_then(Value::as_sequence)
                .is_none_or(Vec::is_empty)
        {
            inputs
                .groups_without_static_members
                .insert(group.name.clone());
        } else {
            inputs.groups_without_static_members.remove(&group.name);
        }
        let missing = |name: &str| {
            !group
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(name))
        };
        if pending && !inputs.guarded_selections.contains_key(&group.name) {
            let choice = saved
                .and_then(|choices| choices.get(&group.name.to_ascii_lowercase()))
                .filter(|member| missing(member))
                .map(|member| (member.as_str(), true))
                .or_else(|| {
                    raw.get("default-selected")
                        .and_then(Value::as_str)
                        .filter(|member| missing(member))
                        .map(|member| (member, false))
                });
            if let Some((member, saved)) = choice {
                inputs.guarded_selections.insert(
                    group.name.clone(),
                    GuardedSelection {
                        member: member.to_owned(),
                        saved,
                    },
                );
            }
        }
        if let Some(choice) = inputs.guarded_selections.get(&group.name) {
            if missing(&choice.member) {
                if missing(REJECT) {
                    group.members.push(REJECT.into());
                }
                group.default_selected = Some(REJECT.into());
            } else {
                group.default_selected = Some(choice.member.clone());
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_selector(
    kind: &str,
    name: &str,
    source: ProxyProviderKind,
    selector: Option<&str>,
) -> Result<(), ConfigError> {
    if let Some(selector) = selector {
        if source != ProxyProviderKind::Http {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` sets a download selector on a file provider [provider-route-file]"
            )));
        }
        if selector.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` has an empty download selector [provider-route-empty]"
            )));
        }
    }
    Ok(())
}

impl Config {
    /// Validate download routes after expanding proxy providers and groups.
    pub fn validate_provider_routes(&self) -> Result<(), ConfigError> {
        let proxy_roots = self.proxy_providers.iter().map(|(name, provider)| {
            (
                "proxy provider",
                name,
                provider.kind,
                provider.proxy.as_deref(),
            )
        });
        let rule_roots = self.rule_provider_caches.iter().map(|(name, provider)| {
            (
                "rule provider",
                name,
                provider.kind,
                provider.proxy.as_deref(),
            )
        });
        let mut roots = proxy_roots
            .chain(rule_roots)
            .filter(|root| root.3.is_some())
            .peekable();
        if roots.peek().is_none() {
            return Ok(());
        }

        let owners: BTreeMap<_, _> = self
            .proxy_providers
            .iter()
            .flat_map(|(name, provider)| {
                provider
                    .nodes
                    .iter()
                    .map(move |node| (node.to_ascii_lowercase(), name.as_str()))
            })
            .collect();
        let mut routes: BTreeMap<_, _> = self
            .groups
            .iter()
            .map(|(name, group)| (name.to_ascii_lowercase(), Route::Group(group)))
            .collect();
        routes.extend(self.outbounds.keys().map(|name| {
            let key = name.to_ascii_lowercase();
            let owner = owners.get(&key).copied();
            (key, Route::Outbound { name, owner })
        }));

        let mut checked = BTreeSet::new();
        for (kind, name, source, selector) in roots {
            validate_selector(kind, name, source, selector)?;
            let Some(selector) = selector else { continue };
            let context = format!("{kind} `{name}` download selector `{selector}`");
            let start = if kind == "proxy provider" {
                Dependency::Provider(name)
            } else {
                route_dependency(&routes, selector, &context)?
            };
            let mut visiting = BTreeSet::new();
            let mut stack = vec![(start, false)];
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    visiting.remove(&node);
                    checked.insert(node);
                    continue;
                }
                if checked.contains(&node) {
                    continue;
                }
                if !visiting.insert(node) {
                    let (kind, name) = match node {
                        Dependency::Provider(name) => ("proxy provider", name),
                        Dependency::Route(key) => ("route", routes[key].name()),
                    };
                    return Err(ConfigError::Invalid(format!(
                        "{context} has a dependency cycle involving {kind} `{name}` [provider-route-cycle]"
                    )));
                }
                stack.push((node, true));
                match node {
                    Dependency::Provider(name) => {
                        let provider = self.proxy_providers.get(name).ok_or_else(|| {
                            ConfigError::Invalid(format!(
                                "{context} depends on unknown proxy provider `{name}` [provider-route-unknown]"
                            ))
                        })?;
                        if let Some(selector) = provider.proxy.as_deref() {
                            stack.push((route_dependency(&routes, selector, &context)?, false));
                        }
                    }
                    Dependency::Route(key) => match routes[key] {
                        Route::Group(group) => {
                            let members: &[String] = if group.kind == GroupKind::Select {
                                group
                                    .default_member()
                                    .or_else(|| group.members.first())
                                    .map_or(&[], std::slice::from_ref)
                            } else {
                                &group.members
                            };
                            for member in members {
                                stack.push((route_dependency(&routes, member, &context)?, false));
                            }
                            if let Some(source) = &self.provider_source {
                                // An empty fallback is only temporary. Validate the
                                // dependency once the missing provider supplies nodes.
                                let provider_selected = group.kind != GroupKind::Select
                                    || source
                                        .inputs
                                        .groups_without_static_members
                                        .contains(&group.name)
                                    || source
                                        .inputs
                                        .guarded_selections
                                        .get(&group.name)
                                        .is_some_and(|choice| {
                                            !group.members.iter().any(|member| {
                                                member.eq_ignore_ascii_case(&choice.member)
                                            })
                                        });
                                if provider_selected {
                                    for name in &group.providers {
                                        if source.inputs.is_deferred(ProviderSource::Proxy, name) {
                                            stack.push((Dependency::Provider(name), false));
                                        }
                                    }
                                }
                            }
                        }
                        Route::Outbound { owner, .. } => {
                            if let Some(owner) = owner {
                                stack.push((Dependency::Provider(owner), false));
                            }
                        }
                    },
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Route<'a> {
    Group(&'a ProxyGroup),
    Outbound {
        name: &'a str,
        owner: Option<&'a str>,
    },
}

impl<'a> Route<'a> {
    fn name(self) -> &'a str {
        match self {
            Self::Group(group) => &group.name,
            Self::Outbound { name, .. } => name,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Dependency<'a> {
    Provider(&'a str),
    Route(&'a str),
}

fn route_dependency<'a>(
    routes: &'a BTreeMap<String, Route<'a>>,
    name: &str,
    context: &str,
) -> Result<Dependency<'a>, ConfigError> {
    routes
        .get_key_value(&name.to_ascii_lowercase())
        .map(|(key, _)| Dependency::Route(key))
        .ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{context} references unknown outbound or group `{name}` [provider-route-unknown]"
            ))
        })
}

/// Project a select group onto its initial member when static data determines it.
pub(crate) fn bootstrap_select_group(
    name: &str,
    kind: GroupKind,
    members: &[String],
    default: Option<&str>,
    uses_providers: bool,
    empty_fallback: Option<&str>,
    selections: Option<&BTreeMap<String, String>>,
) -> Option<ProxyGroup> {
    if kind != GroupKind::Select {
        return None;
    }
    // A missing stored member is provably stale only after all possible members are known.
    let saved = selections?.get(&name.to_ascii_lowercase()).filter(|saved| {
        uses_providers
            || members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(saved))
    });
    let default = saved.map(String::as_str).or(default);
    let explicit_default = default.and_then(|default| {
        members
            .iter()
            .find(|member| member.eq_ignore_ascii_case(default))
    });
    if uses_providers && (members.is_empty() || default.is_some() && explicit_default.is_none()) {
        // A provider can supply the first member or match the configured default.
        return None;
    }
    let member = explicit_default
        .or_else(|| members.first())
        .map(String::as_str)
        .or(empty_fallback)?;
    Some(ProxyGroup::new(name, kind, vec![member.to_owned()]))
}

/// Resolve a selector against the outbound table and single-member startup groups.
pub(crate) fn bootstrap_outbound<'a>(
    config: &'a Config,
    selector: &str,
) -> Result<Option<&'a str>, ConfigError> {
    let mut current = selector;
    let mut visited = BTreeSet::new();
    for _ in 0..=16 {
        if let Some((name, _)) = config
            .outbounds
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(current))
        {
            return Ok(Some(name));
        }
        let Some((name, group)) = config
            .groups
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(current))
        else {
            return Ok(None);
        };
        if !visited.insert(name) {
            return Err(ConfigError::Invalid(format!(
                "download selector `{selector}` has a group cycle involving `{name}` [provider-route-cycle]"
            )));
        }
        let Some(member) = group.members.first() else {
            return Ok(None);
        };
        current = member;
    }
    Ok(None)
}
