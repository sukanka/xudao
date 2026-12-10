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
        if updated_provider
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
            && group.members.len() == 1
            && group.empty_fallback.as_ref() == group.members.first()
        {
            inputs
                .groups_without_static_members
                .insert(group.name.clone());
        } else {
            inputs.groups_without_static_members.remove(&group.name);
        }
        if group.kind != GroupKind::Select {
            continue;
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

/// The expanded order already includes provider filters and name overrides.
pub(crate) fn bootstrap_expanded_groups(
    text: &str,
    config: &Config,
    inputs: &ProviderInputs,
    selections: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, ProxyGroup>, ConfigError> {
    let document: Value = serde_yaml_ng::from_str(text)?;
    let Some(groups) = document.get("proxy-groups").and_then(Value::as_sequence) else {
        return Ok(BTreeMap::new());
    };
    Ok(groups
        .iter()
        .filter_map(|raw| {
            let group = config.groups.get(raw.get("name")?.as_str()?)?;
            if group.kind != GroupKind::Select
                || inputs.groups_without_static_members.contains(&group.name)
            {
                return None;
            }
            let configured = raw.get("default-selected").and_then(Value::as_str);
            let saved = selections.get(&group.name.to_ascii_lowercase());
            let pending = group
                .providers
                .iter()
                .any(|name| inputs.is_deferred(ProviderSource::Proxy, name));
            let member = |choice: &str| {
                group
                    .members
                    .iter()
                    .find(|name| name.eq_ignore_ascii_case(choice))
            };
            let selected = match (saved.map(String::as_str), configured) {
                (Some(saved), _) if pending || member(saved).is_some() => member(saved),
                (_, Some(default)) if pending || member(default).is_some() => member(default),
                _ => {
                    let first = group.members.first()?;
                    if pending
                        && raw
                            .get("proxies")
                            .and_then(Value::as_sequence)
                            .is_none_or(Vec::is_empty)
                        && group
                            .providers
                            .iter()
                            .take_while(|name| {
                                !config
                                    .proxy_providers
                                    .get(*name)
                                    .is_some_and(|provider| provider.nodes.contains(first))
                            })
                            .any(|name| inputs.is_deferred(ProviderSource::Proxy, name))
                    {
                        return None;
                    }
                    Some(first)
                }
            }?;
            // Selection guards can append REJECT to an expanded list. A choice
            // can only use it here if it was also an original explicit member.
            if selected == REJECT
                && inputs.guarded_selections.contains_key(&group.name)
                && !raw
                    .get("proxies")
                    .and_then(Value::as_sequence)
                    .is_some_and(|members| {
                        members.iter().any(|name| {
                            name.as_str()
                                .is_some_and(|name| name.eq_ignore_ascii_case(REJECT))
                        })
                    })
            {
                return None;
            }
            Some((
                group.name.clone(),
                ProxyGroup::new(&group.name, GroupKind::Select, vec![selected.clone()]),
            ))
        })
        .collect())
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
    /// Whether a cold DNS selector follows the startup projection to an omitted group.
    #[doc(hidden)]
    pub fn startup_dns_route_pending(&self, selector: &str) -> bool {
        !self.startup_pending_dns_groups.is_empty()
            && matches!(
                bootstrap_route(self, selector),
                Ok(BootstrapRoute::PendingDnsGroup)
            )
    }

    /// Validate download routes after expanding proxy providers and groups.
    pub fn validate_provider_routes(&self) -> Result<(), ConfigError> {
        let specs = self
            .proxy_providers
            .iter()
            .map(|(name, p)| (ProviderSource::Proxy, name, p.kind, p.proxy.as_deref()))
            .chain(
                self.rule_provider_caches
                    .iter()
                    .map(|(name, p)| (ProviderSource::Rule, name, p.kind, p.proxy.as_deref())),
            );
        let mut specs = specs.filter(|spec| spec.3.is_some()).peekable();
        if specs.peek().is_none() {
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
        routes.extend(self.outbounds.iter().map(|(name, outbound)| {
            let key = name.to_ascii_lowercase();
            let owner = owners.get(&key).copied();
            let reject = matches!(outbound, crate::Outbound::Reject);
            (key, Route::Outbound { owner, reject })
        }));

        let inputs = self.provider_source.as_ref().map(|source| &source.inputs);
        let mut checked = BTreeSet::new();
        let mut roots = Vec::new();
        let mut parents = BTreeMap::<_, Vec<_>>::new();
        let mut viable = Vec::new();
        for (kind, name, source, selector) in specs {
            validate_selector(kind.label(), name, source, selector)?;
            let Some(selector) = selector else { continue };
            let context = format!("{} `{name}` download selector `{selector}`", kind.label());
            let selected = route_dependency(&routes, selector, &context)?;
            let start = match kind {
                ProviderSource::Proxy => Dependency::Provider(name),
                ProviderSource::Rule => selected,
            };
            let mut stack = vec![start];
            while let Some(node) = stack.pop() {
                if !checked.insert(node) {
                    continue;
                }
                let mut dependencies = Vec::new();
                match node {
                    Dependency::Provider(name) => {
                        let provider = self.proxy_providers.get(name).ok_or_else(|| {
                            ConfigError::Invalid(format!(
                                "{context} depends on unknown proxy provider `{name}` [provider-route-unknown]"
                            ))
                        })?;
                        if let Some(selector) = provider.proxy.as_deref() {
                            let selected = route_dependency(&routes, selector, &context)?;
                            if !provider.nodes.is_empty() && fixed_reject(&routes, selected, inputs)
                            {
                                viable.push(node);
                            } else {
                                dependencies.push(selected);
                            }
                        } else {
                            viable.push(node);
                        }
                    }
                    Dependency::Route(key) => match routes.get(key).copied() {
                        Some(Route::Group(group)) => {
                            let waiting = awaiting_group_members(group, inputs);
                            let members: &[String] = if waiting {
                                &[]
                            } else if group.kind == GroupKind::Select {
                                group
                                    .default_member()
                                    .or_else(|| group.members.first())
                                    .map_or(&[], std::slice::from_ref)
                            } else {
                                &group.members
                            };
                            for member in members {
                                dependencies.push(route_dependency(&routes, member, &context)?);
                            }
                            if let Some(inputs) = inputs
                                && (waiting || group.kind != GroupKind::Select)
                            {
                                for name in &group.providers {
                                    if inputs.is_deferred(ProviderSource::Proxy, name) {
                                        dependencies.push(Dependency::Provider(name));
                                    }
                                }
                            }
                        }
                        Some(Route::Outbound { owner, reject }) => {
                            if !reject {
                                if let Some(owner) = owner {
                                    dependencies.push(Dependency::Provider(owner));
                                } else {
                                    viable.push(node);
                                }
                            }
                        }
                        None => {
                            return Err(ConfigError::Invalid(format!(
                                "{context} references unknown outbound or group `{key}` [provider-route-unknown]"
                            )));
                        }
                    },
                }
                for dependency in dependencies {
                    parents.entry(dependency).or_default().push(node);
                    stack.push(dependency);
                }
            }
            roots.push((start, selected, context));
        }

        // Select groups have one fixed edge. A health or load-balancing group
        // needs an independent path, even when some of its branches loop back
        // to the requesting provider. Walk back from independent outbounds.
        let mut reachable = BTreeSet::new();
        while let Some(node) = viable.pop() {
            if reachable.insert(node)
                && let Some(parents) = parents.remove(&node)
            {
                viable.extend(parents);
            }
        }
        for (start, selected, context) in roots {
            if !reachable.contains(&start) && !fixed_reject(&routes, selected, inputs) {
                return Err(ConfigError::Invalid(format!(
                    "{context} has no independent usable outbound [provider-route-cycle]"
                )));
            }
        }
        Ok(())
    }
}

fn awaiting_group_members(group: &ProxyGroup, inputs: Option<&ProviderInputs>) -> bool {
    inputs.is_some_and(|inputs| {
        inputs.groups_without_static_members.contains(&group.name)
            || inputs
                .guarded_selections
                .get(&group.name)
                .is_some_and(|choice| {
                    !group
                        .members
                        .iter()
                        .any(|member| member.eq_ignore_ascii_case(&choice.member))
                })
    })
}

#[derive(Clone, Copy)]
enum Route<'a> {
    Group(&'a ProxyGroup),
    Outbound {
        owner: Option<&'a str>,
        reject: bool,
    },
}

// A statically chosen REJECT is a valid explicit policy. It cannot ground a
// health group's dependency on an otherwise unavailable subscription.
fn fixed_reject<'a>(
    routes: &'a BTreeMap<String, Route<'a>>,
    mut node: Dependency<'a>,
    inputs: Option<&ProviderInputs>,
) -> bool {
    for _ in 0..=16 {
        let Dependency::Route(key) = node else {
            return false;
        };
        match routes.get(key).copied() {
            Some(Route::Outbound {
                owner: None,
                reject,
            }) => return reject,
            Some(Route::Group(group))
                if group.kind == GroupKind::Select && !awaiting_group_members(group, inputs) =>
            {
                let Some(member) = group.default_member().or_else(|| group.members.first()) else {
                    return false;
                };
                let Ok(next) = route_dependency(routes, member, "") else {
                    return false;
                };
                node = next;
            }
            _ => return false,
        }
    }
    false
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
    match bootstrap_route(config, selector)? {
        BootstrapRoute::Outbound(name) => Ok(Some(name)),
        BootstrapRoute::PendingDnsGroup | BootstrapRoute::Unavailable => Ok(None),
    }
}

enum BootstrapRoute<'a> {
    Outbound(&'a str),
    PendingDnsGroup,
    Unavailable,
}

fn bootstrap_route<'a>(
    config: &'a Config,
    selector: &str,
) -> Result<BootstrapRoute<'a>, ConfigError> {
    let mut current = selector;
    let mut visited = BTreeSet::new();
    for _ in 0..=16 {
        if let Some((name, _)) = config
            .outbounds
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(current))
        {
            return Ok(BootstrapRoute::Outbound(name));
        }
        let Some((name, group)) = config
            .groups
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(current))
        else {
            if config
                .startup_pending_dns_groups
                .contains(&current.to_ascii_lowercase())
            {
                return Ok(BootstrapRoute::PendingDnsGroup);
            }
            return Ok(BootstrapRoute::Unavailable);
        };
        if !visited.insert(name) {
            return Err(ConfigError::Invalid(format!(
                "download selector `{selector}` has a group cycle involving `{name}` [provider-route-cycle]"
            )));
        }
        let Some(member) = group.members.first() else {
            return Ok(BootstrapRoute::Unavailable);
        };
        current = member;
    }
    Ok(BootstrapRoute::Unavailable)
}
