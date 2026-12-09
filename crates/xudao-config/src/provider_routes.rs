use std::collections::{BTreeMap, BTreeSet};

use crate::{Config, ConfigError, ProxyGroup, ProxyProviderKind};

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
                            for member in &group.members {
                                stack.push((route_dependency(&routes, member, &context)?, false));
                            }
                            for provider in &group.providers {
                                stack.push((Dependency::Provider(provider), false));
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
