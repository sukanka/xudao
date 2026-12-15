use std::ops::ControlFlow::{self, Break, Continue};

#[cfg(target_os = "linux")]
use xudao_dns::DomainCandidates;
use xudao_proxy::sniff::{SniffProtocol, Sniffed};
#[cfg(target_os = "linux")]
use xudao_rules::DomainDecision;

use super::*;
use crate::tracker::TrackedConnection;
#[cfg(target_os = "linux")]
use crate::tracker::{DomainMetadata, DomainSource, DomainStatus};

// Programmatic builds bypass the parser's private routing validator. Check
// configured names before the runtime adds an implicit GLOBAL selector.
#[cfg(target_os = "linux")]
pub(super) fn validate_routing(config: &Config) -> Result<(), CoreError> {
    let routing = &config.routing;
    if routing.strict && routing.unknown_domain.is_none() {
        return Err(CoreError::InvalidConfig(
            "routing.strict requires routing.unknown_domain [routing-strict]".into(),
        ));
    }
    for (key, target) in [
        ("unknown_domain", &routing.unknown_domain),
        ("ambiguous_domain", &routing.ambiguous_domain),
        ("conflicting_metadata", &routing.conflicting_metadata),
    ] {
        let Some(target) = target else { continue };
        if target.trim().is_empty()
            || (config.resolve_outbound(target).is_none()
                && !config
                    .groups
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case(target)))
        {
            return Err(CoreError::InvalidConfig(format!(
                "routing.{key} must name a configured outbound or group [routing-target]"
            )));
        }
    }
    Ok(())
}

/// The advertised routing name can differ from both the original and dial targets.
pub(super) struct FlowTarget {
    pub(super) target: Target,
    original_ip: Option<IpAddr>,
    pub(super) host: Option<String>,
    #[cfg(target_os = "linux")]
    domain: DomainMetadata,
}

/// Drop the DNS snapshot at admission, even for a long-lived UDP flow.
pub(super) struct Lookup {
    pub(super) flow: FlowTarget,
    #[cfg(target_os = "linux")]
    dns: DomainCandidates,
    rewrite: bool,
}

impl EngineState {
    pub(super) fn lookup_target(&self, target: Target) -> Result<Lookup, ProxyError> {
        let original_ip = target.ip();
        let (target, host) = self.map_target(target)?;
        #[cfg(target_os = "linux")]
        let dns = target.ip().map_or(DomainCandidates::Unknown, |ip| {
            self.shared.domain_map.candidates(&ip)
        });
        #[cfg(not(target_os = "linux"))]
        let host = if self
            .sniffer
            .as_ref()
            .is_some_and(SnifferSettings::force_dns_mapping)
        {
            host.or_else(|| {
                target
                    .ip()
                    .and_then(|ip| self.shared.domain_map.lookup(&ip))
            })
        } else {
            host
        };
        #[cfg(target_os = "linux")]
        let domain = match (original_ip, &host) {
            (None, _) => known(DomainSource::ExplicitProxy),
            (Some(_), Some(_)) => known(DomainSource::FakeIp),
            _ => DomainMetadata::default(),
        };
        Ok(Lookup {
            flow: FlowTarget {
                target,
                original_ip,
                host,
                #[cfg(target_os = "linux")]
                domain,
            },
            #[cfg(target_os = "linux")]
            dns,
            rewrite: false,
        })
    }

    pub(super) fn sniff_protocols(
        &self,
        lookup: &Lookup,
        network: Network,
    ) -> Option<Vec<SniffProtocol>> {
        let sniffer = self.sniffer.as_ref()?;
        if lookup.flow.host.is_some() {
            return None;
        }
        #[cfg(target_os = "linux")]
        if sniffer.force_dns_mapping() && matches!(lookup.dns, DomainCandidates::Unique(_)) {
            return None;
        }
        sniffer.protocols_for_port(lookup.flow.target.port, network)
    }

    pub(super) async fn sniff_tcp(
        &self,
        lookup: &Lookup,
        stream: &mut dyn xudao_proxy::PeekableStream,
    ) -> Option<Sniffed> {
        let protocols = self.sniff_protocols(lookup, Network::Tcp)?;
        sniff::sniff_stream(stream, &protocols, sniff::DEFAULT_TIMEOUT).await
    }

    fn resolve_domain(&self, lookup: &mut Lookup, sniffed: Option<Sniffed>) {
        let flow = &mut lookup.flow;
        if flow.host.is_some() {
            return;
        }
        if let Some(sniffer) = &self.sniffer
            && let Some(found) = sniffed
            && !sniffer.is_skipped(&found.domain)
        {
            lookup.rewrite = sniffer.override_destination(found.protocol);
            #[cfg(target_os = "linux")]
            {
                flow.domain = sniff_metadata(&found, &lookup.dns);
            }
            flow.host = Some(found.domain);
            return;
        }
        #[cfg(target_os = "linux")]
        match &mut lookup.dns {
            DomainCandidates::Unknown => {}
            DomainCandidates::Unique(name) => {
                flow.host = Some(std::mem::take(name));
                flow.domain = known(DomainSource::DnsAssociation);
            }
            DomainCandidates::Ambiguous { .. } => {
                flow.domain = DomainMetadata {
                    source: DomainSource::DnsAssociation,
                    status: DomainStatus::Ambiguous,
                };
            }
        }
        #[cfg(not(target_os = "linux"))]
        if !self
            .sniffer
            .as_ref()
            .is_some_and(SnifferSettings::force_dns_mapping)
        {
            flow.host = flow
                .target
                .ip()
                .and_then(|ip| self.shared.domain_map.lookup(&ip));
        }
    }

    pub(super) async fn select_flow<'a>(
        &'a self,
        mut lookup: Lookup,
        sniffed: Option<Sniffed>,
        meta: &mut ConnectionMeta,
        network: Network,
    ) -> Result<(FlowTarget, Route<'a>), ProxyError> {
        self.resolve_domain(&mut lookup, sniffed);
        let mode = self.mode();
        if self.process_resolution == FindProcessMode::Always {
            self.enrich_process(meta, network).await;
        }
        let policy = if mode == Mode::Rule {
            let mut defer = self.process_resolution == FindProcessMode::Strict
                && meta.process.is_none()
                && meta.client_remote.is_some();
            loop {
                #[cfg(target_os = "linux")]
                let result = self.domain_policy(&mut lookup, meta, network, defer);
                #[cfg(not(target_os = "linux"))]
                let result = self.ordinary_policy(&lookup, meta, network, defer);
                match result {
                    Continue(policy) => break policy,
                    Break(()) => {
                        self.enrich_process(meta, network).await;
                        defer = false;
                    }
                }
            }
        } else {
            None
        };
        let mut flow = lookup.flow;
        if lookup.rewrite
            && let Some(host) = &flow.host
        {
            flow.target = Target::new(TargetHost::Domain(host.clone()), flow.target.port)?;
        }
        let route = self
            .resolve_policy(mode, &flow.target, network, policy)
            .inspect_err(|error| {
                if network == Network::Tcp {
                    log_tcp_failure(
                        meta.source,
                        TcpTarget(&flow.target),
                        None,
                        error,
                        "TCP route selection failed",
                    );
                }
            })?;
        Ok((flow, route))
    }

    fn ordinary_policy<'a>(
        &'a self,
        lookup: &Lookup,
        meta: &ConnectionMeta,
        network: Network,
        defer: bool,
    ) -> ControlFlow<(), Option<(&'a str, String)>> {
        let flow = &lookup.flow;
        let mut tuple = rule_flow(&flow.target, flow.host.as_deref(), meta, network);
        // Ordinary HTTP/TLS overrides match the same domain-only tuple as the dialer.
        if lookup.rewrite {
            tuple.dst_ip = None;
        }
        let matched = if defer {
            self.rules.match_until_process(&tuple).map_break(|_| ())?
        } else {
            self.rules.route_with_rule(&tuple).map(|(_, rule)| rule)
        };
        Continue(matched.map(|rule| (rule.target(), describe_rule(rule))))
    }

    #[cfg(target_os = "linux")]
    fn domain_policy<'a>(
        &'a self,
        lookup: &mut Lookup,
        meta: &ConnectionMeta,
        network: Network,
        defer: bool,
    ) -> ControlFlow<(), Option<(&'a str, String)>> {
        let flow = &mut lookup.flow;
        let config = &self.config.routing;
        let unknown = config
            .unknown_domain
            .as_deref()
            .map(|name| (name, "UnknownDomain"));
        let fallback = match flow.domain.status {
            DomainStatus::Conflict if config.conflicting_metadata.is_some() => {
                // A definite IP policy authorizes only the original destination.
                lookup.rewrite = false;
                config
                    .conflicting_metadata
                    .as_deref()
                    .map(|name| (name, "ConflictingMetadata"))
            }
            DomainStatus::Unknown if unknown.is_some() => unknown,
            DomainStatus::Known
                if config.strict && flow.domain.source == DomainSource::DnsAssociation =>
            {
                unknown
            }
            DomainStatus::Ambiguous => config
                .ambiguous_domain
                .as_deref()
                .map(|name| (name, "AmbiguousDomain"))
                .or(unknown),
            _ => return self.ordinary_policy(lookup, meta, network, defer),
        };
        let tuple = rule_flow(&flow.target, None, meta, network);
        let decision = match &lookup.dns {
            DomainCandidates::Ambiguous {
                names,
                overflow: false,
            } if flow.domain.status == DomainStatus::Ambiguous && !config.strict => {
                self.rules.match_domain_candidates(&tuple, names, defer)?
            }
            _ => self.rules.match_unknown_domain(&tuple, defer)?,
        };
        let policy = match decision {
            DomainDecision::Certain(rule) => (rule.target(), describe_rule(rule)),
            DomainDecision::Consensus(name) => (name, "DomainConsensus".into()),
            DomainDecision::NoMatch => return Continue(None),
            DomainDecision::Uncertain => {
                if flow.domain.status == DomainStatus::Known {
                    flow.domain.status = DomainStatus::Unknown;
                    flow.host = None;
                }
                let Some((name, reason)) = fallback else {
                    return self.ordinary_policy(lookup, meta, network, defer);
                };
                return Continue(Some((name, reason.into())));
            }
        };
        if flow.domain.status == DomainStatus::Ambiguous {
            flow.domain.status = DomainStatus::Consensus;
        }
        Continue(Some(policy))
    }
}

#[cfg(target_os = "linux")]
fn known(source: DomainSource) -> DomainMetadata {
    DomainMetadata {
        source,
        status: DomainStatus::Known,
    }
}

#[cfg(target_os = "linux")]
fn sniff_metadata(found: &Sniffed, dns: &DomainCandidates) -> DomainMetadata {
    let mut domain = known(match found.protocol {
        SniffProtocol::Http => DomainSource::HttpHost,
        SniffProtocol::Tls => DomainSource::TlsSni,
        SniffProtocol::Quic => DomainSource::QuicSni,
        SniffProtocol::Dns => return known(DomainSource::DnsQuestion),
    });
    let conflict = match dns {
        DomainCandidates::Unique(name) => name != &found.domain,
        DomainCandidates::Ambiguous {
            names,
            overflow: false,
        } => !names.is_empty() && !names.contains(&found.domain),
        _ => false,
    };
    if conflict {
        domain.status = DomainStatus::Conflict;
    }
    domain
}

impl FlowTarget {
    pub(super) fn track(
        &mut self,
        tracker: &Arc<Tracker>,
        route: &mut Route<'_>,
        meta: &ConnectionMeta,
        network: ConnectionNetwork,
        inbound_type: InboundType,
    ) -> Option<TrackedConnection> {
        let process = meta.process.as_deref();
        let info = ConnectionInfo {
            source: meta.source,
            inbound: meta.inbound.to_string(),
            inbound_port: meta.inbound_port,
            destination: self.target.authority(),
            host: match network {
                ConnectionNetwork::Tcp => self.host.take(),
                ConnectionNetwork::Udp => self.host.clone(),
            },
            destination_ip: self.original_ip,
            destination_port: self.target.port,
            outbound: route.outbound_name.to_string(),
            rule: route.rule.take(),
            uid: process.map(|process| process.uid),
            process_name: process
                .and_then(|process| process.name.as_deref())
                .map(str::to_string),
            process_path: process
                .and_then(|process| process.path.as_deref())
                .map(str::to_string),
        };
        let groups = std::mem::take(&mut route.groups);
        #[cfg(target_os = "linux")]
        return tracker.track_with_domain(info, network, inbound_type, groups, self.domain);
        #[cfg(not(target_os = "linux"))]
        tracker.track_with_inbound_type(info, network, inbound_type, groups)
    }
}
