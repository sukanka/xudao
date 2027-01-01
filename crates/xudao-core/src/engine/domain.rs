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

/// Why rule policy evaluation paused before a decision.
enum PolicyBreak {
    Process,
    Resolve { index: usize, fail_closed: bool },
}

struct PolicyState<'a> {
    ingress: xudao_rules::IngressFacts<'a>,
    skipped: &'a mut bool,
    admission: Option<&'a Selections>,
}

// SOCKS can carry an IP in a domain field. Recognize the same literals as
// the dialer before checking fake-IP mappings or accepting an explicit name.
#[cfg(target_os = "linux")]
fn canonical_target(mut target: Target) -> Target {
    if let Some(host) = target.domain() {
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = host.trim_end_matches('.').parse::<IpAddr>() {
            target.host = TargetHost::Ip(ip);
        }
    }
    target
}

/// The advertised routing name can differ from both the original and dial targets.
pub(super) struct FlowTarget {
    pub(super) target: Target,
    original_ip: Option<IpAddr>,
    pub(super) host: Option<String>,
    quic_host_eligible: bool,
    /// The original destination was an authoritative Fake-IP reverse mapping,
    /// so a separate numeric wire target may be resolved after admission.
    /// Cleared once policy attempts a destination rule lookup, whether that
    /// attempt succeeds or misses, so the name is never resolved twice.
    pub(super) wire_target: bool,
    #[cfg(target_os = "linux")]
    domain: DomainMetadata,
}

/// Drop the DNS snapshot at admission, even for a long-lived UDP flow.
pub(super) struct Lookup {
    pub(super) flow: FlowTarget,
    /// The explicit site admitted by the client before a configured alias
    /// rewrote the routing name. The exact UDP/443 fallback compares this
    /// site, so an alias destination never suppresses a flow named otherwise.
    exact_site: Option<String>,
    configured_ip: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    dns: DomainCandidates,
    // Sniff eligibility and route selection must agree across a first-payload wait.
    #[cfg(target_os = "linux")]
    mode: Mode,
    rewrite: bool,
}

impl EngineState {
    fn configured_host<'a>(
        &'a self,
        name: &'a str,
    ) -> Result<(&'a str, Option<IpAddr>), ProxyError> {
        let dns = &self.config.dns;
        if !dns.use_hosts || (dns.hosts.is_empty() && dns.host_aliases.is_empty()) {
            return Ok((name, None));
        }
        let (host, address) = self.resolver.explicit_host(name);
        if address.is_some_and(|ip| self.resolver.is_fake_ip(ip)) {
            return Err(ProxyError::Protocol(
                "configured host points to a fake IP".into(),
            ));
        }
        Ok((host, address))
    }

    pub(super) fn lookup_target(&self, target: Target) -> Result<Lookup, ProxyError> {
        #[cfg(target_os = "linux")]
        let target = canonical_target(target);
        let original_ip = target.ip();
        let mut target = target;
        let mut configured_ip = None;
        let mut exact_site = None;
        if let TargetHost::Domain(name) = &mut target.host {
            let (host, address) = self.configured_host(name)?;
            if host != name {
                let substituted = host.to_owned();
                exact_site = Some(std::mem::replace(name, substituted));
            }
            configured_ip = address;
        }
        let (target, host) = self.map_target(target)?;
        // An authoritative Fake-IP reverse mapping is the only origin that may
        // resolve a separate numeric wire target later: the target was an IP,
        // the resolver mapped it to its domain, and no sniff was involved. This
        // is captured before a rewrite, forced DNS association or SNI.
        let wire_target = original_ip.is_some() && target.domain().is_some();
        // Capture explicit and fake-IP names before a forced DNS lookup can
        // supply the last name seen on a shared IP outside Linux.
        let quic_host_eligible = host.is_some();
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
            exact_site,
            configured_ip,
            flow: FlowTarget {
                target,
                original_ip,
                host,
                quic_host_eligible,
                wire_target,
                #[cfg(target_os = "linux")]
                domain,
            },
            #[cfg(target_os = "linux")]
            dns,
            #[cfg(target_os = "linux")]
            mode: self.mode(),
            rewrite: false,
        })
    }

    pub(super) fn sniff_protocols(
        &self,
        lookup: &Lookup,
        network: Network,
        source: IpAddr,
    ) -> Option<Vec<SniffProtocol>> {
        let sniffer = self.sniffer.as_ref()?;
        if lookup.flow.host.is_some() {
            return None;
        }
        #[cfg(target_os = "linux")]
        if sniffer.force_dns_mapping() {
            match lookup.dns {
                DomainCandidates::Unique(_) => return None,
                DomainCandidates::Ambiguous { .. } if lookup.mode != Mode::Rule => return None,
                _ => {}
            }
        }
        sniffer.protocols_for_port(
            lookup.flow.target.port,
            network,
            source,
            lookup.flow.original_ip,
        )
    }

    /// A different QUIC connection can reuse a suppressed real-IP tuple. Only
    /// an accepted SNI for a different host warrants a fresh rule decision.
    pub(super) fn new_quic_host(
        &self,
        target: &Target,
        host: &str,
        packet: &[u8],
        source: IpAddr,
    ) -> Option<(Lookup, Sniffed)> {
        let sniffer = self.sniffer.as_ref()?;
        let protocols =
            sniffer.protocols_for_port(target.port, Network::Udp, source, target.ip())?;
        let found = sniff::sniff_udp(packet, &protocols)?;
        if found.protocol != SniffProtocol::Quic
            || found.domain == host
            || sniffer.is_skipped(&found.domain)
        {
            return None;
        }
        // Bare retries and excluded destinations stop before this lookup.
        // Only an accepted SNI needs fresh DNS evidence for the new admission.
        let lookup = self.lookup_target(target.clone()).ok()?;
        self.sniff_protocols(&lookup, Network::Udp, source)?;
        Some((lookup, found))
    }

    pub(super) async fn sniff_tcp(
        &self,
        lookup: &Lookup,
        stream: &mut dyn xudao_proxy::PeekableStream,
        source: IpAddr,
    ) -> Option<Sniffed> {
        let protocols = self.sniff_protocols(lookup, Network::Tcp, source)?;
        sniff::sniff_stream(stream, &protocols, sniff::DEFAULT_TIMEOUT).await
    }

    /// Reject a new application UDP/443 flow for a configured exact site when
    /// the routing name is authoritative: an explicit domain target or a fake-IP
    /// mapping. Sniffed and inferred names never qualify. The reject happens
    /// before policy matching, route selection, probes, counters or UDP health.
    #[cfg(target_os = "linux")]
    fn blocks_udp_443(&self, lookup: &Lookup, network: Network) -> bool {
        if self.config.routing.block_udp_443_domains.is_empty()
            || network != Network::Udp
            || lookup.flow.target.port != 443
            || lookup.mode != Mode::Rule
            || !self.ordinary_daemon()
            || lookup.flow.domain.status != DomainStatus::Known
            || !matches!(
                lookup.flow.domain.source,
                DomainSource::ExplicitProxy | DomainSource::FakeIp
            )
        {
            return false;
        }
        let Some(host) = lookup.exact_site.as_deref().or(lookup.flow.host.as_deref()) else {
            return false;
        };
        let host = host.strip_suffix('.').unwrap_or(host);
        self.config
            .routing
            .block_udp_443_domains
            .iter()
            .any(|blocked| {
                blocked
                    .strip_suffix('.')
                    .unwrap_or(blocked)
                    .eq_ignore_ascii_case(host)
            })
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
            flow.quic_host_eligible = found.protocol == SniffProtocol::Quic;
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
                flow.quic_host_eligible = !self.config.routing.strict;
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

    #[cfg(test)]
    pub(super) async fn select_flow<'a>(
        &'a self,
        lookup: Lookup,
        sniffed: Option<Sniffed>,
        meta: &mut ConnectionMeta,
        network: Network,
    ) -> Result<(FlowTarget, Route<'a>), ProxyError> {
        self.select_flow_with_ingress(lookup, sniffed, meta, network, &IngressMetadata::default())
            .await
    }

    pub(super) async fn select_flow_with_ingress<'a>(
        &'a self,
        mut lookup: Lookup,
        sniffed: Option<Sniffed>,
        meta: &mut ConnectionMeta,
        network: Network,
        ingress: &IngressMetadata,
    ) -> Result<(FlowTarget, Route<'a>), ProxyError> {
        #[cfg(target_os = "linux")]
        if self.blocks_udp_443(&lookup, network) {
            return Err(ProxyError::Rejected);
        }
        self.resolve_domain(&mut lookup, sniffed);
        if lookup.rewrite
            && let Some(host) = lookup.flow.host.as_deref()
        {
            // Keep the observed HTTP Host or SNI for domain rules, even
            // when a configured alias supplies a numeric dial target.
            lookup.configured_ip = self.configured_host(host)?.1;
        }
        #[cfg(target_os = "linux")]
        let mode = lookup.mode;
        #[cfg(not(target_os = "linux"))]
        let mode = self.mode();
        if self.process_resolution == FindProcessMode::Always {
            self.enrich_process(meta, network).await;
        }
        let udp_admission = (network == Network::Udp && self.has_udp_disabled)
            .then(|| self.group_selection.load_full());
        let mut skipped_any = false;
        let mut policy_state = PolicyState {
            ingress: xudao_rules::IngressFacts {
                inbound_type: (ingress.inbound_type != InboundType::Unknown)
                    .then(|| ingress.inbound_type.as_str()),
                in_user: ingress.user(),
                dscp: ingress.dscp,
                mac: ingress.mac,
            },
            skipped: &mut skipped_any,
            admission: udp_admission.as_deref(),
        };
        let policy = if mode == Mode::Rule {
            let mut defer = self.process_resolution == FindProcessMode::Strict
                && meta.process.is_none()
                && meta.client_remote.is_some();
            let mut ordered = xudao_rules::OrderedMatch {
                allow_ip: true,
                // Always and Off already ran or skipped process lookup before
                // admission; only strict deferral may request it later.
                process_ready: !defer,
                ..xudao_rules::OrderedMatch::default()
            };
            // At most one destination lookup happens for a flow. A failed
            // attempt is remembered so a reached IP-ASN demand keeps its
            // fail-closed outcome instead of falling through to a later rule.
            let mut attempted = false;
            loop {
                #[cfg(target_os = "linux")]
                let result = self.domain_policy(
                    &mut lookup,
                    meta,
                    network,
                    defer,
                    &mut ordered,
                    &mut policy_state,
                );
                #[cfg(not(target_os = "linux"))]
                let result = self.ordinary_policy(
                    &lookup,
                    meta,
                    network,
                    defer,
                    &mut ordered,
                    &mut policy_state,
                );
                match result {
                    Continue(policy) => break policy,
                    Break(PolicyBreak::Process) => {
                        self.enrich_process(meta, network).await;
                        defer = false;
                        ordered.process_ready = true;
                        ordered.start = 0;
                    }
                    Break(PolicyBreak::Resolve { index, fail_closed }) => {
                        if attempted {
                            if fail_closed {
                                return Err(ip_asn_resolution_failed());
                            }
                            ordered.allow_ip = false;
                            ordered.start = index;
                            continue;
                        }
                        attempted = true;
                        // A rule-triggered lookup consumes the one numeric
                        // opportunity for this flow, even when it fails: a later
                        // non-strict miss must not start a second protected
                        // Hysteria2 wire lookup for the same name.
                        lookup.flow.wire_target = false;
                        let host = lookup
                            .flow
                            .host
                            .clone()
                            .or_else(|| lookup.flow.target.domain().map(str::to_owned));
                        let address = match host.as_deref() {
                            None => None,
                            Some(host) => match self.resolve_rule_ip(host).await {
                                Ok(address) => address,
                                Err(_) if fail_closed => {
                                    return Err(ip_asn_resolution_failed());
                                }
                                // A protected socket failure must never degrade
                                // into a silent miss; strict DNS fails closed.
                                Err(error)
                                    if self.config.dns.strict
                                        || matches!(
                                            error,
                                            ProxyError::Protect(_) | ProxyError::SocketMark(_)
                                        ) =>
                                {
                                    return Err(error);
                                }
                                // An ordinary failure follows mihomo's single
                                // attempt and becomes a miss.
                                Err(_) => None,
                            },
                        };
                        let Some(address) = address else {
                            if fail_closed {
                                return Err(ip_asn_resolution_failed());
                            }
                            if self.config.dns.strict {
                                return Err(strict_resolution_miss());
                            }
                            // One attempt per flow: later predicates reuse the
                            // failed state instead of issuing another query.
                            ordered.ip_failed = true;
                            ordered.allow_ip = false;
                            ordered.start = index;
                            continue;
                        };
                        ordered.memo = Some(address);
                        ordered.start = index;
                        ordered.allow_ip = false;
                    }
                }
            }
        } else {
            None
        };
        if policy.is_none() && *policy_state.skipped {
            // Matched targets were all ineligible for this UDP flow. Do not
            // manufacture a DIRECT policy when no explicit rule remains.
            return Err(ProxyError::Protocol(
                "no eligible rule remained after skipping UDP-disabled targets".to_string(),
            ));
        }
        let mut flow = lookup.flow;
        if lookup.rewrite
            && let Some(host) = &flow.host
        {
            flow.target = Target::new(TargetHost::Domain(host.clone()), flow.target.port)?;
        }
        // Filtering used this exact snapshot. Hold the selector-write fence
        // through the synchronous dispatch and reject a different revision, so
        // planning cannot pick a choice no admitted revision allowed.
        let admission_guard = match udp_admission.as_ref() {
            Some(admitted) => {
                let guard = self.generation_active.read().map_err(|_| {
                    ProxyError::Protocol("UDP selection fence is poisoned".to_string())
                })?;
                if !Arc::ptr_eq(admitted, &self.group_selection.load_full()) {
                    return Err(ProxyError::Protocol(
                        "UDP selection changed during admission".to_string(),
                    ));
                }
                Some(guard)
            }
            None => None,
        };
        let keys = self.balance_keys(flow.host.as_deref(), flow.target.ip(), meta, ingress);
        let route = self
            .resolve_policy_keyed(mode, &flow.target, network, policy, Some(keys))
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
        drop(admission_guard);
        // DIRECT resolves the name against the complete address list so it
        // retains its normal family selection and connection retries.
        if let Some(address) = lookup.configured_ip
            && !matches!(
                route.outbound,
                ProxyOutbound::Direct | ProxyOutbound::Reject
            )
        {
            flow.target.host = TargetHost::Ip(address);
        }
        Ok((flow, route))
    }

    /// Resolve one application destination through the normal target policy.
    ///
    /// The configured target resolver is reused, so nameserver policy, strict
    /// DNS and socket protection apply exactly as they do for a proxied dial.
    /// The endpoint-routing path is not involved and cannot recurse.
    async fn resolve_rule_ip(&self, host: &str) -> Result<Option<IpAddr>, ProxyError> {
        match self.resolver.resolve_proxy_target(host).await {
            Ok(addresses) => Ok(addresses
                .iter()
                .copied()
                .find(IpAddr::is_ipv4)
                .or_else(|| addresses.first().copied())),
            Err(error) => Err(proxy_dns_error(
                error,
                format_args!("destination rule match DNS lookup failed"),
            )),
        }
    }

    fn ordinary_policy<'a>(
        &'a self,
        lookup: &Lookup,
        meta: &ConnectionMeta,
        network: Network,
        defer: bool,
        ordered: &mut xudao_rules::OrderedMatch,
        policy: &mut PolicyState<'_>,
    ) -> ControlFlow<PolicyBreak, Option<(&'a str, String)>> {
        let flow = &lookup.flow;
        let mut tuple = Flow {
            ingress: policy.ingress,
            ..rule_flow(&flow.target, flow.host.as_deref(), meta, network)
        };
        // A rewrite discards the original IP and never triggers a DNS lookup.
        if lookup.rewrite {
            tuple.dst_ip = lookup.configured_ip;
            ordered.allow_ip = false;
        } else if let Some(address) = lookup.configured_ip {
            tuple.dst_ip = Some(address);
        }
        let skip_udp = policy.admission.is_some();
        let matched = if self.rules.needs_lazy_ip() {
            let step = if skip_udp {
                let (step, filtered) =
                    self.rules
                        .route_ordered_filtered(&tuple, ordered, |target| {
                            policy
                                .admission
                                .is_some_and(|selected| self.udp_subtree_eligible(target, selected))
                        });
                *policy.skipped |= filtered;
                step
            } else {
                self.rules.route_ordered(&tuple, ordered)
            };
            match step {
                xudao_rules::RouteStep::Matched(rule) => Some(rule),
                xudao_rules::RouteStep::NoMatch => None,
                xudao_rules::RouteStep::NeedsProcess { .. } => {
                    return Break(PolicyBreak::Process);
                }
                xudao_rules::RouteStep::NeedsIp { index, fail_closed } => {
                    return Break(PolicyBreak::Resolve { index, fail_closed });
                }
            }
        } else if defer {
            if skip_udp {
                let (result, filtered) =
                    self.rules.match_until_process_filtered(&tuple, |target| {
                        policy
                            .admission
                            .is_some_and(|selected| self.udp_subtree_eligible(target, selected))
                    });
                *policy.skipped |= filtered;
                result.map_break(|_| PolicyBreak::Process)?
            } else {
                self.rules
                    .match_until_process(&tuple)
                    .map_break(|_| PolicyBreak::Process)?
            }
        } else if skip_udp {
            let (result, filtered) = self.rules.route_with_rule_filtered(&tuple, |target| {
                policy
                    .admission
                    .is_some_and(|selected| self.udp_subtree_eligible(target, selected))
            });
            *policy.skipped |= filtered;
            result.map(|(_, rule)| rule)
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
        ordered: &mut xudao_rules::OrderedMatch,
        policy: &mut PolicyState<'_>,
    ) -> ControlFlow<PolicyBreak, Option<(&'a str, String)>> {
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
                lookup.configured_ip = None;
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
            _ => {
                return self.ordinary_policy(lookup, meta, network, defer, ordered, policy);
            }
        };
        let tuple = Flow {
            ingress: policy.ingress,
            ..rule_flow(&flow.target, None, meta, network)
        };
        let skip_udp = policy.admission.is_some();
        let decision = if skip_udp {
            match &lookup.dns {
                DomainCandidates::Ambiguous {
                    names,
                    overflow: false,
                } if flow.domain.status == DomainStatus::Ambiguous && !config.strict => {
                    let (decision, filtered) = self.rules.match_domain_candidates_filtered(
                        &tuple,
                        names,
                        defer,
                        |target| {
                            policy
                                .admission
                                .is_some_and(|selected| self.udp_subtree_eligible(target, selected))
                        },
                    );
                    *policy.skipped |= filtered;
                    decision.map_break(|_| PolicyBreak::Process)?
                }
                _ => {
                    let (decision, filtered) =
                        self.rules
                            .match_unknown_domain_filtered(&tuple, defer, |target| {
                                policy.admission.is_some_and(|selected| {
                                    self.udp_subtree_eligible(target, selected)
                                })
                            });
                    *policy.skipped |= filtered;
                    decision.map_break(|_| PolicyBreak::Process)?
                }
            }
        } else {
            match &lookup.dns {
                DomainCandidates::Ambiguous {
                    names,
                    overflow: false,
                } if flow.domain.status == DomainStatus::Ambiguous && !config.strict => self
                    .rules
                    .match_domain_candidates(&tuple, names, defer)
                    .map_break(|_| PolicyBreak::Process)?,
                _ => self
                    .rules
                    .match_unknown_domain(&tuple, defer)
                    .map_break(|_| PolicyBreak::Process)?,
            }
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
                    return self.ordinary_policy(lookup, meta, network, defer, ordered, policy);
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

/// An `IP-ASN` demand keeps its original fail-closed routing error.
fn ip_asn_resolution_failed() -> ProxyError {
    ProxyError::Protocol("destination resolution failed for IP-ASN rule [ip-asn-resolve]".into())
}

/// A plain destination predicate in strict DNS fails closed when the protected
/// target policy yields no address. The message stays free of the destination
/// name, matching the DNS redaction policy.
fn strict_resolution_miss() -> ProxyError {
    proxy_dns_error(
        xudao_dns::DnsError::Policy("strict rule match lookup returned no address"),
        format_args!("destination rule match DNS lookup failed"),
    )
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
    pub(super) fn quic_host(&self) -> Option<&str> {
        if !self.quic_host_eligible {
            return None;
        }
        #[cfg(target_os = "linux")]
        if self.domain.status != DomainStatus::Known {
            return None;
        }
        self.host.as_deref()
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_eligibility_keeps_explicit_fake_ip_and_accepted_sni_names() {
        for force in [false, true] {
            let mut config = Config::default();
            config.dns.enable = true;
            config.dns.mode = ConfigDnsMode::FakeIp;
            config.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
            config.sniffer.enable = true;
            config.sniffer.force_dns_mapping = force;
            config.sniffer.skip_domain = vec!["skipped.test".into()];
            let state = Engine::new(config).unwrap().current();
            let resolve = |target, sniffed| {
                let mut lookup = state.lookup_target(target).unwrap();
                state.resolve_domain(&mut lookup, sniffed);
                lookup.flow
            };
            let explicit = Target::parse_authority("explicit.test:443").unwrap();
            assert_eq!(resolve(explicit, None).quic_host(), Some("explicit.test"));
            let fake = state.resolver.fake_ip_for("fake.test").unwrap();
            let target = Target::new(TargetHost::Ip(fake), 443).unwrap();
            assert_eq!(resolve(target, None).quic_host(), Some("fake.test"));

            let ip: IpAddr = "192.0.2.1".parse().unwrap();
            let target = Target::new(TargetHost::Ip(ip), 443).unwrap();
            for (protocol, name, expected) in [
                (SniffProtocol::Quic, "seen.test", Some("seen.test")),
                (SniffProtocol::Quic, "skipped.test", None),
                (SniffProtocol::Dns, "question.test", None),
            ] {
                let sniffed = Sniffed {
                    protocol,
                    domain: name.into(),
                    alpn: None,
                };
                assert_eq!(resolve(target.clone(), Some(sniffed)).quic_host(), expected);
            }
            state.shared.domain_map.insert(ip, "first.test", 60);
            state.shared.domain_map.insert(ip, "last.test", 60);
            let mapped = resolve(target, None);
            #[cfg(not(target_os = "linux"))]
            assert_eq!(mapped.host.as_deref(), Some("last.test"));
            assert_eq!(mapped.quic_host(), None);
        }
    }
}
