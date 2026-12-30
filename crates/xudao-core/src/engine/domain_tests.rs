use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;

use xudao_config::{Inbound, InboundProtocols, PortRange, SnifferProtocol};
use xudao_datapath::process::SocketIdentity;
use xudao_proxy::sniff::{SniffProtocol, Sniffed};

use super::*;
use crate::tracker::{ConnectionRecord, DomainMetadata, DomainSource, DomainStatus};

const ADDRESS: &str = "192.0.2.1:443";

fn client_source() -> IpAddr {
    "192.0.2.2".parse().unwrap()
}

fn config(rules: &[&str]) -> Config {
    Config {
        rules: rules
            .iter()
            .map(|rule| Rule::parse_mihomo(rule).unwrap())
            .collect(),
        ..Config::default()
    }
}

fn sniffing(rules: &[&str]) -> Config {
    let mut config = config(rules);
    config.sniffer.enable = true;
    config.sniffer.parse_pure_ip = true;
    config.sniffer.override_destination = true;
    for protocol in [
        SnifferProtocol::Http,
        SnifferProtocol::Tls,
        SnifferProtocol::Quic,
        SnifferProtocol::Dns,
    ] {
        config
            .sniffer
            .protocols
            .insert(protocol, vec![PortRange::new(443, 443).unwrap()]);
    }
    config
}

fn state(config: Config, names: &[&str]) -> Arc<EngineState> {
    let state = Engine::new(config).unwrap().current();
    let address: SocketAddr = ADDRESS.parse().unwrap();
    for name in names {
        state.shared.domain_map.insert(address.ip(), *name, 60);
    }
    state
}

async fn record(
    state: &EngineState,
    authority: &str,
    network: Network,
    sniff: Option<SniffProtocol>,
) -> Arc<ConnectionRecord> {
    let target = Target::parse_authority(authority).unwrap();
    let lookup = state.lookup_target(target).unwrap();
    try_record(state, lookup, network, sniff).await.unwrap()
}

async fn try_record(
    state: &EngineState,
    lookup: domain::Lookup,
    network: Network,
    sniff: Option<SniffProtocol>,
) -> Result<Arc<ConnectionRecord>, ProxyError> {
    let mut meta = ConnectionMeta {
        inbound: "test".into(),
        inbound_port: 7890,
        source: "192.0.2.2:1234".parse().unwrap(),
        client_remote: Some(ADDRESS.parse().unwrap()),
        process: None,
    };
    let sniffed = sniff.map(|protocol| {
        assert!(
            state
                .sniff_protocols(&lookup, network, meta.source.ip())
                .unwrap()
                .contains(&protocol)
        );
        Sniffed {
            domain: "seen.test".into(),
            protocol,
            alpn: None,
        }
    });
    let (mut flow, mut route) = state
        .select_flow(lookup, sniffed, &mut meta, network)
        .await?;
    let network = match network {
        Network::Tcp => ConnectionNetwork::Tcp,
        Network::Udp => ConnectionNetwork::Udp,
    };
    let tracked = flow
        .track(
            &state.shared.tracker,
            &mut route,
            &meta,
            network,
            InboundType::Tun,
        )
        .unwrap();
    Ok(Arc::clone(tracked.record()))
}

async fn dns(state: &EngineState) -> Arc<ConnectionRecord> {
    record(state, ADDRESS, Network::Tcp, None).await
}

#[tokio::test]
async fn bare_ip_without_unknown_policy_keeps_ordinary_matching_and_lazy_lookup() {
    let resolver = Arc::new(Unavailable::default());
    let shared = Arc::new(SharedState {
        process_resolver: resolver.clone(),
        ..SharedState::new()
    });
    let config = config(&[
        "AND,((DOMAIN,a.test),(UID,1000)),DIRECT",
        "DOMAIN,a.test,DIRECT",
        "MATCH,DIRECT",
    ]);
    let state = Engine::with_shared(config, shared).unwrap().current();
    let result = dns(&state).await;
    assert_eq!(result.rule.as_deref(), Some("Match"));
    assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn definite_no_match_cannot_be_replaced_by_a_policy_or_missing_name() {
    let mut config = sniffing(&["NETWORK,udp,DIRECT"]);
    config.routing.unknown_domain = Some(DIRECT.into());
    config.routing.ambiguous_domain = Some(DIRECT.into());
    config.routing.conflicting_metadata = Some(DIRECT.into());
    let mut candidates = config.clone();
    // Both observed names miss, but an ordinary empty-domain evaluation would match.
    candidates.rules = vec![Rule::parse_mihomo("NOT,((DOMAIN-SUFFIX,test)),DIRECT").unwrap()];
    for (state, sniff) in [
        (state(config.clone(), &[]), None),
        (state(config, &["a.test"]), Some(SniffProtocol::Tls)),
        (state(candidates, &["a.test", "b.test"]), None),
    ] {
        let lookup = state
            .lookup_target(Target::parse_authority(ADDRESS).unwrap())
            .unwrap();
        let result = try_record(&state, lookup, Network::Tcp, sniff).await;
        assert!(
            matches!(result, Err(ProxyError::Protocol(message)) if message == format!("no rule matched target {ADDRESS}"))
        );
    }
}

#[tokio::test]
async fn quic_fallback_uses_only_a_known_application_host_even_when_dialing_an_ip() {
    for (names, protocol, strict, expected) in [
        (vec![], None, false, None),
        (vec!["mapped.test"], None, false, Some("mapped.test")),
        (vec!["mapped.test"], None, true, None),
        (vec!["a.test", "b.test"], None, false, None),
        (vec![], Some(SniffProtocol::Quic), true, Some("seen.test")),
        (vec!["other.test"], Some(SniffProtocol::Quic), false, None),
        (vec![], Some(SniffProtocol::Dns), false, None),
    ] {
        let mut config = if protocol.is_some() {
            sniffing(&["MATCH,DIRECT"])
        } else {
            config(&["MATCH,DIRECT"])
        };
        config.routing.strict = strict;
        config.routing.unknown_domain = strict.then(|| REJECT.into());
        let state = state(config, &names);
        let target = Target::parse_authority(ADDRESS).unwrap();
        let lookup = state.lookup_target(target).unwrap();
        let mut meta = ConnectionMeta {
            inbound: "test".into(),
            inbound_port: 7890,
            source: "192.0.2.2:1234".parse().unwrap(),
            client_remote: None,
            process: None,
        };
        let sniffed = protocol.map(|protocol| Sniffed {
            domain: "seen.test".into(),
            protocol,
            alpn: None,
        });
        let (flow, route) = state
            .select_flow(lookup, sniffed, &mut meta, Network::Udp)
            .await
            .unwrap();
        if strict && protocol.is_none() {
            // A certain rule can leave the DNS association visible for tracking.
            assert_eq!(route.outbound_name, DIRECT);
            assert_eq!(flow.host.as_deref(), Some("mapped.test"));
        }
        assert_eq!(
            flow.quic_host(),
            expected,
            "{names:?}, {protocol:?}, {strict}"
        );
    }
}

#[tokio::test]
async fn missing_domain_requires_an_uncertain_policy_for_fallback() {
    for (first, outbound, reason) in [
        ("DOMAIN,a.test,DIRECT", REJECT, "UnknownDomain"),
        ("IP-CIDR,192.0.2.0/24,DIRECT", DIRECT, "IPCIDR,192.0.2.0/24"),
        ("DOMAIN,a.test,REJECT", REJECT, "DomainConsensus"),
    ] {
        let mut config = config(&[first, "MATCH,REJECT"]);
        config.routing.unknown_domain = Some(REJECT.into());
        let result = dns(&state(config, &[])).await;
        assert_eq!(result.domain, DomainMetadata::default());
        assert!(result.host.is_none());
        assert_eq!(result.outbound, outbound);
        assert_eq!(result.rule.as_deref(), Some(reason));
    }
}

#[tokio::test]
async fn disagreement_falls_back_in_order_without_publishing_a_host() {
    for (ambiguous, unknown, outbound, reason) in [
        (Some(DIRECT), Some(REJECT), DIRECT, "AmbiguousDomain"),
        (None, Some(REJECT), REJECT, "UnknownDomain"),
        (None, None, DIRECT, "Match"),
    ] {
        let mut config = config(&["DOMAIN,a.test,REJECT", "MATCH,DIRECT"]);
        config.routing.ambiguous_domain = ambiguous.map(str::to_owned);
        config.routing.unknown_domain = unknown.map(str::to_owned);
        let result = dns(&state(config, &["a.test", "b.test"])).await;
        assert_eq!(result.domain.source, DomainSource::DnsAssociation);
        assert_eq!(result.domain.status, DomainStatus::Ambiguous);
        assert!(result.host.is_none());
        assert_eq!(result.destination, ADDRESS);
        assert_eq!(result.outbound, outbound);
        assert_eq!(result.rule.as_deref(), Some(reason));
    }
}

#[tokio::test]
async fn agreement_compares_named_policies_and_rotates_the_group_once() {
    let mut config = config(&["DOMAIN,a.test,Pool", "DOMAIN,b.test,pool", "MATCH,REJECT"]);
    config
        .outbounds
        .insert("second".into(), ConfigOutbound::Direct);
    config.groups.insert(
        "Pool".into(),
        ProxyGroup::new(
            "Pool",
            GroupKind::LoadBalance,
            vec![DIRECT.into(), "second".into()],
        ),
    );
    let state = state(config, &["a.test", "b.test"]);
    for (network, count, expected) in [(Network::Tcp, 1, DIRECT), (Network::Udp, 2, "second")] {
        let result = record(&state, ADDRESS, network, None).await;
        assert_eq!(result.domain.status, DomainStatus::Consensus);
        assert_eq!(result.rule.as_deref(), Some("DomainConsensus"));
        assert_eq!(result.chains().collect::<Vec<_>>(), [expected, "Pool"]);
        assert!(result.host.is_none());
        assert_eq!(state.balance_index("Pool", Rotation::Shared, false), count);
    }
}

#[tokio::test]
async fn application_udp_skips_disabled_group_but_tcp_and_dns_keep_policy() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,UdpOff", "MATCH,DIRECT"]);
    let mut group = ProxyGroup::new(
        "UdpOff",
        GroupKind::Select,
        vec![DIRECT.into(), REJECT.into()],
    );
    group.default_selected = Some(DIRECT.into());
    group.disable_udp = true;
    config.groups.insert("UdpOff".into(), group);
    let state = state(config, &["a.test"]);

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));

    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("Match"));
    assert_eq!(udp.destination, ADDRESS);

    let dns = "192.0.2.1:53";
    let lookup = state
        .lookup_target(Target::parse_authority(dns).expect("target"))
        .expect("lookup");
    let dns = try_record(&state, lookup, Network::Udp, None)
        .await
        .expect("application UDP/53 also skips the disabled group");
    assert_eq!(dns.rule.as_deref(), Some("Match"));

    let infrastructure = state
        .dns_route("UdpOff", "127.0.0.1", 53, Network::Udp)
        .expect("infrastructure DNS keeps its route");
    assert_eq!(infrastructure.0, DIRECT);
}

#[tokio::test]
async fn nested_selected_disabled_group_skips_udp() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Outer", "MATCH,DIRECT"]);
    let mut inner = ProxyGroup::new("Inner", GroupKind::Select, vec![DIRECT.into()]);
    inner.disable_udp = true;
    let mut outer = ProxyGroup::new(
        "Outer",
        GroupKind::Select,
        vec!["Inner".into(), DIRECT.into()],
    );
    outer.default_selected = Some("Inner".into());
    config.groups.insert("Inner".into(), inner);
    config.groups.insert("Outer".into(), outer);
    let state = state(config, &["a.test"]);

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("Match"));
}

#[tokio::test]
async fn disabled_automatic_group_skips_without_rotation_and_never_adds_direct() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Pool", "MATCH,DIRECT"]);
    config
        .outbounds
        .insert("second".into(), ConfigOutbound::Direct);
    let mut pool = ProxyGroup::new(
        "Pool",
        GroupKind::LoadBalance,
        vec![DIRECT.into(), "second".into()],
    );
    pool.disable_udp = true;
    config.groups.insert("Pool".into(), pool);
    let state = state(config, &["a.test"]);

    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("Match"));
    assert_eq!(state.balance_index("Pool", Rotation::Shared, false), 0);

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
}

#[tokio::test]
async fn udp_exhaustion_after_skip_is_an_error_not_direct() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Pool"]);
    let mut pool = ProxyGroup::new(
        "Pool",
        GroupKind::LoadBalance,
        vec![DIRECT.into(), REJECT.into()],
    );
    pool.disable_udp = true;
    config.groups.insert("Pool".into(), pool);
    let state = state(config, &["a.test"]);
    let target = Target::parse_authority(ADDRESS).expect("target");
    let lookup = state.lookup_target(target).expect("lookup");

    let error = try_record(&state, lookup, Network::Udp, None)
        .await
        .expect_err("skipped UDP policy must not become DIRECT");
    assert!(
        matches!(&error, ProxyError::Protocol(message) if message.contains("UDP-disabled")),
        "{error:?}"
    );
}

#[tokio::test]
async fn nested_automatic_group_reaches_a_disabled_select_and_skips_udp() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Outer", "MATCH,DIRECT"]);
    let mut disabled = ProxyGroup::new("Disabled", GroupKind::Select, vec![DIRECT.into()]);
    disabled.disable_udp = true;
    let mut inner = ProxyGroup::new("Inner", GroupKind::Select, vec!["Disabled".into()]);
    inner.default_selected = Some("Disabled".into());
    let outer = ProxyGroup::new("Outer", GroupKind::Fallback, vec!["Inner".into()]);
    config.groups.insert("Disabled".into(), disabled);
    config.groups.insert("Inner".into(), inner);
    config.groups.insert("Outer".into(), outer);
    let state = state(config, &["a.test"]);

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("Match"));
}

#[tokio::test]
async fn automatic_group_skips_a_disabled_preferred_member() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Auto", "MATCH,DIRECT"]);
    let mut blocked = ProxyGroup::new("Blocked", GroupKind::Select, vec![DIRECT.into()]);
    blocked.disable_udp = true;
    let auto = ProxyGroup::new(
        "Auto",
        GroupKind::UrlTest,
        vec!["Blocked".into(), DIRECT.into()],
    );
    config.groups.insert("Blocked".into(), blocked);
    config.groups.insert("Auto".into(), auto);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.select_group("Auto", "Blocked").unwrap();

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
    assert_eq!(udp.outbound, DIRECT);
}

#[tokio::test]
async fn disabled_global_and_unknown_fallback_are_rejected_not_bypassed() {
    let mut global_config = config(&[]);
    global_config.mode = Mode::Global;
    let mut global = ProxyGroup::new(GLOBAL, GroupKind::Select, vec![DIRECT.into()]);
    global.disable_udp = true;
    global_config.groups.insert(GLOBAL.into(), global);
    let state = state(global_config, &["a.test"]);
    let target = Target::parse_authority(ADDRESS).expect("target");
    let lookup = state.lookup_target(target).expect("lookup");
    let error = try_record(&state, lookup, Network::Udp, None)
        .await
        .expect_err("disabled GLOBAL must not bypass the predicate");
    assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");

    let mut fallback = config(&["DOMAIN-SUFFIX,never.test,DIRECT"]);
    fallback.routing.unknown_domain = Some("UdpOff".into());
    let mut group = ProxyGroup::new("UdpOff", GroupKind::Select, vec![DIRECT.into()]);
    group.disable_udp = true;
    fallback.groups.insert("UdpOff".into(), group);
    let engine = Engine::new(fallback).unwrap();
    let state = engine.current();
    let target = Target::parse_authority(ADDRESS).expect("target");
    let lookup = state.lookup_target(target).expect("lookup");
    let error = try_record(&state, lookup, Network::Udp, None)
        .await
        .expect_err("disabled unknown-domain fallback must not be bypassed");
    assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn stale_admission_is_revalidated_against_the_effective_selection() {
    let mut config = config(&["MATCH,Outer"]);
    let enabled = ProxyGroup::new("Enabled", GroupKind::Select, vec![DIRECT.into()]);
    let mut blocked = ProxyGroup::new("Blocked", GroupKind::Select, vec![DIRECT.into()]);
    blocked.disable_udp = true;
    let mut outer = ProxyGroup::new(
        "Outer",
        GroupKind::Select,
        vec!["Enabled".into(), "Blocked".into()],
    );
    outer.default_selected = Some("Enabled".into());
    config.groups.insert("Enabled".into(), enabled);
    config.groups.insert("Blocked".into(), blocked);
    config.groups.insert("Outer".into(), outer);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let target = Target::parse_authority(ADDRESS).expect("target");
    let policy = Some(("Outer", "Match".to_string()));
    assert!(
        state
            .resolve_policy(Mode::Rule, &target, Network::Udp, policy.clone())
            .is_ok()
    );
    engine.select_group("Outer", "Blocked").unwrap();
    let error = match state.resolve_policy(Mode::Rule, &target, Network::Udp, policy.clone()) {
        Ok(_) => panic!("stale UDP admission must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    assert!(
        state
            .resolve_policy(Mode::Rule, &target, Network::Tcp, policy)
            .is_ok(),
        "TCP must keep the manually selected blocked-for-UDP target"
    );
}

#[test]
fn diamond_group_subtree_eligibility_is_bounded() {
    let mut config = Config::default();
    let mut blocked = ProxyGroup::new("Blocked", GroupKind::Select, vec![DIRECT.into()]);
    blocked.disable_udp = true;
    config.groups.insert("Blocked".into(), blocked);
    for index in (0..16).rev() {
        let next = if index == 15 {
            "Blocked".to_string()
        } else {
            format!("G{}", index + 1)
        };
        config.groups.insert(
            format!("G{index}"),
            ProxyGroup::new(
                format!("G{index}"),
                GroupKind::LoadBalance,
                vec![next.clone(), next],
            ),
        );
    }
    let engine = Engine::new(config).expect("engine");
    let state = engine.current();
    let selected = state.group_selection.load_full();
    assert!(
        !state.udp_subtree_eligible("G0", &selected),
        "all-diamond paths reach the disabled leaf"
    );
}

#[tokio::test]
async fn explicit_udp_off_leaf_skips_the_rule_and_tcp_keeps_it() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,Cap", "MATCH,DIRECT"]);
    config
        .outbounds
        .insert("udp-no".into(), ConfigOutbound::Direct);
    config.isolated_udp_disabled.insert("udp-no".into());
    let cap = ProxyGroup::new("Cap", GroupKind::Select, vec!["udp-no".into()]);
    config.groups.insert("Cap".into(), cap);
    let state = state(config, &["a.test"]);

    let tcp = record(&state, ADDRESS, Network::Tcp, None).await;
    assert_eq!(tcp.rule.as_deref(), Some("IPCIDR,192.0.2.1/32"));
    let udp = record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(udp.rule.as_deref(), Some("Match"));
    assert_eq!(udp.outbound, DIRECT);
}

#[tokio::test]
async fn over_depth_udp_target_errors_instead_of_match_direct() {
    let mut config = config(&["IP-CIDR,192.0.2.1/32,G0", "MATCH,DIRECT"]);
    for index in (0..17).rev() {
        let member = if index == 16 {
            DIRECT.to_string()
        } else {
            format!("G{}", index + 1)
        };
        let mut group =
            ProxyGroup::new(format!("G{index}"), GroupKind::Select, vec![member.clone()]);
        group.default_selected = Some(member);
        config.groups.insert(format!("G{index}"), group);
    }
    let state = state(config, &["a.test"]);
    let target = Target::parse_authority(ADDRESS).expect("target");
    let lookup = state.lookup_target(target).expect("lookup");
    let error = try_record(&state, lookup, Network::Udp, None)
        .await
        .expect_err("over-depth admission must not fall through to DIRECT");
    assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn strict_and_overflow_include_unseen_names_but_preserve_earlier_rules() {
    let names = [
        "a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test", "i.test",
    ];
    for (strict, count, status, reason) in [
        (false, 1, DomainStatus::Known, "DomainSuffix,test"),
        (false, 2, DomainStatus::Consensus, "DomainSuffix,test"),
        (true, 1, DomainStatus::Unknown, "UnknownDomain"),
        (true, 2, DomainStatus::Ambiguous, "AmbiguousDomain"),
        (false, 9, DomainStatus::Ambiguous, "AmbiguousDomain"),
    ] {
        let mut config = config(&["DOMAIN-SUFFIX,test,DIRECT", "MATCH,REJECT"]);
        config.routing.strict = strict;
        config.routing.unknown_domain = Some(REJECT.into());
        config.routing.ambiguous_domain = Some(REJECT.into());
        let result = dns(&state(config, &names[..count])).await;
        assert_eq!(result.domain.source, DomainSource::DnsAssociation);
        assert_eq!(result.domain.status, status);
        assert_eq!(
            result.host.as_deref(),
            (status == DomainStatus::Known).then_some("a.test")
        );
        assert_eq!(result.rule.as_deref(), Some(reason));
        assert_eq!(result.destination, ADDRESS);
    }
    let mut config = config(&[
        "DST-PORT,443,DIRECT",
        "DOMAIN,a.test,REJECT",
        "MATCH,DIRECT",
    ]);
    config.routing.ambiguous_domain = Some(REJECT.into());
    let result = dns(&state(config, &names)).await;
    assert_eq!(result.outbound, DIRECT);
    assert_eq!(result.rule.as_deref(), Some("DstPort,443"));
    assert!(result.host.is_none());
}

#[tokio::test]
async fn conflicts_use_the_original_tuple_before_any_override() {
    let mut config = sniffing(&["DOMAIN,seen.test,REJECT", "MATCH,DIRECT"]);
    let names = ["other.test"];
    let default = state(config.clone(), &names);
    let result = record(&default, ADDRESS, Network::Tcp, Some(SniffProtocol::Http)).await;
    assert_eq!(result.domain.source, DomainSource::HttpHost);
    assert_eq!(result.domain.status, DomainStatus::Conflict);
    assert_eq!(result.destination, "seen.test:443");
    assert_eq!(
        result.destination_ip,
        Some(ADDRESS.parse::<SocketAddr>().unwrap().ip())
    );
    assert_eq!(result.outbound, REJECT);

    config.routing.conflicting_metadata = Some(DIRECT.into());
    let guarded = state(config.clone(), &names);
    let result = record(&guarded, ADDRESS, Network::Tcp, Some(SniffProtocol::Tls)).await;
    assert_eq!(result.domain.source, DomainSource::TlsSni);
    assert_eq!(result.domain.status, DomainStatus::Conflict);
    assert_eq!(result.destination, ADDRESS);
    assert_eq!(result.rule.as_deref(), Some("ConflictingMetadata"));
    assert_eq!(result.outbound, DIRECT);

    let agreeing = state(config.clone(), &["other.test", "SEEN.TEST."]);
    let result = record(&agreeing, ADDRESS, Network::Tcp, Some(SniffProtocol::Tls)).await;
    assert_eq!(result.domain.status, DomainStatus::Known);
    assert_eq!(result.destination, "seen.test:443");
    assert_eq!(result.outbound, REJECT);

    config
        .rules
        .insert(0, Rule::parse_mihomo("DST-PORT,443,REJECT").unwrap());
    let independent = state(config.clone(), &names);
    let result = record(
        &independent,
        ADDRESS,
        Network::Tcp,
        Some(SniffProtocol::Http),
    )
    .await;
    assert_eq!(result.domain.status, DomainStatus::Conflict);
    assert_eq!(result.destination, ADDRESS);
    assert_eq!(result.rule.as_deref(), Some("DstPort,443"));

    for (first, fallback) in [(DIRECT, REJECT), (REJECT, DIRECT)] {
        config.routing.conflicting_metadata = Some(fallback.into());
        config.rules = vec![
            Rule::parse_mihomo(&format!("IP-CIDR,192.0.2.0/24,{first}")).unwrap(),
            Rule::parse_mihomo(&format!("MATCH,{fallback}")).unwrap(),
        ];
        let guarded = state(config.clone(), &names);
        let result = record(&guarded, ADDRESS, Network::Tcp, Some(SniffProtocol::Http)).await;
        assert_eq!(result.outbound, first);
        assert_eq!(result.destination, ADDRESS);
        assert_eq!(result.rule.as_deref(), Some("IPCIDR,192.0.2.0/24"));
    }
}

#[tokio::test]
async fn dns_questions_and_quic_preserve_the_peer_and_only_complete_history_can_conflict() {
    let mut config = sniffing(&["DOMAIN,seen.test,DIRECT", "MATCH,REJECT"]);
    config.routing.conflicting_metadata = Some(REJECT.into());
    let state = state(config, &["a.test", "b.test"]);
    for network in [Network::Tcp, Network::Udp] {
        let result = record(&state, ADDRESS, network, Some(SniffProtocol::Dns)).await;
        assert_eq!(result.domain.source, DomainSource::DnsQuestion);
        assert_eq!(result.domain.status, DomainStatus::Known);
        assert_eq!(result.destination, ADDRESS);
        assert_eq!(result.outbound, DIRECT);
    }
    let quic = async || record(&state, ADDRESS, Network::Udp, Some(SniffProtocol::Quic)).await;
    let result = quic().await;
    assert_eq!(result.domain.source, DomainSource::QuicSni);
    assert_eq!(result.domain.status, DomainStatus::Conflict);
    assert_eq!(result.destination, ADDRESS);
    assert_eq!(result.outbound, REJECT);
    for i in 0..7 {
        state
            .shared
            .domain_map
            .insert(result.destination_ip.unwrap(), format!("{i}.test"), 60);
    }
    let result = quic().await;
    assert_eq!(result.domain.status, DomainStatus::Known);
    assert_eq!(result.outbound, DIRECT);
}

#[tokio::test]
async fn forced_shared_dns_uses_one_mode_for_sniffing_and_routing() {
    let mut config = sniffing(&["DOMAIN,seen.test,REJECT", "MATCH,DIRECT"]);
    config.sniffer.force_dns_mapping = true;
    let engine = Engine::new(config).unwrap();
    engine.select_group(GLOBAL, REJECT).unwrap();
    let state = engine.current();
    let target = Target::parse_authority(ADDRESS).unwrap();
    for name in ["a.test", "b.test"] {
        state
            .shared
            .domain_map
            .insert(target.ip().unwrap(), name, 60);
    }
    for (mode, outbound) in [(Mode::Direct, DIRECT), (Mode::Global, REJECT)] {
        engine.set_mode(mode).unwrap();
        let lookup = state.lookup_target(target.clone()).unwrap();
        assert!(
            state
                .sniff_protocols(&lookup, Network::Tcp, client_source())
                .is_none()
        );
        assert!(
            state
                .sniff_protocols(&lookup, Network::Udp, client_source())
                .is_none()
        );
        engine.set_mode(Mode::Rule).unwrap();
        let result = try_record(&state, lookup, Network::Tcp, None)
            .await
            .unwrap();
        assert_eq!(result.destination, ADDRESS);
        assert_eq!(result.outbound, outbound);
        assert!(result.rule.is_none() && result.host.is_none());
        assert_eq!(result.domain.status, DomainStatus::Ambiguous);
    }
    let lookup = state.lookup_target(target).unwrap();
    engine.set_mode(Mode::Direct).unwrap();
    let result = try_record(&state, lookup, Network::Tcp, Some(SniffProtocol::Tls))
        .await
        .unwrap();
    assert_eq!(result.destination, "seen.test:443");
    assert_eq!(result.outbound, REJECT);
    assert_eq!(result.rule.as_deref(), Some("Domain,seen.test"));
}

#[test]
fn address_exclusions_skip_sniffing_for_tcp_udp_and_fake_ip_destinations() {
    let mut config = sniffing(&["MATCH,DIRECT"]);
    config.sniffer.skip_src_address = vec!["10.0.0.0/8".parse().unwrap()];
    config.sniffer.skip_dst_address = vec![
        "192.0.2.0/24".parse().unwrap(),
        "198.18.0.0/15".parse().unwrap(),
    ];
    let excluded = state(config, &[]);
    let lookup = excluded
        .lookup_target(Target::parse_authority(ADDRESS).unwrap())
        .unwrap();
    let peer = "198.51.100.7".parse().unwrap();
    // The original destination is excluded for TCP and UDP before a read.
    assert!(
        excluded
            .sniff_protocols(&lookup, Network::Tcp, peer)
            .is_none()
    );
    assert!(
        excluded
            .sniff_protocols(&lookup, Network::Udp, peer)
            .is_none()
    );
    // The source is excluded, including a mapped IPv4 source.
    for source in [
        "10.1.2.3".parse().unwrap(),
        "::ffff:10.1.2.3".parse().unwrap(),
    ] {
        assert!(
            excluded
                .sniff_protocols(&lookup, Network::Tcp, source)
                .is_none()
        );
    }
    // A destination outside the list still sniffs.
    let other = excluded
        .lookup_target(Target::parse_authority("203.0.113.5:443").unwrap())
        .unwrap();
    assert!(
        excluded
            .sniff_protocols(&other, Network::Tcp, peer)
            .is_some()
    );

    // A fake-IP target is matched by its pre-map original address.
    let mut config = sniffing(&["MATCH,DIRECT"]);
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    config.sniffer.skip_dst_address = vec!["198.18.0.0/15".parse().unwrap()];
    let state = state(config, &[]);
    let fake = state.resolver.fake_ip_for("seen.test").unwrap();
    let lookup = state
        .lookup_target(Target::parse_authority(&format!("{fake}:443")).unwrap())
        .unwrap();
    assert!(state.sniff_protocols(&lookup, Network::Tcp, peer).is_none());
}

#[tokio::test]
async fn global_and_direct_keep_their_route_and_override_on_conflict() {
    let mut config = sniffing(&["DOMAIN,seen.test,REJECT", "MATCH,DIRECT"]);
    config.routing.conflicting_metadata = Some(REJECT.into());
    let engine = Engine::new(config).unwrap();
    engine.select_group(GLOBAL, REJECT).unwrap();
    engine.shared.domain_map.insert(
        ADDRESS.parse::<SocketAddr>().unwrap().ip(),
        "other.test",
        60,
    );
    for (mode, outbound) in [(Mode::Direct, DIRECT), (Mode::Global, REJECT)] {
        engine.set_mode(mode).unwrap();
        let result = record(
            &engine.current(),
            ADDRESS,
            Network::Tcp,
            Some(SniffProtocol::Tls),
        )
        .await;
        assert_eq!(result.destination, "seen.test:443");
        assert_eq!(result.outbound, outbound);
        assert!(result.rule.is_none());
        assert_eq!(result.domain.status, DomainStatus::Conflict);
    }
}

#[tokio::test]
async fn socks_domain_literals_follow_ip_policy_and_preserve_the_original_ip() {
    let mut config = config(&["DOMAIN,blocked.test,REJECT", "MATCH,DIRECT"]);
    config.routing.unknown_domain = Some(REJECT.into());
    let state = state(config, &[]);
    for (literal, network) in [("192.0.2.1", Network::Tcp), ("2001:db8::1", Network::Udp)] {
        let ip = literal.parse::<IpAddr>().unwrap();
        let target = Target::new(TargetHost::Domain(literal.into()), 443).unwrap();
        let lookup = state.lookup_target(target).unwrap();
        let result = try_record(&state, lookup, network, None).await.unwrap();
        assert_eq!(result.rule.as_deref(), Some("UnknownDomain"));
        assert_eq!(result.outbound, REJECT);
        assert_eq!(result.destination_ip, Some(ip));
        assert_eq!(result.destination, SocketAddr::new(ip, 443).to_string());
        assert_eq!(result.domain, DomainMetadata::default());
        assert!(result.host.is_none());

        state.shared.domain_map.insert(ip, "blocked.test", 60);
        let host = match ip {
            IpAddr::V4(_) => format!("{ip}."),
            IpAddr::V6(_) => format!(" [{ip}] "),
        };
        let target = Target::new(TargetHost::Domain(host), 443).unwrap();
        let lookup = state.lookup_target(target).unwrap();
        let result = try_record(&state, lookup, network, None).await.unwrap();
        assert_eq!(result.domain.source, DomainSource::DnsAssociation);
        assert_eq!(result.rule.as_deref(), Some("Domain,blocked.test"));
        assert_eq!(result.destination_ip, Some(ip));
    }
}

#[tokio::test]
async fn socks_domain_literals_require_a_live_fake_ip_mapping() {
    let mut config = config(&["DOMAIN,seen.test,DIRECT", "MATCH,REJECT"]);
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    config.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
    let state = state(config, &[]);
    let lookup = |host| state.lookup_target(Target::new(TargetHost::Domain(host), 443).unwrap());
    assert!(
        matches!(lookup("198.18.0.254".into()), Err(ProxyError::Protocol(message)) if message.contains("no domain mapping"))
    );
    let ip = state.resolver.fake_ip_for("seen.test").unwrap();
    let result = try_record(&state, lookup(ip.to_string()).unwrap(), Network::Udp, None)
        .await
        .unwrap();
    assert_eq!(result.destination_ip, Some(ip));
    assert_eq!(result.destination, "seen.test:443");
    assert_eq!(result.domain.source, DomainSource::FakeIp);
    assert_eq!(result.outbound, DIRECT);
}

#[tokio::test]
async fn explicit_and_fake_ip_are_authoritative_even_in_strict_mode() {
    let mut config = sniffing(&["DOMAIN,seen.test,DIRECT", "MATCH,REJECT"]);
    config.routing.strict = true;
    config.routing.unknown_domain = Some(REJECT.into());
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    let state = state(config, &[]);
    let ip = state.resolver.fake_ip_for("seen.test").unwrap();
    state.shared.domain_map.insert(ip, "other.test", 60);
    for (authority, source) in [
        ("seen.test:443".to_owned(), DomainSource::ExplicitProxy),
        (format!("{ip}:443"), DomainSource::FakeIp),
    ] {
        let lookup = state
            .lookup_target(Target::parse_authority(&authority).unwrap())
            .unwrap();
        assert!(
            state
                .sniff_protocols(&lookup, Network::Tcp, client_source())
                .is_none()
        );
        let result = record(&state, &authority, Network::Tcp, None).await;
        assert_eq!(result.domain.source, source);
        assert_eq!(result.domain.status, DomainStatus::Known);
        assert_eq!(result.host.as_deref(), Some("seen.test"));
        assert_eq!(result.destination, "seen.test:443");
        assert_eq!(result.outbound, DIRECT);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn block_udp_443_rejects_only_authoritative_udp_443_names() {
    fn daemon(mut config: Config) -> Config {
        config.inbounds.push(Inbound {
            name: "mixed".into(),
            listen: "127.0.0.1:7890".parse().unwrap(),
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
        config
    }
    let lookup = |state: &EngineState, authority: &str| {
        state
            .lookup_target(Target::parse_authority(authority).unwrap())
            .unwrap()
    };
    let mut site = daemon(config(&["MATCH,DIRECT"]));
    site.routing.block_udp_443_domains = vec!["Blocked.Test.".into()];
    let site_state = state(site, &[]);
    assert!(matches!(
        try_record(
            &site_state,
            lookup(&site_state, "blocked.test.:443"),
            Network::Udp,
            None
        )
        .await,
        Err(ProxyError::Rejected)
    ));
    for (authority, network) in [
        ("blocked.test.:443", Network::Tcp),
        ("blocked.test.:8443", Network::Udp),
        ("sub.blocked.test:443", Network::Udp),
    ] {
        assert!(
            try_record(&site_state, lookup(&site_state, authority), network, None)
                .await
                .is_ok(),
            "{authority}"
        );
    }

    let mut sniff = daemon(sniffing(&["MATCH,DIRECT"]));
    sniff.routing.block_udp_443_domains = vec!["seen.test".into()];
    let sniff_state = state(sniff, &[]);
    assert!(
        try_record(
            &sniff_state,
            lookup(&sniff_state, ADDRESS),
            Network::Udp,
            Some(SniffProtocol::Quic)
        )
        .await
        .is_ok()
    );

    let mut fake = daemon(config(&["MATCH,DIRECT"]));
    fake.dns.enable = true;
    fake.dns.mode = ConfigDnsMode::FakeIp;
    fake.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
    fake.routing.block_udp_443_domains = vec!["blocked.test".into()];
    let fake_state = state(fake, &[]);
    let ip = fake_state.resolver.fake_ip_for("blocked.test").unwrap();
    assert!(matches!(
        try_record(
            &fake_state,
            fake_state
                .lookup_target(Target::new(TargetHost::Ip(ip), 443).unwrap())
                .unwrap(),
            Network::Udp,
            None
        )
        .await,
        Err(ProxyError::Rejected)
    ));
}

#[derive(Default)]
struct Unavailable(AtomicUsize);

impl ProcessResolver for Unavailable {
    fn verify_socket(&self, _: ProcessQuery) -> Option<SocketIdentity> {
        self.0.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn resolve_process(
        &self,
        _: ProcessQuery,
        _: SocketIdentity,
    ) -> Option<xudao_proxy::ProcessMetadata> {
        unreachable!()
    }
}

#[tokio::test]
async fn lazy_lookup_runs_once_even_when_ambiguity_falls_back_to_ordinary_matching() {
    let resolver = Arc::new(Unavailable::default());
    let shared = Arc::new(SharedState {
        process_resolver: resolver.clone(),
        ..SharedState::new()
    });
    let config = config(&[
        "NETWORK,udp,DIRECT",
        "UID,1000,REJECT",
        "DOMAIN,a.test,REJECT",
        "MATCH,DIRECT",
    ]);
    let state = Engine::with_shared(config, shared).unwrap().current();
    for name in ["a.test", "b.test"] {
        state
            .shared
            .domain_map
            .insert(ADDRESS.parse::<SocketAddr>().unwrap().ip(), name, 60);
    }
    record(&state, ADDRESS, Network::Udp, None).await;
    assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
    let result = dns(&state).await;
    assert_eq!(result.domain.status, DomainStatus::Ambiguous);
    assert_eq!(result.rule.as_deref(), Some("Match"));
    assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
}
/// Minimal loopback DNS responder answering one A record and counting queries.
async fn dns_responder(address: std::net::Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("DNS socket");
    let local = socket.local_addr().expect("DNS addr");
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            if length < 12 {
                continue;
            }
            let mut end = 12usize;
            while end < length {
                let label = buffer[end] as usize;
                end += 1;
                if label == 0 {
                    break;
                }
                end += label;
            }
            end = (end + 4).min(length);
            let mut response = buffer[..end].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6..8].copy_from_slice(&[0, 1]);
            response[8..12].fill(0);
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
            response.extend_from_slice(&address.octets());
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (local, queries)
}

fn asn_rule(target: &str) -> Rule {
    let mut matcher = xudao_rules::IpMatcher::new();
    matcher.push("1.0.0.9/32".parse().expect("prefix"));
    Rule::IpAsnSet {
        asn: 15169,
        matcher: std::sync::Arc::new(matcher),
        no_resolve: false,
        target: target.into(),
    }
}

fn dns_config(nameserver: SocketAddr) -> Config {
    let mut config = Config::default();
    config.dns.nameservers = vec![xudao_config::DnsServerSpec {
        value: nameserver.to_string(),
        proxy: None,
    }];
    config
}

#[tokio::test]
async fn lazy_asn_domain_resolves_once_and_earlier_no_resolve_never_matches() {
    let (nameserver, queries) = dns_responder("1.0.0.9".parse().unwrap()).await;
    let mut config = dns_config(nameserver);
    config.rules = vec![
        Rule::IpCidr {
            value: "1.0.0.9/32".parse().unwrap(),
            target: "REJECT".into(),
            no_resolve: true,
        },
        asn_rule("DIRECT"),
        Rule::Match {
            target: "REJECT".into(),
        },
    ];
    let state = Engine::new(config).unwrap().current();
    let record = record(&state, "demand.test:443", Network::Tcp, None).await;
    assert_eq!(record.rule.as_deref(), Some("IPASN,15169"));
    assert_eq!(queries.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn plain_cidr_rules_resolve_a_name_once_and_earlier_no_resolve_never_matches() {
    let (nameserver, queries) = dns_responder("1.0.0.9".parse().unwrap()).await;
    let mut config = dns_config(nameserver);
    config.rules = vec![
        Rule::IpCidr {
            value: "1.0.0.9/32".parse().unwrap(),
            target: "REJECT".into(),
            no_resolve: true,
        },
        Rule::IpCidr {
            value: "1.0.0.0/8".parse().unwrap(),
            target: "DIRECT".into(),
            no_resolve: false,
        },
        Rule::IpCidr {
            value: "1.0.0.9/32".parse().unwrap(),
            target: "REJECT".into(),
            no_resolve: false,
        },
        Rule::Match {
            target: "REJECT".into(),
        },
    ];
    let state = Engine::new(config).unwrap().current();
    let record = record(&state, "unrelated.test:443", Network::Tcp, None).await;
    // The plain rule resolves the name once; the earlier no-resolve rule must
    // not turn its missed evaluation into a match after the lookup.
    assert_eq!(record.rule.as_deref(), Some("IPCIDR,1.0.0.0/8"));
    assert_eq!(record.outbound, DIRECT);
    assert_eq!(queries.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn strict_process_deferral_does_not_seed_the_learned_ip_into_earlier_rules() {
    let (nameserver, queries) = dns_responder("1.0.0.9".parse().unwrap()).await;
    let resolver = Arc::new(Unavailable::default());
    let shared = Arc::new(SharedState {
        process_resolver: resolver,
        ..SharedState::new()
    });
    let mut config = dns_config(nameserver);
    config.find_process_mode = Some(FindProcessMode::Strict);
    config.rules = vec![
        Rule::IpCidr {
            value: "1.0.0.9/32".parse().unwrap(),
            target: "REJECT".into(),
            no_resolve: true,
        },
        Rule::ProcessName {
            value: "app".into(),
            target: "REJECT".into(),
        },
        asn_rule("DIRECT"),
        Rule::Match {
            target: "REJECT".into(),
        },
    ];
    let state = Engine::with_shared(config, shared).unwrap().current();
    let record = record(&state, "strict.test:443", Network::Tcp, None).await;
    assert_eq!(record.rule.as_deref(), Some("IPASN,15169"));
    assert_eq!(queries.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn strict_process_lookup_is_not_requested_for_a_short_circuited_branch() {
    let resolver = Arc::new(Unavailable::default());
    let shared = Arc::new(SharedState {
        process_resolver: resolver.clone(),
        ..SharedState::new()
    });
    let mut config = config(&[]);
    config.find_process_mode = Some(FindProcessMode::Strict);
    config.rules = vec![
        Rule::And {
            rules: vec![
                Rule::Domain {
                    value: "never.test".into(),
                    target: String::new(),
                },
                Rule::Uid {
                    value: xudao_rules::IntRanges::uids("1000").expect("uids"),
                    target: String::new(),
                },
            ],
            target: "REJECT".into(),
        },
        Rule::Match {
            target: "DIRECT".into(),
        },
        asn_rule("DIRECT"),
    ];
    let state = Engine::with_shared(config, shared).unwrap().current();
    let record = record(&state, "other.test:443", Network::Tcp, None).await;
    assert_eq!(record.rule.as_deref(), Some("Match"));
    assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn fake_ip_reverse_mapping_is_the_only_numeric_wire_provenance() {
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    config.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
    let engine = Engine::new(config).unwrap();
    let state = engine.current();

    let fake = state.resolver.fake_ip_for("seen.test").unwrap();
    let mapped = state
        .lookup_target(Target::new(TargetHost::Ip(fake), 443).unwrap())
        .unwrap();
    assert!(mapped.flow.wire_target);

    let explicit = state
        .lookup_target(Target::parse_authority("seen.test:443").unwrap())
        .unwrap();
    assert!(!explicit.flow.wire_target);

    let literal = state
        .lookup_target(Target::parse_authority("203.0.113.5:443").unwrap())
        .unwrap();
    assert!(!literal.flow.wire_target);

    // SOCKS can carry a literal Fake-IP in its domain field.
    let socks = state
        .lookup_target(Target::new(TargetHost::Domain(fake.to_string()), 443).unwrap())
        .unwrap();
    assert!(socks.flow.wire_target);
}

#[tokio::test]
async fn ip_asn_resolution_clears_numeric_wire_eligibility_without_another_lookup() {
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    config.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
    config
        .dns
        .hosts
        .insert("asn.test".into(), vec!["203.0.113.7".parse().unwrap()]);
    config.rules = vec![
        asn_rule("DIRECT"),
        Rule::Match {
            target: "DIRECT".into(),
        },
    ];
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let fake = state.resolver.fake_ip_for("asn.test").unwrap();
    let lookup = state
        .lookup_target(Target::new(TargetHost::Ip(fake), 443).unwrap())
        .unwrap();
    assert!(lookup.flow.wire_target);

    let mut meta = ConnectionMeta {
        inbound: "test".into(),
        inbound_port: 7890,
        source: "192.0.2.2:1234".parse().unwrap(),
        client_remote: None,
        process: None,
    };
    let (flow, _route) = state
        .select_flow(lookup, None, &mut meta, Network::Udp)
        .await
        .unwrap();
    // The flow already entered IP-ASN DNS, so the later wire target must keep
    // the admitted domain instead of resolving a second, divergent address.
    assert!(!flow.wire_target);
}
