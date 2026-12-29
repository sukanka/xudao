use super::*;
use tokio::time::advance;
use udp::UdpObserver;

fn config(groups: &str) -> Config {
    xudao_config::parse_mihomo(&format!(
        r#"
mixed-port: 7890
proxies:
  - {{name: a, type: vless, server: 127.0.0.1, port: 1, uuid: 00000000-0000-0000-0000-000000000000, udp: true}}
  - {{name: disabled, type: vless, server: 127.0.0.1, port: 2, uuid: 00000000-0000-0000-0000-000000000000, udp: false}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: 3}}
  - {{name: web, type: http, server: 127.0.0.1, port: 4}}
  - {{name: hy, type: hysteria2, server: 127.0.0.1, port: 5, password: test}}
  - {{name: tuic, type: tuic, server: 127.0.0.1, port: 6, uuid: 11111111-1111-4111-8111-111111111111, password: test}}
proxy-groups:
{groups}
rules: ['MATCH,auto']
"#
    ))
    .unwrap()
    .config
}

fn route<'a>(state: &'a EngineState, name: &str) -> Route<'a> {
    state.resolve_udp_route(name, None, 443).unwrap()
}

#[path = "backup_lifetime.rs"]
mod backup_lifetime;

async fn refused_backup<'a>(primary: &Route<'a>) -> tcp::Backup<'a> {
    let refused = async { Err::<(), _>(ProxyError::Io(io::ErrorKind::ConnectionRefused.into())) };
    let tcp::Attempt::Retry(backup) = tcp::attempt(primary.tcp, primary.outbound_name, refused)
        .await
        .unwrap()
    else {
        panic!("expected a TCP backup for {}", primary.outbound_name);
    };
    backup
}

async fn confirm_backup(state: &EngineState, name: &str) {
    let primary = state.resolve_flow_route(name, None).unwrap();
    let backup = refused_backup(&primary).await;
    let (stream, mut peer) = tokio::io::duplex(1);
    let mut remote = primary.tcp.unwrap().observe(
        backup,
        Box::new(stream),
        Instant::now() + OUTBOUND_SETUP_TIMEOUT,
    );
    peer.write_u8(1).await.unwrap();
    assert_eq!(remote.read_u8().await.unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn tcp_backup_only_affects_application_tcp_udp_443_and_group_now() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: pick, type: select, proxies: [auto]}
  - {name: pool, type: load-balance, proxies: [auto, web]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group(GLOBAL, "pick").unwrap();
    engine.health().set_selected("auto", "a");
    confirm_backup(&state, GLOBAL).await;
    let flow = |network, port| {
        let target = Target::new(TargetHost::Ip(Ipv4Addr::LOCALHOST.into()), port).unwrap();
        state
            .resolve_policy(Mode::Global, &target, network, None)
            .unwrap()
    };
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    assert_eq!(flow(Network::Tcp, 443).outbound_name, "b");
    assert_eq!(flow(Network::Udp, 443).outbound_name, "b");
    assert_eq!(flow(Network::Udp, 8443).outbound_name, "a");
    let dns = flow(Network::Tcp, 53);
    assert_eq!(dns.outbound_name, "a");
    assert_eq!(dns.groups, [GLOBAL, "pick", "auto"]);
    assert!(dns.tcp.is_none());

    let upstream = |network, port| {
        state
            .dns_route(GLOBAL, "dns.test", port, network)
            .unwrap()
            .0
    };
    for port in [53, 443, 853] {
        assert_eq!(upstream(Network::Tcp, port), "a");
        assert_eq!(upstream(Network::Udp, port), "a");
    }
    assert_eq!(state.resolve_route(GLOBAL, 0).unwrap().0, "a");
    let a = state.find_outbound("a").unwrap().1;
    assert_eq!(engine.group_now("pool").as_deref(), Some("auto"));
    assert!(std::ptr::eq(state.provider_route("pool").unwrap().0, a));
    assert_eq!(engine.group_now("pool").as_deref(), Some("web"));
    assert!(std::ptr::eq(state.geo_route("geo.test", 443).unwrap().0, a));

    engine.select_group("auto", "b").unwrap();
    assert_eq!(flow(Network::Tcp, 53).outbound_name, "b");
    assert_eq!(upstream(Network::Tcp, 443), "b");
    assert_eq!(upstream(Network::Udp, 443), "b");
    assert_eq!(state.resolve_route(GLOBAL, 0).unwrap().0, "b");
}

#[tokio::test(start_paused = true)]
async fn dead_pin_allows_a_confirmed_backup_until_http_recovery() {
    for kind in ["url-test", "fallback"] {
        let engine = Engine::new(config(&format!(
            "  - {{name: auto, type: {kind}, proxies: [a, B, hy], max-failed-times: 2}}"
        )))
        .unwrap();
        let state = engine.current();
        engine.select_group("auto", "hy").unwrap();
        let pinned = state.group_selection.load_full();
        engine.health().record("a", Some(5));
        engine.health().record("b", Some(20));
        if kind == "url-test" {
            engine.health().set_selected("auto", "a");
        }
        let tcp = || state.resolve_flow_route("auto", None).unwrap();
        let udp = || route(&state, "auto").outbound_name;
        engine.health().record("hy", None);
        assert_eq!(tcp().outbound_name, "hy");
        assert!(tcp().tcp.is_none());
        assert_eq!(udp(), "hy");

        engine.health().record("hy", None);
        assert_eq!(tcp().outbound_name, "a");
        confirm_backup(&state, "auto").await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
        assert_eq!(tcp().outbound_name, "b");
        assert_eq!(udp(), "b");
        assert_eq!(state.resolve_route("auto", 0).unwrap().0, "a");
        assert_eq!(
            state
                .resolve_udp_route("auto", None, 8443)
                .unwrap()
                .outbound_name,
            "a"
        );
        assert_eq!(engine.group_fixed("auto").as_deref(), Some("hy"));

        engine.health().record("hy", Some(100));
        assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
        assert_eq!(tcp().outbound_name, "hy");
        assert!(tcp().tcp.is_none());
        assert_eq!(udp(), "hy");
        fail_two_sessions(&state, "auto");
        assert_eq!(udp(), "a");
        assert_eq!(tcp().outbound_name, "hy");
        assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
        assert!(Arc::ptr_eq(&pinned, &state.group_selection.load()));
    }
}

#[tokio::test(start_paused = true)]
async fn udp_dns_keeps_setup_and_reply_evidence_but_ignores_transfer_failures() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, DIRECT]}
  - {name: app, type: url-test, proxies: [a, b]}
  - {name: backup, type: url-test, proxies: [web, b, a]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group("auto", "a").unwrap();
    let dns = |group| {
        state
            .dns_dialer
            .select_upstream(Some(group), "127.0.0.1", 443, true)
            .unwrap()
    };
    assert_eq!(dns("auto"), "a");
    assert_eq!(dns("backup"), "b");
    let (_, _, observer) = state
        .walk_udp("auto", 443, RoutePurpose::Infrastructure, |_| {})
        .unwrap();
    assert!(observer.is_none());
    let stalled = route(&state, "app").udp.unwrap();
    stalled.on_reply();
    advance(Duration::from_secs(4)).await;
    stalled.on_quic_stall();
    assert_eq!(route(&state, "app").outbound_name, "b");
    assert_eq!(dns("auto"), "a");
    assert_eq!(dns("backup"), "a");
    advance(Duration::from_secs(30)).await;
    let relay = route(&state, "app").udp.unwrap();
    let setup = route(&state, "app").udp.unwrap();
    relay.on_relay_error(&ProxyError::Io(io::ErrorKind::BrokenPipe.into()));
    assert_eq!(route(&state, "app").outbound_name, "b");
    assert_eq!(dns("auto"), "a");
    assert_eq!(dns("backup"), "a");
    advance(Duration::from_secs(26)).await;
    assert_eq!(dns("backup"), "b");

    setup.on_setup_error(&ProxyError::Timeout("setup".into()));
    assert_eq!(dns("app"), "b");
    advance(Duration::from_secs(30)).await;
    assert_eq!(dns("app"), "a");
    let late = route(&state, "app").udp.unwrap();
    assert!(route(&state, "app").udp.unwrap().on_unanswered_initials());
    assert_eq!(dns("app"), "b");
    advance(Duration::from_secs(10)).await;
    late.on_relay_error(&ProxyError::Timeout("send".into()));
    advance(Duration::from_secs(20)).await;
    assert_eq!(dns("app"), "a");
    assert_eq!(route(&state, "app").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn unusable_live_tcp_backup_ranks_udp_alternatives_without_old_http_affinity() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, web, b]}
  - {name: cooling, type: url-test, proxies: [a, hy, b]}
  - {name: unsaved, type: url-test, proxies: [a, web, b]}
  - {name: ordered, type: fallback, proxies: [a, web, b]}
  - {name: verified, type: fallback, proxies: [b]}",
    ))
    .unwrap();
    let state = engine.current();
    for (name, delay) in [("a", 5), ("web", 10), ("hy", 10), ("b", 100)] {
        engine.health().record(name, Some(delay));
    }
    engine.health().set_selected("auto", "a");
    engine.health().set_selected("cooling", "a");
    for group in ["auto", "cooling", "unsaved", "ordered"] {
        confirm_backup(&state, group).await;
    }
    assert_eq!(engine.group_now("auto").as_deref(), Some("web"));
    // The old HTTP winner must not survive via tolerance either.
    engine.health().record("a", Some(110));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    engine.health().record("a", Some(5));
    route(&state, "verified").udp.unwrap().on_reply();
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(route(&state, "unsaved").outbound_name, "b");
    assert_eq!(route(&state, "ordered").outbound_name, "a");
    let first = route(&state, "cooling");
    assert_eq!(first.outbound_name, "hy");
    assert!(first.udp.unwrap().on_unanswered_initials());
    assert_eq!(route(&state, "cooling").outbound_name, "b");
    assert_eq!(
        state
            .dns_route("cooling", "dns.test", 443, Network::Udp)
            .unwrap()
            .0,
        "a"
    );

    engine.health().record("web", None);
    assert_eq!(route(&state, "auto").outbound_name, "a");
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "cooling").outbound_name, "hy");
    route(&state, "verified").udp.unwrap().on_reply();
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "cooling").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn repeated_stalls_align_tcp_with_the_verified_alternative_without_editing_http_health() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, hy, B]}
  - {name: verified, type: fallback, proxies: [b]}
  - {name: other, type: url-test, proxies: [web, a, hy]}",
    ))
    .unwrap();
    let state = engine.current();
    for (name, delay) in [("a", 50), ("hy", 5), ("b", 100)] {
        engine.health().record(name, Some(delay));
    }
    engine.health().set_selected("auto", "a");
    engine.health().set_selected("other", "web");
    route(&state, "verified").udp.unwrap().on_reply();
    let first = route(&state, "auto").udp.unwrap();
    let second = route(&state, "auto").udp.unwrap();
    let late = route(&state, "auto").udp.unwrap();
    first.on_reply();
    second.on_reply();
    first.on_quic_stall();
    first.on_relay_error(&ProxyError::Io(io::ErrorKind::BrokenPipe.into()));
    let tcp = || {
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name
    };
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(tcp(), "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));

    second.on_quic_stall();
    late.on_reply();
    assert_eq!(tcp(), "b");
    assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(route(&state, "other").outbound_name, "hy");
    assert_eq!(engine.group_now("other").as_deref(), Some("web"));
    assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
    let raw = engine.health_entry("a").unwrap();
    assert!(raw.alive);
    assert_eq!(raw.delay, Some(50));
    assert_eq!(raw.consecutive_failures, 0);
    assert_eq!(raw.history.len(), 1);

    engine.health().record("b", None);
    assert_eq!(tcp(), "hy");
    engine.health().record("hy", None);
    // UDP may try an HTTP-dead leaf. TCP still has a working HTTP exit.
    assert_eq!(tcp(), "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    engine.health().record("b", Some(100));
    assert_eq!(tcp(), "b");
    advance(Duration::from_secs(30)).await;
    assert_eq!(tcp(), "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    assert_eq!(route(&state, "auto").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn dead_nested_pin_allows_alignment_after_repeated_quic_stalls_without_waking_probes() {
    let mut config = config(
        "  - {name: auto, type: url-test, proxies: [Pick, a, b], url: 'http://group.test/'}
  - {name: Pick, type: select, proxies: [tuic, Lazy]}
  - {name: Lazy, type: fallback, proxies: [hy], lazy: true}",
    );
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec!["hy".into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..Default::default()
            },
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.select_group("Pick", "Lazy").unwrap();
    engine.select_group("auto", "Pick").unwrap();
    engine.health().set_selected("auto", "Pick");
    engine.health().record("hy", Some(1));
    let local = &state.group_health["auto"].observations;
    local.record("hy", None);
    let tcp = || state.resolve_flow_route("auto", None).unwrap();
    let first = route(&state, "auto");
    let second = route(&state, "auto");
    for (session, expected) in [(first, "a"), (second, "b")] {
        assert_eq!(session.outbound_name, "a");
        let feedback = session.udp.unwrap();
        feedback.on_reply();
        feedback.on_quic_stall();
        assert_eq!(route(&state, "auto").outbound_name, "b");
        let application = tcp();
        assert_eq!(application.outbound_name, expected);
        assert!(application.tcp.is_some());
        assert_eq!(engine.group_now("auto").as_deref(), Some(expected));
    }
    assert_eq!(engine.group_fixed("auto").as_deref(), Some("Pick"));
    assert_eq!(engine.health().selected("auto").as_deref(), Some("Pick"));
    assert_eq!(state.resolve_route("auto", 0).unwrap().0, "a");
    let lazy = state.group_health["Lazy"].activation.as_ref().unwrap();
    let provider = state.provider_health["sub"].activation.as_ref().unwrap();
    assert!(!lazy.is_active());
    assert!(!provider.is_active());

    local.record("hy", Some(100));
    assert_eq!(engine.group_now("auto").as_deref(), Some("Pick"));
    assert_eq!(tcp().outbound_name, "hy");
    assert_eq!(route(&state, "auto").outbound_name, "hy");
}

#[tokio::test(start_paused = true)]
async fn repeated_failures_follow_the_live_tcp_preference_and_leave_its_expiry_intact() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, hy, b]}
  - {name: verified, type: fallback, proxies: [b]}",
    ))
    .unwrap();
    let state = engine.current();
    for (name, delay) in [("a", 5), ("hy", 10), ("b", 100)] {
        engine.health().record(name, Some(delay));
    }
    engine.health().set_selected("auto", "a");
    confirm_backup(&state, "auto").await;
    route(&state, "verified").udp.unwrap().on_reply();
    let first = route(&state, "auto");
    let second = route(&state, "auto");
    assert_eq!(first.outbound_name, "hy");
    assert!(first.udp.unwrap().on_unanswered_initials());
    assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
    advance(Duration::from_secs(10)).await;
    second
        .udp
        .unwrap()
        .on_setup_error(&ProxyError::Unsupported("negotiation".into()));
    let tcp = || {
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name
    };
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(tcp(), "b");
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
    advance(Duration::from_secs(29)).await;
    assert_eq!(tcp(), "b");
    advance(Duration::from_secs(1)).await;
    assert_eq!(tcp(), "hy");
    assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
    advance(Duration::from_secs(20)).await;
    assert_eq!(tcp(), "a");
}

#[tokio::test(start_paused = true)]
async fn tcp_requires_two_failures_in_the_trailing_minute_and_an_active_cooldown() {
    let engine = Engine::new(config("  - {name: auto, type: url-test, proxies: [a, b]}")).unwrap();
    let state = engine.current();
    let fail = || {
        let session = route(&state, "auto");
        assert_eq!(session.outbound_name, "a");
        session
            .udp
            .unwrap()
            .on_relay_error(&ProxyError::Timeout("send".into()));
    };
    fail();
    advance(Duration::from_secs(40)).await;
    fail();
    advance(Duration::from_secs(19)).await;
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    advance(Duration::from_secs(1)).await;
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    advance(Duration::from_secs(10)).await;
    fail();
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    advance(Duration::from_secs(60)).await;
    fail();
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
}

fn fail_two_sessions(state: &EngineState, group: &str) {
    let one = route(state, group);
    let two = route(state, group);
    assert_eq!(one.outbound_name, two.outbound_name);
    for session in [one, two] {
        session
            .udp
            .unwrap()
            .on_setup_error(&ProxyError::Timeout("setup".into()));
    }
}

#[test]
fn alignment_follows_the_udp_eligible_alternative_and_respects_a_live_pin() {
    for (udp, expected) in [(true, "b"), (false, "c")] {
        let config = xudao_config::parse_mihomo(&format!(
            r#"
mixed-port: 7890
proxies:
  - {{name: a, type: socks5, server: 127.0.0.1, port: 1}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: 2, udp: {udp}}}
  - {{name: c, type: socks5, server: 127.0.0.1, port: 3}}
proxy-groups:
  - {{name: auto, type: url-test, proxies: [a, b, c]}}
rules: ['MATCH,auto']
"#
        ))
        .unwrap()
        .config;
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        for (name, delay) in [("a", 5), ("b", 10), ("c", 30)] {
            engine.health().record(name, Some(delay));
        }
        state.refresh_url_test("auto");
        let tcp = || state.resolve_flow_route("auto", None).unwrap();
        assert_eq!(tcp().outbound_name, "a");
        fail_two_sessions(&state, "auto");
        assert_eq!(route(&state, "auto").outbound_name, expected);
        assert_eq!(tcp().outbound_name, expected);
        assert_eq!(engine.group_now("auto").as_deref(), Some(expected));

        engine.select_group("auto", "a").unwrap();
        assert_eq!(tcp().outbound_name, "a");
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        assert_eq!(route(&state, "auto").outbound_name, expected);
    }
}

#[test]
fn alignment_respects_disabled_url_test_and_nested_groups() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, blocked, hy]}
  - {name: blocked, type: select, proxies: [b], disable-udp: true}
  - {name: off, type: url-test, proxies: [a, b], disable-udp: true}",
    ))
    .unwrap();
    let state = engine.current();
    for (name, delay) in [("a", 5), ("b", 10), ("hy", 30)] {
        engine.health().record(name, Some(delay));
    }
    fail_two_sessions(&state, "auto");
    assert!(state.resolve_udp_route("off", None, 443).is_none());
    assert_eq!(route(&state, "auto").outbound_name, "hy");
    for (group, expected) in [("off", "a"), ("auto", "hy")] {
        let tcp = state.resolve_flow_route(group, None).unwrap();
        assert_eq!(tcp.outbound_name, expected);
        assert_eq!(engine.group_now(group).as_deref(), Some(expected));
    }
}

#[test]
fn alignment_stops_at_a_udp_disabled_selector_only_on_that_path() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: inner, type: select, proxies: [auto]}
  - {name: off, type: select, proxies: [inner], disable-udp: true}
  - {name: outer, type: select, proxies: [off, inner]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group(GLOBAL, "outer").unwrap();
    engine.health().record("a", Some(10));
    engine.health().record("b", Some(30));
    let tcp = || state.resolve_flow_route(GLOBAL, None).unwrap();
    assert_eq!(tcp().outbound_name, "a");
    fail_two_sessions(&state, "auto");
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    assert!(state.resolve_udp_route(GLOBAL, None, 443).is_none());
    let blocked = tcp();
    assert_eq!(blocked.groups, [GLOBAL, "outer", "off", "inner", "auto"]);
    assert_eq!(blocked.outbound_name, "a");
    assert!(blocked.tcp.is_some());
    let disabled = engine.proxy_view();

    engine.select_group("outer", "inner").unwrap();
    assert_eq!(route(&state, GLOBAL).outbound_name, "b");
    assert_eq!(tcp().outbound_name, "b");
    let enabled = engine.proxy_view();
    engine.select_group("auto", "a").unwrap();
    assert_eq!(tcp().outbound_name, "a");
    for (view, expected) in [(disabled, 10), (enabled, 30), (engine.proxy_view(), 10)] {
        let (now, delay, health) = view.group_preview(GLOBAL).unwrap();
        assert_eq!(now, "outer");
        assert_eq!(delay, expected);
        assert_eq!(health.unwrap().delay, Some(expected));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn preview_reports_the_verified_secondary_leaf_through_a_selector() {
    let engine = Engine::new(config(
        "  - {name: auto, type: fallback, proxies: [pick, Fast]}
  - {name: pick, type: select, proxies: [a, b]}
  - {name: Fast, type: url-test, proxies: [b, hy]}
  - {name: outer, type: select, proxies: [auto]}",
    ))
    .unwrap();
    engine.select_group("Fast", "hy").unwrap();
    engine.health().record("a", None);
    engine.health().record("b", Some(5));
    engine.health().record("hy", Some(40));
    let state = engine.current();
    let tcp = state.resolve_flow_route("outer", None).unwrap();
    assert_eq!(tcp.groups, ["outer", "auto", "Fast"]);
    assert_eq!(tcp.outbound_name, "hy");
    for (group, member) in [("auto", "Fast"), ("outer", "auto")] {
        let (now, delay, health) = engine.group_preview(group).unwrap();
        assert_eq!(now, member);
        assert_eq!(delay, 40);
        assert_eq!(health.unwrap().history.back().unwrap().delay, Some(40));
    }
}

#[test]
fn alignment_only_applies_to_unpinned_application_url_test_routes() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: pick, type: select, proxies: [auto, a]}
  - {name: ordered, type: fallback, proxies: [a, b]}
  - {name: parent, type: fallback, proxies: [auto, b]}
  - {name: pool, type: load-balance, proxies: [auto, a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group(GLOBAL, "pick").unwrap();
    fail_two_sessions(&state, GLOBAL);
    let tcp = |name| state.resolve_flow_route(name, None).unwrap().outbound_name;
    let chosen = state.resolve_flow_route(GLOBAL, None).unwrap();
    assert_eq!(chosen.outbound_name, "b");
    assert_eq!(chosen.groups, [GLOBAL, "pick", "auto"]);
    assert_eq!(engine.group_now("pick").as_deref(), Some("auto"));
    assert_eq!(tcp("a"), "a");
    assert_eq!(tcp("ordered"), "a");
    assert_eq!(tcp("parent"), "a");
    assert_eq!([tcp("pool"), tcp("pool"), tcp("pool")], ["a", "a", "b"]);
    let dns = Target::parse_authority("127.0.0.1:53").unwrap();
    assert_eq!(
        state
            .resolve_policy(Mode::Global, &dns, Network::Tcp, None)
            .unwrap()
            .outbound_name,
        "a"
    );
    assert_eq!(
        state
            .dns_route(GLOBAL, "dns.test", 443, Network::Tcp)
            .unwrap()
            .0,
        "a"
    );
    let a = state.find_outbound("a").unwrap().1;
    assert!(std::ptr::eq(state.provider_route(GLOBAL).unwrap().0, a));
    assert!(std::ptr::eq(state.geo_route("geo.test", 443).unwrap().0, a));

    engine.select_group("auto", "a").unwrap();
    assert_eq!(tcp(GLOBAL), "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    assert_eq!(route(&state, GLOBAL).outbound_name, "b");
    assert_eq!(
        state
            .resolve_udp_route(GLOBAL, None, 8443)
            .unwrap()
            .outbound_name,
        "a"
    );
    engine.clear_group_selection("auto").unwrap();
    assert_eq!(tcp(GLOBAL), "b");
    engine.select_group("pick", "a").unwrap();
    assert_eq!(tcp(GLOBAL), "a");
    assert_eq!(route(&state, GLOBAL).outbound_name, "a");
}

#[test]
fn alignment_never_descends_into_groups_or_substitutes_a_non_proxy() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, pool, b]}
  - {name: pool, type: load-balance, proxies: [b, hy], lazy: true}
  - {name: local, type: url-test, proxies: [a, DIRECT, b]}
  - {name: unsupported, type: url-test, proxies: [a, REJECT, web]}
  - {name: bypass, type: url-test, proxies: [DIRECT, b]}
  - {name: plain, type: url-test, proxies: [a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().set_selected("auto", "a");
    fail_two_sessions(&state, "auto");
    for group in ["auto", "local", "unsupported"] {
        assert_eq!(engine.group_now(group).as_deref(), Some("a"));
        assert_eq!(
            state.resolve_flow_route(group, None).unwrap().outbound_name,
            "a"
        );
    }
    assert!(
        !state.group_health["pool"]
            .activation
            .as_ref()
            .unwrap()
            .is_active()
    );
    assert_eq!(state.balance_index("pool", Rotation::Shared, false), 0);
    assert_eq!(route(&state, "local").outbound_name, DIRECT);
    fail_two_sessions(&state, "bypass");
    assert_eq!(engine.group_now("bypass").as_deref(), Some(DIRECT));
    assert_eq!(route(&state, "plain").outbound_name, "b");
    fail_two_sessions(&state, "plain");
    assert_eq!(engine.group_now("plain").as_deref(), Some("a"));
}

#[tokio::test(start_paused = true)]
async fn transfer_failures_do_not_open_a_new_direct_route() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, DIRECT, b]}
  - {name: ordered, type: fallback, proxies: [a, DIRECT, b]}
  - {name: only, type: url-test, proxies: [a, DIRECT]}
  - {name: original, type: url-test, proxies: [DIRECT, a, b]}
  - {name: confirmed, type: url-test, proxies: [DIRECT, a, b]}
  - {name: explicit, type: select, proxies: [DIRECT]}
  - {name: nested, type: url-test, proxies: [a, explicit, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().set_selected("confirmed", "b");
    confirm_backup(&state, "confirmed").await;
    engine.health().set_selected("confirmed", DIRECT);
    assert_eq!(route(&state, "confirmed").outbound_name, "a");
    let first = route(&state, "auto").udp.unwrap();
    let second = route(&state, "auto").udp.unwrap();
    first.on_reply();
    first.on_quic_stall();
    for group in ["auto", "ordered", "nested", "confirmed"] {
        assert_eq!(route(&state, group).outbound_name, "b", "{group}");
    }
    assert_eq!(route(&state, "only").outbound_name, "a");
    assert_eq!(route(&state, "original").outbound_name, DIRECT);
    assert_eq!(route(&state, "explicit").outbound_name, DIRECT);
    second.on_relay_error(&ProxyError::Timeout("send".into()));
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    assert_eq!(engine.group_now("only").as_deref(), Some("a"));
    engine.select_group("auto", DIRECT).unwrap();
    assert_eq!(route(&state, "auto").outbound_name, DIRECT);
    engine.clear_group_selection("auto").unwrap();
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn mixed_pools_charge_only_the_baseline_turn_and_keep_direct_in_its_slot() {
    let engine = Engine::new(config(
        "  - {name: auto, type: load-balance, proxies: [a, DIRECT]}
  - {name: mixed, type: load-balance, proxies: [a, DIRECT, b]}
  - {name: filtered, type: load-balance, proxies: [web, a, DIRECT, b]}
  - {name: outer, type: url-test, proxies: [pick]}
  - {name: pick, type: select, proxies: [inner]}
  - {name: inner, type: load-balance, proxies: [a, DIRECT, b]}",
    ))
    .unwrap();
    let state = engine.current();
    let first = route(&state, "auto");
    assert_eq!(first.outbound_name, "a");
    let feedback = first.udp.unwrap();
    feedback.on_reply();
    feedback.on_quic_stall();
    for _ in 0..3 {
        for expected in [DIRECT, "a"] {
            assert_eq!(route(&state, "auto").outbound_name, expected);
        }
    }
    assert_eq!(state.balance_index("auto", Rotation::Shared, false), 7);
    assert_eq!(state.balance_index("auto", Rotation::FilteredUdp, false), 0);
    for group in ["mixed", "filtered", "outer"] {
        for expected in ["b", DIRECT, "b", "b", DIRECT, "b"] {
            let chosen = route(&state, group);
            assert_eq!(chosen.outbound_name, expected, "{group}");
            if group == "outer" {
                assert_eq!(chosen.groups, ["outer", "pick", "inner"]);
            }
        }
    }
    for group in ["mixed", "inner"] {
        assert_eq!(state.balance_index(group, Rotation::Shared, false), 6);
        assert_eq!(state.balance_index(group, Rotation::FilteredUdp, false), 0);
    }
    assert_eq!(
        state.balance_index("filtered", Rotation::FilteredUdp, false),
        6
    );
    assert_eq!(state.balance_index("filtered", Rotation::Shared, false), 0);
    advance(Duration::from_secs(30)).await;
    for group in ["mixed", "filtered", "outer"] {
        for expected in ["a", DIRECT, "b"] {
            assert_eq!(route(&state, group).outbound_name, expected, "{group}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn replacing_a_nested_proxy_still_charges_its_original_mixed_pool() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [pool, b]}
  - {name: pool, type: load-balance, proxies: [a, DIRECT]}
  - {name: seed, type: fallback, proxies: [a]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().set_selected("auto", "pool");
    let failed = route(&state, "seed").udp.unwrap();
    let late = route(&state, "seed").udp.unwrap();
    failed.on_setup_error(&ProxyError::Timeout("setup".into()));
    late.on_reply();
    for turn in 0..6 {
        assert_eq!(engine.group_now("auto").as_deref(), Some("pool"));
        assert_eq!(state.balance_index("pool", Rotation::Shared, false), turn);
        let chosen = route(&state, "auto");
        if turn % 2 == 0 {
            assert_eq!(chosen.outbound_name, "b");
            assert_eq!(chosen.groups, ["auto"]);
        } else {
            assert_eq!(chosen.outbound_name, DIRECT);
            assert_eq!(chosen.groups, ["auto", "pool"]);
        }
        assert_eq!(
            state.balance_index("pool", Rotation::Shared, false),
            turn + 1
        );
        assert_eq!(state.balance_index("pool", Rotation::FilteredUdp, false), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn dead_pin_tcp_retry_requires_a_permitted_backup() {
    let mut config = config(
        "  - {name: auto, type: url-test, proxies: [a, tuic, web]}
  - {name: ordered, type: fallback, proxies: [a, tuic, b, web]}",
    );
    config.inbounds.clear();
    let plain = Engine::new(config.clone()).unwrap();
    let slot = Arc::new(xudao_common::net::ProtectorSlot::default());
    slot.install(|_: std::os::fd::BorrowedFd<'_>| Ok(()))
        .unwrap();
    let protected =
        Engine::new_protected(config, OutboundSockets::protected(Arc::clone(&slot))).unwrap();
    for engine in [&plain, &protected] {
        engine.select_group("auto", "web").unwrap();
        engine.select_group("ordered", "web").unwrap();
        engine.health().record("web", None);
        engine.health().record("a", Some(1));
        engine.health().record("tuic", Some(2));
    }
    confirm_backup(&plain.current(), "auto").await;
    assert_eq!(plain.group_now("auto").as_deref(), Some("tuic"));

    let state = protected.current();
    let slow_primary = |group| {
        let route = state.resolve_flow_route(group, None).unwrap();
        assert_eq!(route.outbound_name, "a");
        assert!(route.tcp.is_some());
        tcp::attempt(route.tcp, route.outbound_name, async {
            tokio::time::sleep(Duration::from_secs(6)).await;
            Ok(())
        })
    };
    assert!(matches!(
        slow_primary("auto").await,
        Ok(tcp::Attempt::Retry(backup)) if backup.name == "tuic"
    ));

    let pending = slow_primary("ordered");
    confirm_backup(&state, "ordered").await;
    assert_eq!(protected.group_now("ordered").as_deref(), Some("tuic"));
    assert_eq!(protected.group_fixed("ordered").as_deref(), Some("web"));
    // The pending setup must recheck even a concurrently confirmed backup.
    slot.revoke();
    assert!(matches!(pending.await, Ok(tcp::Attempt::Connected(()))));
    assert!(matches!(
        slow_primary("auto").await,
        Ok(tcp::Attempt::Connected(()))
    ));
}

#[cfg(not(target_os = "android"))]
#[test]
fn protected_tcp_and_preview_require_a_permitted_udp_winner() {
    let mut config = config(
        "  - {name: auto, type: url-test, proxies: [a, b, tuic]}
  - {name: native, type: url-test, proxies: [a, b, hy]}
  - {name: tunnel, type: url-test, proxies: [a, b]}",
    );
    config.inbounds.clear();
    let slot = Arc::new(xudao_common::net::ProtectorSlot::default());
    slot.install(|_: std::os::fd::BorrowedFd<'_>| Ok(()))
        .unwrap();
    let engine =
        Engine::new_protected(config, OutboundSockets::protected(Arc::clone(&slot))).unwrap();
    let state = engine.current();
    engine.health().record("a", Some(1));
    for flow in [route(&state, "auto"), route(&state, "auto")] {
        assert_eq!(flow.outbound_name, "a");
        let feedback = flow.udp.unwrap();
        feedback.on_reply();
        feedback.on_quic_stall();
    }
    let check = |group, expected| {
        assert_eq!(
            state.resolve_flow_route(group, None).unwrap().outbound_name,
            expected
        );
        assert_eq!(engine.group_now(group).as_deref(), Some(expected));
    };
    // TUIC is the actual cold UDP winner. Do not substitute the runner-up for TCP.
    assert_eq!(route(&state, "auto").outbound_name, "tuic");
    check("auto", "tuic");
    check("native", "hy");
    check("tunnel", "b");
    slot.revoke();
    check("auto", "a");
    check("native", "a");
    check("tunnel", "a");
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_execution_does_not_align_tcp_to_udp() {
    let shared = SharedState {
        isolated_exec: true,
        ..SharedState::new()
    };
    let config = config("  - {name: auto, type: url-test, proxies: [a, b]}");
    let engine = Engine::with_shared(config, Arc::new(shared)).unwrap();
    let state = engine.current();
    fail_two_sessions(&state, "auto");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    assert_eq!(
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "a"
    );
}

#[test]
fn follows_only_the_chosen_selector_and_preserves_explicit_failures() {
    let engine = Engine::new(config(
        "  - {name: Pick, type: select, proxies: [disabled, a, REJECT]}
  - {name: auto, type: fallback, proxies: [web, Pick, b]}
  - {name: manual, type: select, proxies: [auto, disabled]}
  - {name: none, type: url-test, proxies: [disabled, web]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group(GLOBAL, "manual").unwrap();
    let first = route(&state, GLOBAL);
    assert_eq!(first.outbound_name, "b");
    assert_eq!(first.groups, [GLOBAL, "manual", "auto"]);
    assert!(state.resolve_udp_route("Pick", None, 443).is_none());
    let none = route(&state, "none");
    assert_eq!(none.outbound_name, "web");
    assert!(none.udp.is_none());
    engine.select_group("pick", "a").unwrap();
    let chosen = route(&state, GLOBAL);
    assert_eq!(chosen.outbound_name, "a");
    assert_eq!(chosen.groups, [GLOBAL, "manual", "auto", "Pick"]);
    assert_eq!(route(&state, "Pick").outbound_name, "a");
    assert!(route(&state, "a").udp.is_none());
    engine.select_group("Pick", REJECT).unwrap();
    assert!(!chosen.udp.unwrap().on_unanswered_initials());
    assert_eq!(route(&state, "Pick").outbound_name, REJECT);
    assert_eq!(route(&state, GLOBAL).outbound_name, "b");
    engine.select_group("manual", "disabled").unwrap();
    assert!(state.resolve_udp_route(GLOBAL, None, 443).is_none());
}

#[test]
fn saved_capable_off_leaf_is_not_selected_over_a_positive_sibling() {
    let config = xudao_config::parse_mihomo(
        r#"
mixed-port: 7890
proxies:
  - {name: off, type: socks5, server: 127.0.0.1, port: 1, udp: false}
  - {name: b, type: socks5, server: 127.0.0.1, port: 2, udp: true}
proxy-groups:
  - {name: auto, type: url-test, proxies: [off, b]}
rules: ['MATCH,auto']
"#,
    )
    .expect("config")
    .config;
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.health().set_selected("auto", "off");
    let route = state.resolve_udp_route("auto", None, 443).expect("route");
    assert_eq!(route.outbound_name, "b");
}

#[test]
fn transport_only_http_group_preserves_explicit_failure() {
    let mut config = config(
        "  - {name: Solo, type: select, proxies: [web]}
  - {name: auto, type: select, proxies: [web]}",
    );
    config.rules = vec![Rule::parse_mihomo("MATCH,Solo").expect("rule")];
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let route = state
        .resolve_udp_route("Solo", None, 443)
        .expect("transport-only leaf keeps its explicit UDP failure");
    assert_eq!(route.outbound_name, "web");
    assert!(route.udp.is_none());
}

#[test]
fn nested_manual_preferences_override_fallback_order_and_url_test_ranking_until_cleared() {
    let engine = Engine::new(config(
        "  - {name: auto, type: fallback, proxies: [hy, Fast]}
  - {name: Fast, type: url-test, proxies: [a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().record("a", Some(5));
    engine.health().record("b", Some(100));
    engine.health().set_selected("Fast", "a");
    engine.select_group("auto", "fast").unwrap();
    engine.select_group("Fast", "b").unwrap();
    for port in [443, 8443] {
        let chosen = state.resolve_udp_route("auto", None, port).unwrap();
        assert_eq!(chosen.outbound_name, "b");
        assert_eq!(chosen.groups, ["auto", "Fast"]);
    }
    engine.clear_group_selection("Fast").unwrap();
    assert_eq!(route(&state, "auto").outbound_name, "a");
    engine.clear_group_selection("auto").unwrap();
    assert_eq!(route(&state, "auto").outbound_name, "hy");
}

#[test]
fn manual_preferences_skip_unsupported_and_http_dead_nested_leaves() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, Pick]}
  - {name: ordered, type: fallback, proxies: [a, Pick]}
  - {name: Pick, type: select, proxies: [disabled, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().record("a", Some(5));
    for group in ["auto", "ordered"] {
        engine.select_group(group, "Pick").unwrap();
        assert_eq!(route(&state, group).outbound_name, "a");
    }
    engine.select_group("Pick", "b").unwrap();
    engine.health().record("b", None);
    for group in ["auto", "ordered"] {
        assert_eq!(route(&state, group).outbound_name, "a");
    }
    engine.health().record("b", Some(100));
    assert_eq!(route(&state, "auto").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn stalled_manual_preference_retries_automatically_and_only_cools_udp_443() {
    let engine = Engine::new(config("  - {name: auto, type: url-test, proxies: [a, b]}")).unwrap();
    let state = engine.current();
    engine.select_group("auto", "b").unwrap();
    let first = route(&state, "auto");
    assert_eq!(first.outbound_name, "b");
    let mut retry = udp_relay::RetryRoute::capture(&state, &first).unwrap();
    assert!(first.udp.as_ref().unwrap().on_unanswered_initials());
    assert_eq!(retry.resolve(443, first.udp).unwrap().outbound_name, "a");
    let other = state.resolve_udp_route("auto", None, 8443).unwrap();
    assert_eq!(other.outbound_name, "b");
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "auto").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn disabled_udp_member_is_not_a_quic_replacement() {
    let mut config = config(
        "  - {name: auto, type: url-test, proxies: [blocked, a, b]}
  - {name: blocked, type: select, proxies: [web]}",
    );
    config
        .groups
        .get_mut("blocked")
        .expect("blocked group")
        .disable_udp = true;
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.health().record("a", Some(5));
    engine.health().record("b", Some(100));
    engine.health().set_selected("auto", "a");

    let first = route(&state, "auto");
    assert_eq!(first.outbound_name, "a");
    assert!(first.udp.as_ref().unwrap().on_unanswered_initials());
    let retry = route(&state, "auto");
    assert_ne!(retry.outbound_name, "blocked");
    assert_eq!(retry.outbound_name, "b");
}

#[test]
fn group_udp_reports_reference_leaf_semantics() {
    let mut config = Config::default();
    config
        .outbounds
        .insert("udp-yes".into(), ConfigOutbound::Direct);
    config
        .outbounds
        .insert("udp-no".into(), ConfigOutbound::Direct);
    config.isolated_udp_disabled.insert("udp-no".into());
    let mut inner = ProxyGroup::new(
        "inner",
        GroupKind::Select,
        vec!["udp-yes".into(), "udp-no".into()],
    );
    inner.default_selected = Some("udp-yes".into());
    let mut outer = ProxyGroup::new(
        "outer",
        GroupKind::Select,
        vec!["inner".into(), "udp-yes".into()],
    );
    outer.default_selected = Some("inner".into());
    let lb = ProxyGroup::new(
        "lb",
        GroupKind::LoadBalance,
        vec!["udp-no".into(), "udp-yes".into()],
    );
    config.groups.insert("inner".into(), inner);
    config.groups.insert("outer".into(), outer);
    config.groups.insert("lb".into(), lb);
    let engine = Engine::new(config).unwrap();
    assert!(engine.group_udp("inner"));
    assert!(engine.group_udp("outer"));
    assert!(engine.group_udp("lb"));
    assert!(!engine.group_udp("missing"));
    engine.select_group("inner", "udp-no").unwrap();
    assert!(!engine.group_udp("inner"));
    assert!(!engine.group_udp("outer"));
}

#[test]
fn udp_443_follows_cold_and_saved_tcp_choices_until_http_refresh() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, hy, tuic], tolerance: 50}
  - {name: other, type: url-test, proxies: [b, tuic, hy]}
  - {name: local, type: url-test, proxies: [DIRECT, hy]}
  - {name: ordered, type: fallback, proxies: [a, hy]}",
    ))
    .unwrap();
    let state = engine.current();
    assert_eq!(route(&state, "auto").outbound_name, "a");
    let dns = state
        .dns_route("other", "127.0.0.1", 53, Network::Udp)
        .unwrap();
    assert_eq!(dns.0, "tuic");
    let tcp_dns = state.dns_proxy_route("other", "127.0.0.1", 53).unwrap();
    assert_eq!(tcp_dns.0, "b");
    assert_eq!(route(&state, "local").outbound_name, DIRECT);
    assert_eq!(route(&state, "ordered").outbound_name, "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    engine.health().record("a", Some(60));
    assert_eq!(route(&state, "auto").outbound_name, "a");
    engine.health().set_selected("auto", "a");
    engine.health().record("hy", Some(10));
    assert_eq!(route(&state, "auto").outbound_name, "a");
    engine.health().record("hy", Some(9));
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    let other = state.resolve_udp_route("auto", None, 8443).unwrap();
    assert_eq!(other.outbound_name, "hy");
    state.refresh_url_test("auto");
    assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
    assert_eq!(route(&state, "auto").outbound_name, "hy");
}

#[tokio::test(start_paused = true)]
async fn replies_only_favor_alternatives_until_expiry_or_tcp_recovery() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: backup, type: url-test, proxies: [a, b, web]}
  - {name: ordered, type: fallback, proxies: [a, b]}
  - {name: pool, type: load-balance, proxies: [a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().record("a", Some(5));
    engine.health().record("b", Some(100));
    engine.health().set_selected("auto", "a");
    assert!(route(&state, "auto").udp.unwrap().on_unanswered_initials());
    let retry = route(&state, "auto");
    assert_eq!(retry.outbound_name, "b");
    retry.udp.unwrap().on_reply();
    let other = state.resolve_udp_route("auto", None, 8443).unwrap();
    assert_eq!(other.outbound_name, "a");
    assert!(other.udp.is_none());
    assert_eq!(
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "a"
    );
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    assert_eq!(engine.health_entry("a").unwrap().history.len(), 1);
    assert_eq!(engine.health_entry("b").unwrap().history.len(), 1);
    engine.health().record("a", Some(1));
    advance(Duration::from_secs(29)).await;
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(route(&state, "ordered").outbound_name, "b");
    advance(Duration::from_secs(1)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert_eq!(route(&state, "ordered").outbound_name, "a");
    assert_eq!(route(&state, "pool").outbound_name, "a");

    // The fastest HTTP member of backup is TCP-only. Its alternatives still use replies.
    engine.health().record("web", Some(0));
    assert_eq!(engine.group_now("backup").as_deref(), Some("web"));
    advance(Duration::from_secs(29)).await;
    assert_eq!(route(&state, "backup").outbound_name, "b");
    engine.health().record("b", None);
    assert_eq!(route(&state, "backup").outbound_name, "a");
    engine.health().record("b", Some(100));
    assert_eq!(route(&state, "backup").outbound_name, "b");
    advance(Duration::from_secs(1)).await;
    assert_eq!(route(&state, "backup").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn unsaved_http_winner_beats_a_verified_leaf_unless_cooling() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [b, a, hy]}
  - {name: other, type: fallback, proxies: [hy]}",
    ))
    .unwrap();
    let state = engine.current();
    route(&state, "other").udp.unwrap().on_reply();
    assert_eq!(route(&state, "auto").outbound_name, "b");
    engine.health().record("b", Some(10));
    engine.health().record("a", Some(5));
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    let first = route(&state, "auto");
    assert_eq!(first.outbound_name, "a");
    assert!(first.udp.unwrap().on_unanswered_initials());
    assert_eq!(route(&state, "auto").outbound_name, "hy");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
    engine.health().record("b", Some(5));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(engine.health().selected("auto"), None);
}

#[test]
fn dead_or_missing_saved_member_follows_tcp_over_a_verified_udp_leaf() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [b, a, hy]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.health().record("a", Some(5));
    engine.health().record("b", Some(100));
    engine.health().set_selected("auto", "b");
    let verified = route(&state, "auto");
    assert_eq!(verified.outbound_name, "b");
    verified.udp.unwrap().on_reply();

    engine.health().record("hy", None);
    for saved in ["hy", "removed"] {
        engine.health().set_selected("auto", saved);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        let tcp = state.resolve_flow_route("auto", None).unwrap();
        assert_eq!(tcp.outbound_name, "a");
        assert_eq!(
            route(&state, "auto").outbound_name,
            tcp.outbound_name,
            "{saved}"
        );
        assert_eq!(engine.health().selected("auto").as_deref(), Some(saved));
    }

    engine.health().record("hy", Some(120));
    engine.health().set_selected("auto", "hy");
    let live = route(&state, "auto");
    assert_eq!(live.outbound_name, "hy");
    assert!(live.udp.unwrap().on_unanswered_initials());
    assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
    assert_eq!(route(&state, "auto").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn all_http_dead_still_skips_unsupported_and_cooled_leaves() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [web, a, b]}
  - {name: alias, type: select, proxies: [a, b]}
  - {name: sole, type: fallback, proxies: [web, alias, a, REJECT]}",
    ))
    .unwrap();
    let state = engine.current();
    for member in ["a", "b"] {
        engine.health().record(member, None);
    }
    let sole = route(&state, "sole");
    assert_eq!(sole.outbound_name, "a");
    let feedback = sole.udp.unwrap();
    assert!(!feedback.on_unanswered_initials());
    advance(Duration::from_secs(30)).await;
    let first = route(&state, "auto");
    assert_eq!(first.outbound_name, "a");
    assert!(first.udp.unwrap().on_unanswered_initials());
    let retry = route(&state, "auto");
    assert_eq!(retry.outbound_name, "b");
    assert!(!retry.udp.unwrap().on_unanswered_initials());
    assert_eq!(route(&state, "auto").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn overlapping_timeouts_find_the_remaining_leaf_without_taking_its_turn() {
    let engine = Engine::new(config(
        "  - {name: auto, type: load-balance, proxies: [a, b, hy]}",
    ))
    .unwrap();
    let state = engine.current();
    let a = route(&state, "auto");
    let b = route(&state, "auto");
    assert_eq!((a.outbound_name, b.outbound_name), ("a", "b"));
    assert!(a.udp.unwrap().on_unanswered_initials());
    assert!(b.udp.unwrap().on_unanswered_initials());
    assert_eq!(engine.group_now("auto").as_deref(), Some("hy"));
    let remaining = route(&state, "auto");
    assert_eq!(remaining.outbound_name, "hy");
    assert!(!remaining.udp.unwrap().on_unanswered_initials());
}

#[test]
fn timeout_preview_does_not_activate_a_nested_pool_or_its_provider() {
    let mut config = config(
        "  - {name: auto, type: fallback, proxies: [a, manual], url: 'http://group.test/'}
  - {name: manual, type: select, proxies: [pool, REJECT]}
  - {name: pool, type: load-balance, proxies: [b, hy], lazy: true}",
    );
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec!["b".into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..HealthCheckConfig::default()
            },
        ),
    );
    let state = Engine::new(config).unwrap().current();
    let first = route(&state, "auto");
    assert!(first.udp.unwrap().on_unanswered_initials());
    assert!(
        !state.group_health["pool"]
            .activation
            .as_ref()
            .unwrap()
            .is_active()
    );
    assert!(
        !state.provider_health["sub"]
            .activation
            .as_ref()
            .unwrap()
            .is_active()
    );
    assert_eq!(route(&state, "auto").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn last_writer_controls_dns_and_direct_but_cannot_clear_application_cooldown() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, DIRECT]}
  - {name: ordered, type: fallback, proxies: [a, DIRECT]}
  - {name: pinned, type: url-test, proxies: [a, DIRECT]}
  - {name: mixed, type: url-test, proxies: [a, DIRECT, b]}
  - {name: proxies, type: url-test, proxies: [a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    engine.select_group("pinned", "a").unwrap();
    let dns = || {
        state
            .dns_dialer
            .select_upstream(Some("auto"), "127.0.0.1", 443, true)
            .unwrap()
    };
    for initial in [false, true] {
        let failed = route(&state, "auto").udp.unwrap();
        let concurrent = route(&state, "auto").udp.unwrap();
        if initial {
            assert!(failed.on_unanswered_initials());
        } else {
            failed.on_setup_error(&ProxyError::Timeout("setup".into()));
        }
        assert_eq!(dns(), DIRECT);
        assert_eq!(route(&state, "auto").outbound_name, DIRECT);
        // Exercise both an equal timestamp and a reply after the failure.
        if !initial {
            advance(Duration::from_millis(20)).await;
        }
        concurrent.on_reply();
        assert_eq!(dns(), "a");
        for group in ["auto", "ordered", "pinned"] {
            assert_eq!(route(&state, group).outbound_name, "a", "{group}");
        }
        for group in ["mixed", "proxies"] {
            assert_eq!(route(&state, group).outbound_name, "b", "{group}");
        }
        advance(Duration::from_secs(30)).await;
        assert_eq!(route(&state, "proxies").outbound_name, "a");
    }
}

#[tokio::test]
async fn socks_udp_setup_eof_keeps_the_proxy_for_application_and_dns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = config("  - {name: auto, type: url-test, proxies: [b, DIRECT]}");
    let ConfigOutbound::Socks5(server) = config.outbounds.get_mut("b").unwrap() else {
        unreachable!()
    };
    server.port = listener.local_addr().unwrap().port();
    let engine = Engine::new(config).unwrap();
    engine.select_group("auto", "b").unwrap();
    let state = engine.current();
    let selected = route(&state, "auto");
    let target = Target::parse_authority("127.0.0.1:443").unwrap();
    let (_tx, packets) = mpsc::channel(1);
    let (replies, _rx) = mpsc::channel(1);
    let mut client = udp_relay::Client {
        packets: udp::InboundPackets::Plain(packets),
        suppressed: None,
        replies: udp::OutboundReplies::Plain(replies),
        first_packet: None,
        retry_deadline: None,
        source: "192.0.2.2".parse().unwrap(),
    };
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut associate = [0; 10];
        stream.read_exact(&mut associate).await.unwrap();
        assert_eq!(&associate[..4], &[5, 3, 0, 1]);
        stream.shutdown().await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(client.relay(&selected, &target, &state, None), peer)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(
        state
            .dns_route("auto", "127.0.0.1", 443, Network::Udp)
            .unwrap()
            .0,
        "b"
    );
    assert_eq!(engine.tracker().udp_quality_snapshot().setup_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn setup_only_cools_a_capable_leaf_on_transport_or_negotiation_failure() {
    let state = Engine::new(config("  - {name: auto, type: fallback, proxies: [a, b]}"))
        .unwrap()
        .current();
    let context = "resolving `target.test`";
    for error in [
        ProxyError::Dns {
            context: context.into(),
            source: Arc::new(io::Error::from(io::ErrorKind::TimedOut)),
            temporary: true,
        },
        ProxyError::Protect(ProtectError),
        ProxyError::SocketMark(Arc::new(io::Error::from(io::ErrorKind::PermissionDenied))),
        ProxyError::Io(io::ErrorKind::Interrupted.into()),
        ProxyError::Io(io::ErrorKind::UnexpectedEof.into()),
        ProxyError::Tls(
            "handshake".into(),
            Arc::new(io::ErrorKind::UnexpectedEof.into()),
        ),
        ProxyError::Protocol("authentication failed".into()),
        ProxyError::Rejected,
    ] {
        route(&state, "auto").udp.unwrap().on_setup_error(&error);
        assert_eq!(route(&state, "auto").outbound_name, "a", "{error}");
    }
    for error in [
        ProxyError::Io(io::ErrorKind::ConnectionRefused.into()),
        ProxyError::Io(io::ErrorKind::NetworkUnreachable.into()),
        ProxyError::Io(io::ErrorKind::NetworkDown.into()),
        ProxyError::Timeout("outbound setup".into()),
        ProxyError::Timeout(context.into()),
        ProxyError::Unsupported("UDP negotiation failed".into()),
    ] {
        let feedback = route(&state, "auto").udp.unwrap();
        feedback.on_setup_error(&error);
        assert_eq!(route(&state, "auto").outbound_name, "b", "{error}");
        advance(Duration::from_secs(30)).await;
        assert_eq!(route(&state, "auto").outbound_name, "a");
    }
    assert_eq!(
        state.shared.tracker.udp_quality_snapshot().setup_failures,
        6
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn local_egress_policy_does_not_cool_udp_or_realign_tcp() {
    let engine = Engine::new(config("  - {name: auto, type: url-test, proxies: [a, b]}")).unwrap();
    let state = engine.current();
    assert_eq!(route(&state, "auto").outbound_name, "a");

    // Build the rejection through the production helper. The marker must keep
    // the original I/O kind and the stable diagnostic message.
    let local = ProxyError::Io(xudao_common::net::local_egress_error(
        io::ErrorKind::NetworkUnreachable,
        "E_TUN_EGRESS: no usable default uplink for the destination address family",
    ));
    let ProxyError::Io(inner) = &local else {
        unreachable!()
    };
    assert_eq!(inner.kind(), io::ErrorKind::NetworkUnreachable);
    assert_eq!(
        inner.to_string(),
        "E_TUN_EGRESS: no usable default uplink for the destination address family"
    );

    // Two local route-policy observations are not proxy failures: neither the
    // UDP choice nor the aligned application TCP route may move.
    for _ in 0..2 {
        route(&state, "auto").udp.unwrap().on_setup_error(&local);
        assert_eq!(route(&state, "auto").outbound_name, "a");
        assert_eq!(
            state
                .resolve_flow_route("auto", None)
                .unwrap()
                .outbound_name,
            "a"
        );
    }
    assert_eq!(
        state.shared.tracker.udp_quality_snapshot().setup_failures,
        0
    );

    // A genuine remote NetworkUnreachable keeps its existing categorization:
    // two observations cool the leaf and realign application TCP.
    let remote = ProxyError::Io(io::ErrorKind::NetworkUnreachable.into());
    let one = route(&state, "auto");
    let two = route(&state, "auto");
    assert_eq!(one.outbound_name, "a");
    assert_eq!(two.outbound_name, "a");
    one.udp.unwrap().on_setup_error(&remote);
    two.udp.unwrap().on_setup_error(&remote);
    assert_eq!(
        state.shared.tracker.udp_quality_snapshot().setup_failures,
        2
    );
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "b"
    );
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert_eq!(
        state
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "a"
    );
}

#[tokio::test(start_paused = true)]
async fn relay_only_penalizes_typed_transient_transport_errors() {
    use std::io::ErrorKind;

    let engine = Engine::new(config("  - {name: auto, type: url-test, proxies: [a, b]}")).unwrap();
    let state = engine.current();
    for error in [
        ProxyError::Dns {
            context: "resolving".into(),
            source: Arc::new(io::Error::from(ErrorKind::TimedOut)),
            temporary: true,
        },
        ProxyError::Protect(ProtectError),
        ProxyError::SocketMark(Arc::new(ErrorKind::TimedOut.into())),
        ProxyError::Io(ErrorKind::PermissionDenied.into()),
        ProxyError::Io(ErrorKind::NetworkDown.into()),
        ProxyError::Io(ErrorKind::NetworkUnreachable.into()),
        ProxyError::Io(ErrorKind::Interrupted.into()),
        ProxyError::Tls(
            "certificate".into(),
            Arc::new(ErrorKind::InvalidData.into()),
        ),
        ProxyError::Connect("connection reset".into()),
        ProxyError::Protocol("timed out".into()),
        ProxyError::Unsupported("encoding".into()),
        ProxyError::Rejected,
    ] {
        route(&state, "auto").udp.unwrap().on_relay_error(&error);
        assert_eq!(route(&state, "auto").outbound_name, "a", "{error}");
    }
    assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 0);
    for error in [
        ProxyError::Io(ErrorKind::BrokenPipe.into()),
        ProxyError::Io(ErrorKind::UnexpectedEof.into()),
        ProxyError::Tls(
            "transport".into(),
            Arc::new(ErrorKind::ConnectionReset.into()),
        ),
        ProxyError::Timeout("send".into()),
        ProxyError::XudpPeerError,
    ] {
        route(&state, "auto").udp.unwrap().on_relay_error(&error);
        assert_eq!(route(&state, "auto").outbound_name, "b", "{error}");
        advance(Duration::from_secs(30)).await;
        assert_eq!(route(&state, "auto").outbound_name, "a");
    }
    assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 5);
}

#[tokio::test(start_paused = true)]
async fn known_xudp_peer_error_cools_once_even_after_a_reply() {
    let engine = Engine::new(config("  - {name: auto, type: url-test, proxies: [a, b]}")).unwrap();
    let state = engine.current();
    let udp = route(&state, "auto").udp.unwrap();
    udp.on_reply();
    udp.on_relay_error(&ProxyError::XudpPeerError);
    assert_eq!(route(&state, "auto").outbound_name, "b");
    let quality = engine.tracker().udp_quality_snapshot();
    assert_eq!(quality.first_replies, 1);
    assert_eq!(quality.relay_failures, 1);
    advance(Duration::from_secs(30)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
}

#[tokio::test(start_paused = true)]
async fn concurrent_and_late_first_replies_cannot_erase_a_session_failure() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: other, type: url-test, proxies: [web, b, a]}",
    ))
    .unwrap();
    let state = engine.current();
    assert_eq!(route(&state, "other").outbound_name, "b");
    let session = || route(&state, "auto").udp.unwrap();
    let established = session();
    let concurrent = session();
    let late = session();
    established.on_reply();
    let barrier = std::sync::Barrier::new(2);
    let clock = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _guard = clock.enter();
            barrier.wait();
            concurrent.on_reply();
        });
        barrier.wait();
        established.on_quic_stall();
    });
    assert!(established.stalled_selection.get().is_none());
    assert_eq!(route(&state, "auto").outbound_name, "b");
    advance(Duration::from_secs(29)).await;
    late.on_reply();
    established.on_relay_error(&ProxyError::Timeout("send".into()));
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    advance(Duration::from_secs(1)).await;
    assert_eq!(route(&state, "auto").outbound_name, "a");
    // A newer first reply can rank alternatives once the cooldown ends.
    assert_eq!(route(&state, "other").outbound_name, "a");

    let silent = session();
    let other = session();
    assert!(silent.on_unanswered_initials());
    other.on_reply();
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(
        engine.tracker().udp_quality_snapshot(),
        crate::tracker::UdpQualitySnapshot {
            first_replies: 4,
            setup_failures: 0,
            unanswered_initials: 1,
            quic_stalls: 1,
            relay_failures: 1,
        }
    );
}

#[test]
fn saved_selector_uses_the_actual_leaf_and_group_health_override() {
    let mut config = config(
        "  - {name: auto, type: url-test, proxies: [b, Pick, hy], lazy: true, max-failed-times: 2, url: 'http://group.test/'}
  - {name: Pick, type: select, proxies: [disabled, a, tuic]}",
    );
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec!["a".into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..HealthCheckConfig::default()
            },
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let observations = &state.group_health["auto"].observations;
    let provider = state.provider_health["sub"].activation.as_ref().unwrap();
    engine.health().set_selected("auto", "PICK");
    let backup = route(&state, "auto");
    assert_eq!(backup.outbound_name, "hy");
    assert!(!provider.is_active());
    backup.udp.unwrap().on_reply();

    engine.select_group("Pick", "a").unwrap();
    engine.health().record("b", Some(1));
    engine.health().record("a", None);
    engine.health().record("a", None);
    observations.record("a", Some(100));
    let chosen = route(&state, "auto");
    assert_eq!(chosen.outbound_name, "a");
    assert_eq!(chosen.groups, ["auto", "Pick"]);
    assert!(provider.is_active());
    observations.record("a", None);
    assert_eq!(route(&state, "auto").outbound_name, "a");
    engine.health().record("a", Some(1));
    observations.record("a", None);
    // The selected leaf has failed the group's checks. The fastest live leaf wins again.
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(route(&state, "Pick").outbound_name, "a");
}

#[test]
fn rank_the_actual_nested_member_and_advance_only_the_routed_pools_once() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [manual, hy]}
  - {name: manual, type: select, proxies: [pool, b]}
  - {name: pool, type: load-balance, proxies: [disabled, a, b], lazy: true}",
    ))
    .unwrap();
    let state = engine.current();
    for (member, delay) in [("a", 100), ("b", 1), ("hy", 10)] {
        engine.health().record(member, Some(delay));
    }
    let pool = state.group_health["pool"].activation.as_ref().unwrap();
    assert_eq!(route(&state, "auto").outbound_name, "hy");
    assert!(!pool.is_active());
    assert_eq!(route(&state, "pool").outbound_name, "a");
    assert!(pool.is_active());
    let nested = route(&state, "auto");
    assert_eq!(nested.outbound_name, "b");
    assert_eq!(nested.groups, ["auto", "manual", "pool"]);
    assert_eq!(route(&state, "auto").outbound_name, "hy");
    assert_eq!(route(&state, "pool").outbound_name, "a");

    engine.health().set_selected("auto", "manual");
    assert_eq!(route(&state, "auto").outbound_name, "b");
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert_eq!(state.balance_index("pool", Rotation::Shared, false), 0);
}

#[test]
fn alternating_tcp_and_udp_each_rotate_over_their_eligible_pool() {
    let state = Engine::new(config(
        "  - {name: auto, type: load-balance, proxies: [web, a, b]}",
    ))
    .unwrap()
    .current();
    for (tcp, udp) in [("web", "a"), ("a", "b"), ("b", "a"), ("web", "b")] {
        assert_eq!(
            state
                .resolve_flow_route("auto", None)
                .unwrap()
                .outbound_name,
            tcp
        );
        assert_eq!(route(&state, "auto").outbound_name, udp);
    }
}

#[test]
fn a_concurrent_rotation_cannot_substitute_an_unranked_nested_leaf() {
    let engine = Engine::new(config(
        "  - {name: auto, type: url-test, proxies: [manual, hy]}
  - {name: manual, type: select, proxies: [pool]}
  - {name: pool, type: load-balance, proxies: [a, b]}",
    ))
    .unwrap();
    let state = engine.current();
    for (member, delay) in [("a", 1), ("b", 100), ("hy", 10)] {
        engine.health().record(member, Some(delay));
    }
    let mut interleaved = false;
    let (chosen, _, _) = state
        .walk_udp("auto", 443, RoutePurpose::Application, |group| {
            // The parent already ranked a. Another flow consumes that slot before
            // this walk reaches the pool, whose next leaf b would lose to hy.
            if group == "manual" {
                interleaved = true;
                assert_eq!(route(&state, "pool").outbound_name, "a");
            }
        })
        .unwrap();
    assert!(interleaved);
    assert_eq!(chosen, "a");
    assert_eq!(route(&state, "pool").outbound_name, "a");
}

#[test]
fn mixed_case_group_references_preserve_spelling_and_resolve_canonical_leaves() {
    let mut config = Config::default();
    let members = (0..4096)
        .map(|i| {
            config
                .outbounds
                .insert(format!("NODE-{i}"), ConfigOutbound::Direct);
            format!("node-{i}")
        })
        .collect();
    config.groups.insert(
        "Pool".into(),
        ProxyGroup::new("Pool", GroupKind::UrlTest, members),
    );
    config.groups.insert(
        "Manual".into(),
        ProxyGroup::new(
            "Manual",
            GroupKind::Select,
            vec!["pool".into(), "node-1".into(), DIRECT.into()],
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    assert_eq!(state.member_aliases.len(), 4097);
    assert_eq!(state.member_aliases["pool"], "Pool");
    assert_eq!(state.member_aliases["node-4095"], "NODE-4095");
    engine.health().record("NODE-4095", Some(5));
    let udp = route(&state, "Manual");
    assert_eq!(udp.groups, ["Manual", "Pool"]);
    assert_eq!(udp.outbound_name, "NODE-4095");
    assert_eq!(
        engine.proxy_view().groups()["Pool"].members[4095],
        "node-4095"
    );
    assert_eq!(engine.group_now("Pool").as_deref(), Some("node-4095"));
    engine.select_group("MANUAL", "NODE-1").unwrap();
    assert_eq!(engine.group_now("Manual").as_deref(), Some("node-1"));
    assert_eq!(route(&state, "Manual").outbound_name, "NODE-1");
    assert_eq!(
        state
            .resolve_flow_route("Manual", None)
            .unwrap()
            .outbound_name,
        "NODE-1"
    );
}

#[test]
fn a_shared_group_can_still_resolve_on_a_shorter_path() {
    let mut config = config("  - {name: auto, type: url-test, proxies: [b]}");
    let mut member = "a".to_owned();
    for i in 0..16 {
        let name = format!("nested-{i}");
        config.groups.insert(
            name.clone(),
            ProxyGroup::new(&name, GroupKind::UrlTest, vec![member; 3]),
        );
        member = name;
    }
    config.groups.get_mut("auto").unwrap().members = vec![member, "nested-14".into(), "b".into()];
    let state = Engine::new(config).unwrap().current();
    let chosen = route(&state, "auto");
    assert_eq!(chosen.outbound_name, "a");
    assert_eq!(chosen.groups.len(), 16);
    assert_eq!(chosen.groups[1], "nested-14");
}

#[test]
fn lazy_groups_honor_provider_overrides_and_failure_thresholds() {
    let mut config = config(
        "  - {name: auto, type: fallback, proxies: [a, b], lazy: true, max-failed-times: 2, url: 'http://group.test/'}
  - {name: shared, type: fallback, proxies: [a, b], lazy: true}",
    );
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec!["a".into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..HealthCheckConfig::default()
            },
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let plan = &state.group_health["auto"];
    let provider = state.provider_health["sub"].activation.as_ref().unwrap();
    engine.health().record("a", None);
    plan.observations.record("a", None);
    assert!(!provider.is_active());
    assert_eq!(route(&state, "shared").outbound_name, "b");
    assert!(provider.is_active());
    assert!(!plan.activation.as_ref().unwrap().is_active());
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert!(plan.activation.as_ref().unwrap().is_active());
    plan.observations.record("a", None);
    assert_eq!(route(&state, "auto").outbound_name, "b");
    plan.observations.record("a", Some(20));
    assert_eq!(route(&state, "auto").outbound_name, "a");
    assert_eq!(route(&state, "shared").outbound_name, "b");
}

#[tokio::test(start_paused = true)]
async fn adaptive_quic_is_opt_in_and_late_reports_stay_on_the_retired_snapshot() {
    const INITIAL: &[u8] =
        include_bytes!("../../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
    let mut config = config("  - {name: auto, type: select, proxies: [hy]}");
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let disabled = engine.current();
    let flow = disabled
        .lookup_target(Target::parse_authority("video.test:443").unwrap())
        .unwrap()
        .flow;
    assert_eq!(
        engine.quic_fallback_snapshot(),
        QuicFallbackSnapshot::default()
    );
    assert!(
        disabled
            .quic_session(&route(&disabled, "hy"), &flow)
            .is_none()
    );

    config.adaptive_quic = true;
    server.reload(config.clone()).unwrap();
    let old = engine.current();
    assert!(old.quic_session(&route(&old, "tuic"), &flow).is_none());
    for address in ["video.test:53", "video.test:8443", "127.0.0.1:443"] {
        let excluded = old
            .lookup_target(Target::parse_authority(address).unwrap())
            .unwrap()
            .flow;
        let selected = old
            .resolve_udp_route("hy", None, excluded.target.port)
            .unwrap();
        assert!(old.quic_session(&selected, &excluded).is_none());
    }
    let open = || {
        old.quic_session(&route(&old, "auto"), &flow)
            .unwrap()
            .admit(INITIAL)
            .unwrap()
            .unwrap()
    };
    let late = open();
    open().report(quic_fallback::Failure::Stall);
    open().report(quic_fallback::Failure::Stall);
    assert_eq!(engine.quic_fallback_snapshot().active_cooldowns, 1);
    server.reload(config.clone()).unwrap();
    late.report(quic_fallback::Failure::UnansweredInitials);
    assert_eq!(
        engine.quic_fallback_snapshot(),
        QuicFallbackSnapshot {
            enabled: true,
            ..Default::default()
        }
    );

    let isolated = Engine::with_shared(
        config,
        Arc::new(SharedState {
            isolated_exec: true,
            ..SharedState::new()
        }),
    )
    .unwrap()
    .current();
    assert!(
        isolated
            .quic_session(&route(&isolated, "hy"), &flow)
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn hysteria2_dialers_share_engine_counters_across_reload() {
    let config = config("  - {name: auto, type: fallback, proxies: [hy], lazy: true}");
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let stats = &engine.shared.hysteria2_udp;
    let old = engine.current();
    server.reload(config).unwrap();
    for state in [old, engine.current()] {
        let before = Arc::strong_count(stats);
        let _dialer = state.dialer.clone();
        assert_eq!(Arc::strong_count(stats), before + 1);
    }
    assert_eq!(engine.hysteria2_udp_snapshot(), Default::default());
}

#[tokio::test(start_paused = true)]
async fn reload_copies_only_unchanged_leaves_and_isolates_late_observations() {
    let mut config = config(
        "  - {name: auto, type: fallback, proxies: [a, b], lazy: true}
  - {name: fast, type: url-test, proxies: [a, b], lazy: true}",
    );
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    let late = route(&old, "auto").udp.unwrap();
    assert!(route(&old, "auto").udp.unwrap().on_unanswered_initials());
    advance(Duration::from_secs(10)).await;
    server.reload(config.clone()).unwrap();
    late.on_reply();
    late.on_quic_stall();
    assert_eq!(engine.group_now("fast").as_deref(), Some("a"));
    let current = engine.current();
    assert_eq!(route(&current, "auto").outbound_name, "b");
    advance(Duration::from_secs(20)).await;
    assert_eq!(route(&current, "auto").outbound_name, "a");
    let late = route(&current, "auto").udp.unwrap();
    assert!(
        route(&current, "auto")
            .udp
            .unwrap()
            .on_unanswered_initials()
    );
    assert_eq!(engine.group_now("fast").as_deref(), Some("b"));
    server.reload(config.clone()).unwrap();
    assert_eq!(engine.group_now("fast").as_deref(), Some("b"));
    let ConfigOutbound::Vless(a) = config.outbounds.get_mut("a").unwrap() else {
        panic!()
    };
    a.port += 100;
    server.reload(config).unwrap();
    assert!(!late.on_unanswered_initials());
    assert_eq!(route(&engine.current(), "auto").outbound_name, "a");
    assert_eq!(engine.group_now("fast").as_deref(), Some("a"));
}
