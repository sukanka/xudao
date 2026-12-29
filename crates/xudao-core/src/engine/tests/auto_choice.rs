use super::*;

fn group(name: &str, kind: GroupKind) -> ProxyGroup {
    ProxyGroup::new(name, kind, vec![DIRECT.into(), REJECT.into()])
}

#[test]
fn only_explicit_choices_are_fixed_and_only_automatic_choices_can_be_cleared() {
    let mut config = Config::default();
    for (name, kind) in [
        ("Pick", GroupKind::Select),
        ("Fast", GroupKind::UrlTest),
        ("Backup", GroupKind::Fallback),
        ("Pool", GroupKind::LoadBalance),
    ] {
        let mut group = group(name, kind);
        group.default_selected = Some(REJECT.into());
        config.groups.insert(name.into(), group);
    }
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    assert_eq!(engine.group_now("Pick").as_deref(), Some(REJECT));
    assert_eq!(engine.group_fixed("Pick"), None);
    assert_eq!(engine.group_fixed("missing"), None);
    assert!(engine.select_group("Pool", DIRECT).is_err());
    for name in ["Pick", "Pool", "missing"] {
        assert!(engine.clear_group_selection(name).is_err());
    }
    engine.select_group("pick", "reject").unwrap();
    assert_eq!(engine.group_fixed("Pick").as_deref(), Some(REJECT));
    for name in ["fast", "backup"] {
        let before = state.group_selection.load_full();
        assert_eq!(engine.group_now(name).as_deref(), Some(DIRECT));
        assert_eq!(engine.group_fixed(name), None);
        engine.select_group(name, "reject").unwrap();
        let pinned = state.group_selection.load_full();
        assert_eq!(pinned.revision, before.revision + 1);
        assert_eq!(engine.group_fixed(name).as_deref(), Some(REJECT));
        assert_eq!(engine.group_now(name).as_deref(), Some(REJECT));
        assert!(engine.select_group(name, "missing").is_err());
        engine.select_group(name, REJECT).unwrap();
        assert!(Arc::ptr_eq(&pinned, &state.group_selection.load()));

        engine.clear_group_selection(name).unwrap();
        let cleared = state.group_selection.load_full();
        assert_eq!(cleared.revision, pinned.revision + 1);
        engine.clear_group_selection(name).unwrap();
        assert!(Arc::ptr_eq(&cleared, &state.group_selection.load()));
        assert_eq!(engine.group_fixed(name), None);
        assert_eq!(engine.group_now(name).as_deref(), Some(DIRECT));
        assert_eq!(
            state.walk_route(name, 0, &pinned, &mut |_| {}).unwrap().0,
            REJECT
        );
    }
    assert_eq!(engine.group_fixed("Pick").as_deref(), Some(REJECT));
}

#[test]
fn url_test_tracks_automatic_winner_while_fixed_and_restores_after_recovery() {
    let engine = engine(GroupKind::UrlTest, &[DIRECT, REJECT]);
    let state = engine.current();
    engine.health().record(DIRECT, Some(10));
    engine.health().record(REJECT, Some(150));
    engine.select_group("auto", REJECT).unwrap();
    let pinned = state.group_selection.load_full();
    state.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some(DIRECT));
    assert_eq!(engine.group_now("auto").as_deref(), Some(REJECT));
    assert_eq!(engine.delay("auto"), Some(150));

    engine.health().record(REJECT, None);
    state.refresh_url_test("auto");
    assert_eq!(engine.group_fixed("auto").as_deref(), Some(REJECT));
    assert_eq!(engine.group_now("auto").as_deref(), Some(DIRECT));
    assert_eq!(engine.delay("auto"), Some(10));
    engine.health().record(REJECT, Some(200));
    assert_eq!(engine.group_now("auto").as_deref(), Some(REJECT));
    assert!(Arc::ptr_eq(&pinned, &state.group_selection.load()));
    engine.clear_group_selection("auto").unwrap();
    assert_eq!(engine.group_now("auto").as_deref(), Some(DIRECT));
}

#[test]
fn url_test_refresh_ignores_a_spike_and_a_dip_but_tracks_sustained_changes() {
    let mut config = Config::default();
    let mut auto = group("auto", GroupKind::UrlTest);
    auto.tolerance_ms = Some(10);
    config.groups.insert("auto".into(), auto);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    for (direct, reject, expected) in [
        (100, 200, DIRECT),
        (100, 200, DIRECT),
        (900, 200, DIRECT),
        (100, 200, DIRECT),
        (100, 1, DIRECT),
        (100, 90, DIRECT), // The median is exactly within tolerance.
        (100, 80, REJECT),
    ] {
        engine.health().record(DIRECT, Some(direct));
        engine.health().record(REJECT, Some(reject));
        state.refresh_url_test("auto");
        assert_eq!(engine.group_now("auto").as_deref(), Some(expected));
        assert_eq!(engine.delay("auto"), Some(direct.min(reject)));
    }
    let entry = engine.health_entry(REJECT).unwrap();
    assert_eq!(entry.delay, Some(80));
    let delays = entry.history.iter().map(|probe| probe.delay);
    assert!(delays.eq([200, 200, 200, 200, 1, 90, 80].map(Some)));
}

#[test]
fn url_test_ignores_alternating_delays_and_isolated_recoveries() {
    let switches = |probes: [Option<u32>; 8]| {
        let mut config = Config::default();
        let mut auto = group("auto", GroupKind::UrlTest);
        auto.tolerance_ms = Some(100);
        auto.max_failed_times = Some(2);
        config.groups.insert("auto".into(), auto);
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let round = |delay| {
            engine.health().record(DIRECT, Some(180));
            engine.health().record(REJECT, delay);
            state.refresh_url_test("auto");
            engine.health().selected("auto").unwrap()
        };
        for _ in 0..3 {
            assert_eq!(round(Some(320)), DIRECT);
        }
        let mut previous = DIRECT.to_owned();
        let mut count = 0;
        for probe in probes {
            let winner = round(probe);
            if winner != previous {
                count += 1;
            }
            previous = winner;
        }
        count
    };
    let alternating = [50, 320, 50, 320, 50, 320, 50, 320].map(Some);
    let recoveries = [None, None, Some(50), None, None, Some(50), None, None];
    assert_eq!([switches(alternating), switches(recoveries)], [0, 0]);
}

#[test]
fn url_test_ranks_all_eligible_challengers_before_switching_application_routes() {
    let config = xudao_config::parse_mihomo(
        r#"
mixed-port: 7890
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1}
  - {name: b, type: socks5, server: 127.0.0.1, port: 2}
  - {name: c, type: socks5, server: 127.0.0.1, port: 3}
  - {name: d, type: socks5, server: 127.0.0.1, port: 4}
proxy-groups:
  - {name: auto, type: url-test, proxies: [b, C, d, a], tolerance: 100}
rules: ['MATCH,auto']
"#,
    )
    .unwrap()
    .config;
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let check = |member: &str, leaf: &str| {
        state.refresh_url_test("auto");
        let tcp = state.resolve_flow_route("auto", None).unwrap();
        let udp = state.resolve_udp_route("auto", None, 443).unwrap();
        assert_eq!(engine.group_now("auto").as_deref(), Some(member));
        assert_eq!(tcp.outbound_name, leaf);
        assert_eq!(udp.outbound_name, leaf);
    };
    // A's ranking delay is 180 despite its latest 400 ms sample.
    for delay in [180, 180, 400] {
        engine.health().record("a", Some(delay));
    }
    engine.health().set_selected("auto", "A");
    engine.health().record("b", Some(5));
    check("a", "a");
    check("a", "a"); // A second refresh is not a second observation.

    // B ranks fastest, but one of its two latest delays equals A's rank.
    engine.health().record("b", Some(180));
    engine.health().record("b", Some(5));
    engine.health().record("c", Some(170));
    engine.health().record("d", Some(60));
    check("a", "a");
    // C and D both rank at 60. Only the ranking delay must beat tolerance.
    engine.health().record("c", Some(60));
    engine.health().record("d", Some(60));
    check("C", "c");
}

#[test]
fn url_test_never_combines_samples_across_selected_leaves_or_health_sources() {
    let mut config = Config::default();
    config
        .outbounds
        .insert("steady".into(), ConfigOutbound::Direct);
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec![DIRECT.into(), REJECT.into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..Default::default()
            },
        ),
    );
    config
        .groups
        .insert("Pick".into(), group("Pick", GroupKind::Select));
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["Pick".into(), "steady".into()],
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let check = |winner: &str| {
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some(winner));
    };
    engine.health().set_selected("auto", "removed");
    engine.health().record("steady", Some(180));
    check("steady"); // A missing winner allows an immediate replacement.

    let local = &state.group_health["auto"].observations;
    for name in [DIRECT, REJECT] {
        engine.health().record(name, Some(5));
        engine.health().record(name, Some(5));
        local.record(name, Some(20));
    }
    check("steady");
    engine.select_group("Pick", REJECT).unwrap();
    local.record(DIRECT, Some(20));
    check("steady");
    local.record(REJECT, Some(20));
    check("Pick");
    let provider = state.provider_health["sub"].activation.as_ref().unwrap();
    assert!(!provider.is_active());
}

#[test]
fn url_test_keeps_a_missing_choice_only_until_its_failure_threshold() {
    let mut config = Config::default();
    let mut auto = group("auto", GroupKind::UrlTest);
    auto.max_failed_times = Some(2);
    config.groups.insert("auto".into(), auto);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.health().record(DIRECT, Some(10));
    engine.health().record(REJECT, Some(200));
    state.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some(DIRECT));

    for (expected, latest) in [(DIRECT, None), (REJECT, Some(200))] {
        engine.health().record(DIRECT, None);
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some(expected));
        assert_eq!(engine.group_now("auto").as_deref(), Some(expected));
        let (now, delay, health) = engine.group_preview("auto").unwrap();
        assert_eq!(now, expected);
        assert_eq!(delay, latest.unwrap_or(0));
        assert_eq!(health.unwrap().history.back().unwrap().delay, latest);
        assert_eq!(engine.delay("auto"), Some(200));
        assert_eq!(engine.delay(DIRECT), None);
        assert!(!engine.is_alive(DIRECT));
    }

    // A candidate below its threshold still needs a current success to win back the group.
    engine.health().record(DIRECT, Some(10));
    engine.health().record(DIRECT, None);
    state.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some(REJECT));
}

#[test]
fn preview_keeps_empty_and_unmeasured_members_at_zero() {
    let mut config = Config::default();
    config
        .groups
        .insert("auto".into(), group("auto", GroupKind::UrlTest));
    config.groups.insert(
        "empty".into(),
        ProxyGroup::new("empty", GroupKind::LoadBalance, Vec::new()),
    );
    let engine = Engine::new(config).unwrap();
    engine.health().set_selected("auto", DIRECT);
    engine.health().record(REJECT, Some(99));
    let view = engine.proxy_view();
    for (name, member) in [("auto", DIRECT), ("empty", "")] {
        let (now, delay, health, udp) = view.group_view(name).unwrap();
        assert_eq!(now, member);
        assert_eq!(delay, 0);
        assert!(health.is_none());
        assert!(udp);
    }
    assert!(view.group_view("missing").is_none());
}

#[test]
fn nested_preview_uses_the_selected_revision_without_rotating_a_pool() {
    let mut config = Config::default();
    let mut pool = group("Pool", GroupKind::LoadBalance);
    pool.lazy = Some(true);
    config.groups.insert("Pool".into(), pool);
    config.groups.insert(
        "Pick".into(),
        ProxyGroup::new(
            "Pick",
            GroupKind::Select,
            vec!["Pool".into(), REJECT.into()],
        ),
    );
    let engine = Engine::new(config).unwrap();
    engine.select_group(GLOBAL, "Pick").unwrap();
    engine.health().record(DIRECT, Some(70));
    engine.health().record(REJECT, Some(10));
    let old = engine.proxy_view();
    engine.select_group("Pick", REJECT).unwrap();
    let current = engine.proxy_view();
    for (view, expected) in [(&old, 70), (&current, 10), (&old, 70)] {
        let (now, delay, health, _) = view.group_view(GLOBAL).unwrap();
        assert_eq!(now, "Pick");
        assert_eq!(delay, expected);
        assert_eq!(
            health.unwrap().history.back().unwrap().delay,
            Some(expected)
        );
    }
    let state = engine.current();
    assert_eq!(state.balance_index("Pool", Rotation::Shared, false), 0);
    assert!(
        !state.group_health["Pool"]
            .activation
            .as_ref()
            .unwrap()
            .is_active()
    );
}

#[test]
fn url_test_drops_a_saved_selector_when_its_chosen_leaf_dies() {
    let mut config = Config::default();
    config
        .groups
        .insert("Pick".into(), group("Pick", GroupKind::Select));
    let mut auto = ProxyGroup::new(
        "auto",
        GroupKind::UrlTest,
        vec!["Pick".into(), DIRECT.into()],
    );
    auto.max_failed_times = Some(2);
    config.groups.insert("auto".into(), auto);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.select_group("Pick", REJECT).unwrap();
    engine.health().record(DIRECT, Some(200));
    engine.health().record(REJECT, Some(10));
    state.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some("Pick"));

    for expected in ["Pick", DIRECT] {
        engine.health().record(REJECT, None);
        state.refresh_url_test("auto");
        assert_eq!(engine.health().selected("auto").as_deref(), Some(expected));
    }
    assert_eq!(engine.group_now("Pick").as_deref(), Some(REJECT));
}

#[test]
fn url_test_ranks_local_observations_without_waking_nested_checks() {
    let mut config = Config::default();
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec![DIRECT.into()],
            HealthCheckConfig {
                enabled: true,
                lazy: Some(true),
                ..Default::default()
            },
        ),
    );
    let mut inner = ProxyGroup::new("Inner", GroupKind::UrlTest, vec![DIRECT.into()]);
    inner.lazy = Some(true);
    config.groups.insert("Inner".into(), inner);
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["Inner".into(), REJECT.into()],
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.health().record(DIRECT, Some(400));
    engine.health().record(REJECT, Some(100));
    let local = &state.group_health["auto"].observations;
    for delay in [10, 20, 900] {
        local.record(DIRECT, Some(delay));
    }
    state.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some("Inner"));
    let inner = state.group_health["Inner"].activation.as_ref().unwrap();
    let provider = state.provider_health["sub"].activation.as_ref().unwrap();
    assert!(!inner.is_active());
    assert!(!provider.is_active());
    assert_eq!(engine.delay("auto"), Some(100));
    assert_eq!(engine.delay(DIRECT), Some(400));
}

#[tokio::test]
async fn nested_preferences_drive_tcp_chains_delays_and_dashboard_probes() {
    let mut config = Config::default();
    config
        .groups
        .insert("Inner".into(), group("Inner", GroupKind::Fallback));
    config.groups.insert(
        "Outer".into(),
        ProxyGroup::new(
            "Outer",
            GroupKind::UrlTest,
            vec![DIRECT.into(), "Inner".into()],
        ),
    );
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.health().record(DIRECT, Some(10));
    engine.health().record(REJECT, Some(120));
    engine.select_group(GLOBAL, "outer").unwrap();
    engine.select_group("Outer", "inner").unwrap();
    engine.select_group("Inner", REJECT).unwrap();
    let route = state.resolve_flow_route(GLOBAL, None).unwrap();
    assert_eq!(route.groups, [GLOBAL, "Outer", "Inner"]);
    assert_eq!(route.outbound_name, REJECT);
    assert_eq!(engine.delay(GLOBAL), Some(120));
    let url = format!("http://{}/status", status_server(204).await);
    assert!(engine.probe_delay(GLOBAL, &url).await.is_err());
    engine.clear_group_selection("Inner").unwrap();
    engine.probe_delay(GLOBAL, &url).await.unwrap();
    assert_eq!(route.outbound_name, REJECT);
    assert_eq!(
        state
            .resolve_flow_route(GLOBAL, None)
            .unwrap()
            .outbound_name,
        DIRECT
    );
}

#[test]
fn a_preferred_selector_is_only_as_healthy_as_its_selected_route() {
    let mut config = Config::default();
    config
        .groups
        .insert("Pick".into(), group("Pick", GroupKind::Select));
    for (name, kind) in [
        ("Fast", GroupKind::UrlTest),
        ("Backup", GroupKind::Fallback),
    ] {
        config.groups.insert(
            name.into(),
            ProxyGroup::new(name, kind, vec![DIRECT.into(), "Pick".into()]),
        );
    }
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.select_group("Pick", REJECT).unwrap();
    engine.health().record(DIRECT, Some(10));
    for name in ["Fast", "Backup"] {
        engine.select_group(name, "Pick").unwrap();
        assert_eq!(state.resolve_route(name, 0).unwrap().0, REJECT);
    }
    engine.health().record(REJECT, None);
    for name in ["Fast", "Backup"] {
        assert_eq!(engine.group_now(name).as_deref(), Some(DIRECT));
        assert_eq!(state.resolve_route(name, 0).unwrap().0, DIRECT);
        assert_eq!(engine.delay(name), Some(10));
    }
    let manual_revision = state.group_selection.load().manual_revision;
    state.clear_failed_fallbacks(manual_revision);
    assert_eq!(engine.group_fixed("Backup"), None);
    assert_eq!(engine.group_fixed("Fast").as_deref(), Some("Pick"));
    engine.health().record(REJECT, Some(100));
    assert_eq!(state.resolve_route("Fast", 0).unwrap().0, REJECT);
    assert_eq!(state.resolve_route("Backup", 0).unwrap().0, DIRECT);
}

#[tokio::test]
async fn failed_fallback_is_cleared_by_group_checks_only_at_its_threshold() {
    let mut config = Config::default();
    let mut backup = group("Backup", GroupKind::Fallback);
    backup.url = Some(format!("http://{}/status", status_server(204).await));
    backup.max_failed_times = Some(2);
    config.groups.insert("Backup".into(), backup);
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    let plan = &state.group_health["Backup"];
    engine.select_group("Backup", REJECT).unwrap();
    let pinned = state.group_selection.load_full();
    state
        .check_targets("Backup", &plan.targets, &plan.settings, Some(plan))
        .await;
    assert_eq!(engine.group_now("Backup").as_deref(), Some(REJECT));
    state
        .check_targets("Backup", &plan.targets, &plan.settings, Some(plan))
        .await;
    assert_eq!(engine.group_fixed("Backup"), None);
    assert_eq!(state.group_selection.load().revision, pinned.revision + 1);
    engine.health().record(REJECT, Some(1));
    assert_eq!(engine.group_now("Backup").as_deref(), Some(DIRECT));
}

#[tokio::test]
async fn provider_failures_clear_shared_but_not_group_local_preferences() {
    let mut config = Config::default();
    let url = format!("http://{}/status", status_server(204).await);
    config.proxy_providers.insert(
        "sub".into(),
        proxy_provider(
            vec![DIRECT.into()],
            HealthCheckConfig {
                enabled: true,
                url: Some(url.clone()),
                expected_status: Some(200),
                ..Default::default()
            },
        ),
    );
    for (name, status) in [("Shared", 200), ("Local", 204)] {
        let mut backup = ProxyGroup::new(name, GroupKind::Fallback, vec![DIRECT.into()]);
        backup.url = Some(url.clone());
        backup.expected_status = Some(status);
        config.groups.insert(name.into(), backup);
    }
    let engine = Engine::new(config).unwrap();
    engine.select_group("Shared", DIRECT).unwrap();
    engine.select_group("Local", DIRECT).unwrap();
    let state = engine.current();
    assert!(state.group_health["Shared"].targets.is_empty());
    let plan = &state.provider_health["sub"];
    state
        .check_targets("sub", &plan.nodes, &plan.settings, None)
        .await;
    assert_eq!(engine.group_fixed("Shared"), None);
    assert_eq!(engine.group_fixed("Local").as_deref(), Some(DIRECT));
}

#[test]
fn overlapping_health_rounds_can_expire_independent_fallbacks() {
    let mut config = Config::default();
    for name in ["First", "Second"] {
        config
            .groups
            .insert(name.into(), group(name, GroupKind::Fallback));
    }
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.select_group("First", DIRECT).unwrap();
    engine.select_group("Second", REJECT).unwrap();
    let start = state.group_selection.load_full();
    engine.health().record(DIRECT, None);
    state.clear_failed_fallbacks(start.manual_revision);
    assert_eq!(engine.group_fixed("First"), None);
    assert_eq!(engine.group_fixed("Second").as_deref(), Some(REJECT));
    engine.health().record(REJECT, None);
    state.clear_failed_fallbacks(start.manual_revision);
    assert_eq!(engine.group_fixed("Second"), None);
    assert_eq!(state.group_selection.load().revision, start.revision + 2);
}

#[test]
fn failed_fallback_reads_are_pure_and_stale_health_cannot_clear_a_new_choice() {
    let engine = engine(GroupKind::Fallback, &[DIRECT, REJECT]);
    let state = engine.current();
    engine.select_group("auto", REJECT).unwrap();
    let stale = state.group_selection.load_full();
    engine.clear_group_selection("auto").unwrap();
    engine.select_group("auto", REJECT).unwrap();
    let current = state.group_selection.load_full();
    engine.health().record(REJECT, None);
    state.clear_failed_fallbacks(stale.manual_revision);
    assert_eq!(engine.group_now("auto").as_deref(), Some(DIRECT));
    assert!(matches!(
        state.provider_route("auto").unwrap().0,
        ProxyOutbound::Direct
    ));
    assert_eq!(engine.group_fixed("auto").as_deref(), Some(REJECT));
    assert!(Arc::ptr_eq(&current, &state.group_selection.load()));
    state.retire();
    state.clear_failed_fallbacks(current.manual_revision);
    assert!(state.clear_group_selection("auto").is_err());
    assert!(Arc::ptr_eq(&current, &state.group_selection.load()));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reload_recanonicalizes_valid_choices_and_drops_stale_or_read_only_ones() {
    let mut config = Config::default();
    for (name, kind) in [
        ("Fast", GroupKind::UrlTest),
        ("Backup", GroupKind::Fallback),
    ] {
        let mut group = group(name, kind);
        group.lazy = Some(true);
        config.groups.insert(name.into(), group);
    }
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    engine.select_group("Fast", REJECT).unwrap();
    engine.select_group("Backup", REJECT).unwrap();
    let mut renamed = config.groups.remove("Fast").unwrap();
    renamed.name = "fast".into();
    renamed.members[1] = "Reject".into();
    config.groups.insert("fast".into(), renamed);
    server.reload(config.clone()).unwrap();
    assert_eq!(engine.group_fixed("Fast").as_deref(), Some("Reject"));
    assert_eq!(engine.group_fixed("Backup").as_deref(), Some(REJECT));
    assert!(old.clear_group_selection("Fast").is_err());
    config.groups.get_mut("fast").unwrap().members.pop();
    config.groups.get_mut("Backup").unwrap().kind = GroupKind::LoadBalance;
    server.reload(config).unwrap();
    assert_eq!(engine.group_fixed("Fast"), None);
    assert_eq!(engine.group_fixed("Backup"), None);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn retired_url_test_snapshot_ignores_a_choice_outside_its_members() {
    let mut config = Config::default();
    for name in ["old-a", "old-b"] {
        config.outbounds.insert(name.into(), ConfigOutbound::Direct);
    }
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["old-a".into(), "old-b".into()],
        ),
    );
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    engine.health().record("old-a", Some(10));
    engine.health().record("old-b", Some(20));
    old.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some("old-a"));
    assert_eq!(
        old.resolve_flow_route("auto", None).unwrap().outbound_name,
        "old-a"
    );

    // The published group loses both old members and chooses DIRECT. A flow
    // still pinned to the old snapshot must ignore that shared choice.
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new("auto", GroupKind::UrlTest, vec![DIRECT.into()]),
    );
    config.outbounds.remove("old-a");
    config.outbounds.remove("old-b");
    server.reload(config).unwrap();
    let new = engine.current();
    engine.health().record(DIRECT, Some(1));
    new.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some(DIRECT));

    for _ in 0..2 {
        let route = old.resolve_flow_route("auto", None).unwrap();
        assert_ne!(route.outbound_name, DIRECT);
        assert!(["old-a", "old-b"].contains(&route.outbound_name));
        assert_eq!(
            new.resolve_flow_route("auto", None).unwrap().outbound_name,
            DIRECT
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn retired_url_test_snapshot_resolves_moved_and_recased_membership() {
    let mut config = Config::default();
    for name in ["Node", "Other"] {
        config.outbounds.insert(name.into(), ConfigOutbound::Direct);
    }
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["Node".into(), "Other".into()],
        ),
    );
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    engine.health().record("Node", Some(10));
    engine.health().record("Other", Some(20));
    old.refresh_url_test("auto");
    assert_eq!(engine.health().selected("auto").as_deref(), Some("Node"));
    assert_eq!(
        old.resolve_flow_route("auto", None).unwrap().outbound_name,
        "Node"
    );

    // The same members move: the saved index now names a different member, so
    // the retired snapshot must fall back to an exact name lookup. Old health
    // still ranks Node first, so routing Other proves the saved name was used.
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["Other".into(), "Node".into()],
        ),
    );
    server.reload(config.clone()).unwrap();
    engine.health().set_selected_index("auto", "Other", 0);
    let reordered = engine.current();
    assert_eq!(
        old.resolve_flow_route("auto", None).unwrap().outbound_name,
        "Other"
    );
    assert_eq!(
        reordered
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "Other"
    );

    // The same members change case: the retired snapshot resolves its own
    // membership slice case-insensitively and still prefers it over ranking.
    config.groups.insert(
        "auto".into(),
        ProxyGroup::new(
            "auto",
            GroupKind::UrlTest,
            vec!["other".into(), "node".into()],
        ),
    );
    server.reload(config).unwrap();
    engine.health().set_selected_index("auto", "other", 0);
    let recased = engine.current();
    assert_eq!(
        old.resolve_flow_route("auto", None).unwrap().outbound_name,
        "Other"
    );
    assert_eq!(
        recased
            .resolve_flow_route("auto", None)
            .unwrap()
            .outbound_name,
        "Other"
    );
}

#[cfg(target_os = "linux")]
fn provider_nodes(nodes: &[(&str, u16)]) -> String {
    let mut body = String::from("proxies:\n");
    for (name, port) in nodes {
        body.push_str(&format!(
            "  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port}}}\n"
        ));
    }
    body
}

#[cfg(target_os = "linux")]
fn replaced_winner_fixture(use_providers: &str) -> (tempfile::TempDir, Arc<Engine>, RunningServer) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("p.yaml"),
        provider_nodes(&[("a", 11081), ("b", 11082)]),
    )
    .unwrap();
    std::fs::write(dir.path().join("q.yaml"), provider_nodes(&[("c", 11083)])).unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        format!(
            r#"
mixed-port: 7890
proxy-providers:
  p:
    type: file
    path: p.yaml
    health-check: {{enable: true, url: http://127.0.0.1:18080/generate_204, interval: 5, timeout: 1000, lazy: false}}
  q:
    type: file
    path: q.yaml
    health-check: {{enable: true, url: http://127.0.0.1:18080/generate_204, interval: 5, timeout: 1000, lazy: false}}
proxy-groups:
  - name: auto
    type: url-test
    use: [{use_providers}]
    url: http://127.0.0.1:18080/generate_204
    interval: 5
    timeout: 1000
    tolerance: 50
    max-failed-times: 2
    lazy: false
rules: ['MATCH,auto']
"#
        ),
    )
    .unwrap();
    let engine = Arc::new(Engine::new(load_from_path(&path).unwrap().config).unwrap());
    let server = server_without_listeners(&engine);
    (dir, engine, server)
}

#[cfg(target_os = "linux")]
fn publish_proxy_provider(server: &RunningServer, name: &str) {
    let old = server.engine().current();
    let (prepared, candidate) = old
        .stage_provider(ProviderSource::Proxy, name, None)
        .unwrap();
    let mut live = server.generation.lock().unwrap();
    let status = live.install_provider(&old, prepared, candidate).unwrap();
    for handle in live.health_handles.drain(..) {
        handle.abort();
    }
    assert_eq!(status, ProviderCacheStatus::Changed);
    assert!(!Arc::ptr_eq(&old, &live.current()));
}

#[cfg(target_os = "linux")]
fn record_and_select_a(engine: &Engine, nodes: &[(&str, Option<u32>)]) {
    for (name, delay) in nodes {
        engine.health().record(name, *delay);
    }
    engine.health().set_selected("auto", "a");
}

#[cfg(target_os = "linux")]
fn replace_provider_a(dir: &tempfile::TempDir) {
    std::fs::write(
        dir.path().join("p.yaml"),
        provider_nodes(&[("a", 11084), ("b", 11082)]),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn replaced_winner_is_cleared_in_a_single_provider_group() {
    let (dir, engine, server) = replaced_winner_fixture("p");
    assert_eq!(
        engine.current().group_health["auto"].shared_providers.len(),
        1
    );
    record_and_select_a(&engine, &[("a", Some(10)), ("b", Some(20))]);
    replace_provider_a(&dir);
    publish_proxy_provider(&server, "p");
    assert_eq!(engine.health().selected("auto"), None);
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn replaced_winner_is_cleared_in_an_unchanged_multi_provider_group() {
    let (dir, engine, server) = replaced_winner_fixture("p, q");
    let state = engine.current();
    let plan = &state.group_health["auto"];
    assert_eq!(plan.shared_providers.len(), 2);
    assert!(plan.targets.is_empty());
    assert!(plan.overrides.is_empty());
    record_and_select_a(
        &engine,
        &[("a", Some(10)), ("b", Some(20)), ("c", Some(70))],
    );
    replace_provider_a(&dir);
    publish_proxy_provider(&server, "p");
    assert_eq!(engine.health().selected("auto"), None);
    assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_healthy_member_from_another_source_does_not_clear_the_replaced_winner() {
    let (dir, engine, server) = replaced_winner_fixture("p, q");
    record_and_select_a(&engine, &[("a", Some(10)), ("b", None), ("c", Some(70))]);
    replace_provider_a(&dir);
    publish_proxy_provider(&server, "p");
    // B is a same-source sibling but not currently measured healthy, and C
    // belongs to the other source, so neither may witness the replacement.
    assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_multi_provider_group_without_a_retained_same_source_sibling_keeps_the_winner() {
    let (dir, engine, server) = replaced_winner_fixture("p, q");
    record_and_select_a(
        &engine,
        &[("a", Some(10)), ("b", Some(20)), ("c", Some(70))],
    );
    // Both members of the updated provider change, so no retained same-source
    // sibling can witness the replacement even though C is still healthy.
    std::fs::write(
        dir.path().join("p.yaml"),
        provider_nodes(&[("a", 11084), ("b", 11085)]),
    )
    .unwrap();
    publish_proxy_provider(&server, "p");
    assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
}
