use std::fmt::Write;
use std::fs;

use super::*;

fn write_nodes(dir: &tempfile::TempDir, nodes: &[(&str, u16)]) {
    let mut body = String::from("proxies:\n");
    for (name, port) in nodes {
        writeln!(
            body,
            "  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port}}}"
        )
        .unwrap();
    }
    fs::write(dir.path().join("nodes.yaml"), body).unwrap();
}

fn fixture() -> (tempfile::TempDir, RunningServer) {
    let dir = tempfile::tempdir().unwrap();
    write_nodes(&dir, &[("a", 1), ("b", 2), ("c", 3)]);
    fs::write(dir.path().join("rules.txt"), "old.test\n").unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(
        &path,
        r#"
mixed-port: 7890
proxy-providers:
  local: {type: file, path: nodes.yaml}
rule-providers:
  local: {type: file, path: rules.txt, behavior: domain, format: text}
proxy-groups:
  - {name: auto, type: url-test, use: [local], filter: '^[abc]$', lazy: true}
  - {name: other, type: select, proxies: [DIRECT, REJECT]}
rules: ['RULE-SET,local,REJECT', 'MATCH,auto']
"#,
    )
    .unwrap();
    let engine = Arc::new(Engine::new(load_from_path(&path).unwrap().config).unwrap());
    for (name, delay) in [("a", 10), ("b", 20), ("c", 70)] {
        engine.health().record(name, Some(delay));
    }
    engine.health().set_selected("auto", "a");
    (dir, server_without_listeners(&engine))
}

fn publish(server: &RunningServer, source: ProviderSource) {
    let old = server.engine().current();
    let (prepared, candidate) = old.stage_provider(source, "local", None).unwrap();
    let mut live = server.generation.lock().unwrap();
    let status = live.install_provider(&old, prepared, candidate).unwrap();
    // Cancel probes before the current-thread runtime can poll them.
    for handle in live.health_handles.drain(..) {
        handle.abort();
    }
    assert_eq!(status, ProviderCacheStatus::Changed);
    assert!(!Arc::ptr_eq(&old, &live.current()));
}

fn check_choice(engine: &Engine, expected: &str) {
    let state = engine.current();
    let tcp = state.resolve_flow_route("auto", None).unwrap();
    assert_eq!(tcp.outbound_name, expected);
    assert_eq!(route(&state, "auto").outbound_name, expected);
    assert_eq!(engine.group_now("auto").as_deref(), Some(expected));
}

// Each refused setup is a new flow. Neither retry receives a confirming byte.
async fn check_windows(engine: &Engine, confirmed: Instant) {
    for (age, retry) in [
        (1, None),
        (29, Some("c")),
        (30, Some("a")),
        (59, None),
        (60, None),
    ] {
        advance(Duration::from_secs(age) - confirmed.elapsed()).await;
        check_choice(engine, if age < 60 { "b" } else { "a" });
        if let Some(expected) = retry {
            let state = engine.current();
            let flow = state.resolve_flow_route("auto", None).unwrap();
            assert_eq!(refused_backup(&flow).await.name, expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unrelated_selector_edit_keeps_both_windows() {
    let (_dir, server) = fixture();
    let engine = server.engine();
    confirm_backup(&engine.current(), "auto").await;
    let confirmed = Instant::now();
    advance(Duration::from_secs(1)).await;
    engine.select_group("other", REJECT).unwrap();
    check_windows(&engine, confirmed).await;
}

#[tokio::test(start_paused = true)]
async fn a_rule_update_preserves_the_last_second_of_the_preference() {
    let (dir, server) = fixture();
    let engine = server.engine();
    confirm_backup(&engine.current(), "auto").await;
    advance(Duration::from_secs(59)).await;
    fs::write(dir.path().join("rules.txt"), "new.test\n").unwrap();
    publish(&server, ProviderSource::Rule);
    check_choice(&engine, "b");
    advance(Duration::from_secs(1)).await;
    check_choice(&engine, "a");
}

#[tokio::test(start_paused = true)]
async fn unrelated_provider_publications_keep_the_original_deadlines() {
    let (dir, server) = fixture();
    let engine = server.engine();
    // Confirm against a noninitial pin revision, then edit a different group.
    engine.select_group("auto", "c").unwrap();
    engine.clear_group_selection("auto").unwrap();
    check_choice(&engine, "a");
    confirm_backup(&engine.current(), "auto").await;
    check_choice(&engine, "b");
    let confirmed = Instant::now();
    advance(Duration::from_secs(1)).await;
    engine.select_group("other", REJECT).unwrap();
    fs::write(dir.path().join("rules.txt"), "new.test\n").unwrap();
    publish(&server, ProviderSource::Rule);
    check_choice(&engine, "b");
    // The new node is outside the group's filter.
    write_nodes(&dir, &[("a", 1), ("b", 2), ("c", 3), ("extra", 4)]);
    publish(&server, ProviderSource::Proxy);
    assert!(engine.knows_proxy("extra"));
    check_windows(&engine, confirmed).await;
}

#[tokio::test(start_paused = true)]
async fn a_filtered_subscription_change_keeps_early_retries_off_the_failed_primary() {
    let (dir, server) = fixture();
    let engine = server.engine();
    confirm_backup(&engine.current(), "auto").await;
    // Keep B as the HTTP winner too, so losing the preference alone cannot fail this check.
    engine.health().set_selected("auto", "b");
    advance(Duration::from_secs(29)).await;
    write_nodes(&dir, &[("a", 1), ("b", 2), ("c", 3), ("extra", 4)]);
    publish(&server, ProviderSource::Proxy);
    let state = engine.current();
    for expected in ["c", "a"] {
        let flow = state.resolve_flow_route("auto", None).unwrap();
        assert_eq!(flow.outbound_name, "b");
        assert_eq!(refused_backup(&flow).await.name, expected);
        advance(Duration::from_secs(1)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_dead_backup_cannot_reappear_after_publication() {
    let (dir, server) = fixture();
    let engine = server.engine();
    confirm_backup(&engine.current(), "auto").await;
    check_choice(&engine, "b");
    engine.health().record("b", None);
    fs::write(dir.path().join("rules.txt"), "new.test\n").unwrap();
    publish(&server, ProviderSource::Rule);
    engine.health().record("b", Some(20));
    check_choice(&engine, "a");
}

#[tokio::test(start_paused = true)]
async fn clearing_a_pin_cannot_restore_a_previous_backup() {
    let (dir, server) = fixture();
    let engine = server.engine();
    confirm_backup(&engine.current(), "auto").await;
    check_choice(&engine, "b");
    engine.select_group("auto", "c").unwrap();
    check_choice(&engine, "c");
    engine.clear_group_selection("auto").unwrap();
    check_choice(&engine, "a");
    fs::write(dir.path().join("rules.txt"), "new.test\n").unwrap();
    publish(&server, ProviderSource::Rule);
    check_choice(&engine, "a");
}

#[tokio::test(start_paused = true)]
async fn changed_endpoints_order_or_membership_discard_the_backup() {
    for nodes in [
        &[("a", 1), ("b", 12), ("c", 3)][..],
        &[("a", 1), ("b", 2), ("c", 13)],
        &[("a", 1), ("c", 3), ("b", 2)],
        &[("a", 1), ("c", 3)],
    ] {
        let (dir, server) = fixture();
        let engine = server.engine();
        confirm_backup(&engine.current(), "auto").await;
        check_choice(&engine, "b");
        write_nodes(&dir, nodes);
        publish(&server, ProviderSource::Proxy);
        check_choice(&engine, "a");
    }
}

#[tokio::test(start_paused = true)]
async fn full_reload_discards_the_backup_with_or_without_a_new_probe_owner() {
    for provider_checks in [false, true] {
        let (dir, mut server) = fixture();
        let engine = server.engine();
        confirm_backup(&engine.current(), "auto").await;
        check_choice(&engine, "b");
        let mut next = load_from_path(&dir.path().join("config.yaml"))
            .unwrap()
            .config;
        let provider = next.proxy_providers.get_mut("local").unwrap();
        provider.health_check.enabled = provider_checks;
        server.reload(next).unwrap();
        assert_eq!(
            engine.current().provider_nodes.contains_key("b"),
            provider_checks
        );
        check_choice(&engine, "a");
    }
}

#[tokio::test(start_paused = true)]
async fn rejected_publication_keeps_the_live_backup() {
    let (dir, server) = fixture();
    let engine = server.engine();
    let old = engine.current();
    confirm_backup(&old, "auto").await;
    let confirmed = Instant::now();
    let path = dir.path().join("rules.txt");
    fs::write(&path, "new.test\n").unwrap();
    let (prepared, candidate) = old
        .stage_provider(ProviderSource::Rule, "local", None)
        .unwrap();
    // Building a candidate must not transfer the preference ahead of commit.
    let staged = candidate
        .as_ref()
        .unwrap()
        .resolve_flow_route("auto", None)
        .unwrap();
    assert_eq!(staged.outbound_name, "a");
    fs::write(path, "changed-again.test\n").unwrap();
    let error = server
        .generation
        .lock()
        .unwrap()
        .install_provider(&old, prepared, candidate)
        .unwrap_err();
    assert_eq!(error.code(), "provider-cache-conflict");
    assert!(Arc::ptr_eq(&old, &engine.current()));
    check_windows(&engine, confirmed).await;
}

#[tokio::test(start_paused = true)]
async fn pending_confirmation_is_fenced_by_any_edit_or_retirement() {
    for retire in [false, true] {
        let (dir, server) = fixture();
        let engine = server.engine();
        let old = engine.current();
        let flow = old.resolve_flow_route("auto", None).unwrap();
        let backup = refused_backup(&flow).await;
        assert_eq!(backup.name, "b");
        let (stream, mut peer) = tokio::io::duplex(1);
        let mut remote = flow.tcp.unwrap().observe(
            backup,
            Box::new(stream),
            Instant::now() + OUTBOUND_SETUP_TIMEOUT,
        );
        if retire {
            fs::write(dir.path().join("rules.txt"), "new.test\n").unwrap();
            publish(&server, ProviderSource::Rule);
        } else {
            engine.select_group("other", REJECT).unwrap();
        }
        peer.write_u8(1).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 1);
        assert_eq!(
            old.resolve_flow_route("auto", None).unwrap().outbound_name,
            "a"
        );
        check_choice(&engine, "a");
    }
}
