use super::*;

fn config(range: &str) -> Config {
    let mut config = Config::default();
    add_test_inbound(&mut config);
    config.dns.enable = true;
    config.dns.mode = ConfigDnsMode::FakeIp;
    config.dns.fake_ip_range = Some(range.parse().expect("pool"));
    config.dns.use_system_hosts = false;
    config
}

#[tokio::test]
async fn cached_destination_survives_reload_without_a_profile_store() {
    let mut config = config("198.18.0.0/24");
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = server_without_listeners(&engine);
    let original = engine.current();
    let ip = original
        .resolver
        .fake_ip_for("cached.test")
        .expect("answer");
    let target = Target::new(TargetHost::Ip(ip), 443).expect("target");
    config.rules = vec![Rule::parse_mihomo("MATCH,REJECT").expect("rule")];
    for persist in [false, true, true, false] {
        config.profile.store_fake_ip = persist;
        server.reload(config.clone()).expect("reload");
        let state = engine.current();
        // Route a cached answer before any client lookup can recreate it.
        let (mapped, domain) = state.map_target(target.clone()).expect("cached target");
        assert_eq!(domain.as_deref(), Some("cached.test"));
        assert_eq!(mapped.authority(), "cached.test:443");
        assert_eq!(state.resolver.fake_ip_for("cached.test"), Some(ip));
    }
    assert_eq!(original.resolver.fake_ip_for("late.test"), None);
    assert!(original.map_target(target).is_ok());
}

#[tokio::test]
async fn reload_preserves_flush_reservations_across_pool_wrap() {
    let mut config = config("198.18.0.0/30");
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    let flushed = old.resolver.fake_ip_for("old.test").expect("first host");
    engine.flush_fake_ip().expect("flush");
    let kept = old.resolver.fake_ip_for("kept.test").expect("second host");
    config.dns.fake_ip_range = Some("198.18.0.1/30".parse().expect("same network"));
    server.reload(config).expect("reload");
    let live = engine.current();
    assert_eq!(live.resolver.domain_for_ip(flushed), None);
    assert_eq!(
        live.resolver.domain_for_ip(kept).as_deref(),
        Some("kept.test")
    );
    assert_eq!(live.resolver.fake_ip_for("third.test"), None);
}

#[tokio::test]
async fn reload_applies_new_dns_policy_without_reusing_cached_addresses() {
    let mut config = config("198.18.0.0/30");
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    let filtered = old.resolver.fake_ip_for("filtered.test").expect("first");
    let hosted = old.resolver.fake_ip_for("host.test").expect("second");
    config.dns.fake_ip_filter.push("filtered.test".into());
    config
        .dns
        .hosts
        .insert("host.test".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    server.reload(config.clone()).expect("reload policy");
    let live = engine.current();
    assert_eq!(live.resolver.domain_for_ip(filtered), None);
    assert_eq!(live.resolver.domain_for_ip(hosted), None);
    assert_eq!(live.resolver.fake_ip_for("third.test"), None);

    config.dns.fake_ip_range = Some("198.18.0.0/29".parse().expect("changed prefix"));
    server.reload(config).expect("replace pool");
    assert_eq!(
        engine.current().resolver.fake_ip_for("fresh.test"),
        Some(filtered)
    );
}

#[tokio::test]
async fn failed_publication_keeps_both_indexes_and_allocation_live() {
    let config = config("198.18.0.0/24");
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = server_without_listeners(&engine);
    let old = engine.current();
    let ip = old.resolver.fake_ip_for("cached.test").expect("answer");
    let result = server.reload_with(config, || {
        Err(ConfigError::Invalid("forced publication failure".into()))
    });
    assert!(matches!(result, Err(CoreError::Config(_))));
    assert!(Arc::ptr_eq(&old, &engine.current()));
    assert_eq!(
        old.resolver.domain_for_ip(ip).as_deref(),
        Some("cached.test")
    );
    assert_eq!(old.resolver.fake_ip_for("cached.test"), Some(ip));
    assert!(old.resolver.fake_ip_for("next.test").is_some());
}
