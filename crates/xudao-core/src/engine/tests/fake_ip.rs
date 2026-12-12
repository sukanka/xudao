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
async fn in_flight_dns_and_flows_keep_the_selected_proxy_after_reload() {
    let mut config = config("198.18.0.0/24");
    config.outbounds.insert(
        "P".into(),
        ConfigOutbound::Socks5(xudao_config::Socks5Outbound {
            server: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
        }),
    );
    config.groups.insert(
        "G".into(),
        ProxyGroup::new("G", GroupKind::Select, vec![DIRECT.into(), "P".into()]),
    );
    config.dns.nameservers = vec![DnsServerSpec::parse("udp://127.0.0.1:53#G")];
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    engine.select_group("g", "p").unwrap();
    let old = engine.current();
    let dns_route = |state: &EngineState| {
        let proxy = state.config.dns.nameservers[0].proxy.as_deref().unwrap();
        let (name, _, _) = state.dns_proxy_route(proxy, "127.0.0.1", 53).unwrap();
        name.to_owned()
    };
    assert_eq!(dns_route(&old), "P");

    let mut next = config.clone();
    next.groups.clear();
    next.dns.nameservers = vec![DnsServerSpec::parse("udp://127.0.0.1:53#P")];
    server.reload(next).unwrap();
    assert_eq!(engine.group_now("G"), None);
    assert_eq!(dns_route(&engine.current()), "P");
    // An old DNS request or a flow paused in sniffing can choose its route this late.
    assert_eq!(dns_route(&old.dns_dialer.engine().unwrap()), "P");
    assert_eq!(
        old.resolve_flow_route("G", None).unwrap().outbound_name,
        "P"
    );

    server.reload(config).unwrap();
    assert_eq!(engine.group_now("G").as_deref(), Some(DIRECT));
    assert_eq!(dns_route(&old), "P");
}

#[tokio::test]
async fn staged_update_inherits_the_last_live_choice_and_fences_retired_writes() {
    let mut config = config("198.18.0.0/24");
    config.groups.insert(
        "G".into(),
        ProxyGroup::new("G", GroupKind::Select, vec![DIRECT.into(), REJECT.into()]),
    );
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let server = server_without_listeners(&engine);
    let old = engine.current();
    config.groups.clear();
    config.groups.insert(
        "g".into(),
        ProxyGroup::new("g", GroupKind::Select, vec![DIRECT.into(), "reject".into()]),
    );
    let staged = EngineState::build(config, Arc::clone(&engine.shared), Some(&old)).unwrap();
    engine.select_group("G", REJECT).unwrap();
    server
        .generation
        .lock()
        .unwrap()
        .install_data_state(&old, &staged, KernelStage::default());
    assert_eq!(engine.group_now("G").as_deref(), Some("reject"));
    assert!(old.select_group("G", DIRECT).is_err());
    assert_eq!(engine.current().resolve_route(GLOBAL, 0).unwrap().0, REJECT);

    engine.select_group("g", DIRECT).unwrap();
    assert_eq!(engine.current().resolve_route(GLOBAL, 0).unwrap().0, DIRECT);
    assert_eq!(old.resolve_route(GLOBAL, 0).unwrap().0, REJECT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_only_issues_new_fake_ips_after_the_engine_can_route_them() {
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::Name;

    let mut config = config("198.18.0.0/24");
    config.profile.store_fake_ip = false;
    config.dns.listen = Some(EMBEDDED_DNS_LISTEN);
    config.dns.use_hosts = true;
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.dns.hosts.insert("fresh.test".into(), vec![local]);
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start().await.expect("server");
    let dns = server
        .addresses()
        .iter()
        .find(|(name, _)| name == "dns")
        .expect("DNS")
        .1;
    let client = std::net::UdpSocket::bind(EMBEDDED_DNS_LISTEN).expect("client");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let query = || {
        let mut message = Message::new(7, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("fresh.test.").unwrap(),
            RecordType::A,
        ));
        client.send_to(&message.to_vec().unwrap(), dns).unwrap();
        let mut buf = [0; 512];
        let (len, _) = client.recv_from(&mut buf).expect("DNS answer");
        let response = Message::from_vec(&buf[..len]).unwrap();
        let RData::A(ip) = &response.answers[0].data else {
            panic!("expected A")
        };
        IpAddr::V4(ip.0)
    };

    config.dns.hosts.clear();
    let reload = {
        // Pause publication after retirement but before the allocator handoff.
        let old = engine.current();
        let _hold = engine.shared.group_counters.read().unwrap();
        let reload = tokio::task::spawn_blocking(move || {
            server.reload(config).expect("reload");
            server
        });
        let start = Instant::now();
        while *old.generation_active.read().unwrap() {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "reload did not reach group update"
            );
            std::thread::yield_now();
        }
        assert_eq!(query(), local);
        reload
    };
    let _server = reload.await.expect("reload worker");
    let target = Target::new(TargetHost::Ip(query()), 443).expect("target");
    let (mapped, _) = engine.current().map_target(target).expect("new mapping");
    assert_eq!(mapped.authority(), "fresh.test:443");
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
