use super::*;

#[tokio::test]
async fn mixed_reload_pins_dialer_and_dns_without_adding_a_mark() {
    let mut config = Config::default();
    add_test_inbound(&mut config);
    config.dns.enable = true;
    config.dns.listen = Some(EMBEDDED_DNS_LISTEN);
    config.dns.use_system_hosts = false;
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start().await.expect("mixed server");
    let initial = engine.current();
    let remote = "192.0.2.1:53".parse().expect("address");
    assert!(initial.sockets.shares_policy(&engine.shared.sockets));

    // Fail in the selector before connect or send, independently of available devices.
    config.interface_name = Some("bad\0pin".into());
    for upstream in ["udp://192.0.2.1", "tcp://192.0.2.1"] {
        config.dns.nameservers = vec![DnsServerSpec::parse(upstream)];
        server.reload(config.clone()).expect("add pin");
        let pinned = engine.current();
        assert_eq!(pinned.dialer.mark(), None);
        let download = crate::download_dialer(Some(&pinned), true);
        assert_eq!(download.mark(), None, "ignore candidate capture");
        assert!(matches!(
            download.connect_addr(remote).await,
            Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            pinned.dialer.bind_udp(remote).await,
            Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            pinned.dialer.connect_addr(remote).await,
            Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            pinned.resolver.resolve("pinned.test", RecordType::A).await,
            Err(DnsError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        pinned
            .dialer
            .bind_udp(EMBEDDED_DNS_LISTEN)
            .await
            .expect("loopback exemption");
    }

    // A slash cannot occur in a kernel interface name. Exercise SO_BINDTODEVICE failure.
    config.interface_name = Some("missing/link".into());
    server.reload(config.clone()).expect("change pin");
    let pinned = engine.current();
    assert!(matches!(
        pinned.dialer.bind_udp(remote).await,
        Err(ProxyError::Io(e)) if e.raw_os_error() == Some(libc::ENODEV)
    ));
    config.interface_name = None;
    assert!(
        server
            .reload_with(config.clone(), || {
                Err(ConfigError::Invalid("forced publication failure".into()))
            })
            .is_err()
    );
    assert!(Arc::ptr_eq(&engine.current(), &pinned));
    server.reload(config).expect("remove pin");
    assert!(engine.current().sockets.shares_policy(&initial.sockets));
    assert!(pinned.dialer.bind_udp(remote).await.is_err());
    engine
        .current()
        .dialer
        .bind_udp(remote)
        .await
        .expect("unbound UDP");
}

#[tokio::test]
async fn standalone_and_tun_capture_check_the_live_device_when_a_pin_is_added() {
    for (tun_enabled, detection, device) in [
        (false, Some(true), ""),
        (true, None, "capture0"),
        (true, Some(false), "capture0"),
        (true, Some(false), ""),
    ] {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        config.inbounds[0].transparent = true;
        config.tun = Some(TunConfig {
            enable: tun_enabled,
            auto_detect_interface: detection,
            device: Some("capture0".into()),
            ..test_tun()
        });
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = server_without_listeners(&engine);
        let initial = engine.current();
        assert!(initial.sockets.shares_policy(&engine.shared.sockets));
        assert!(!auto_detect_interface(&config));
        let selector = initial.egress.as_ref().expect("capture state");
        let _guard = selector
            .prepare(false)
            .await
            .expect("prepare")
            .start(device);
        config.interface_name = Some("capture0".into());
        server.reload(config).expect("add pin");
        let pinned = engine.current();
        assert_eq!(pinned.dialer.mark(), Some(xudao_datapath::OUTBOUND_MARK));
        assert_eq!(
            crate::download_dialer(Some(&pinned), false).mark(),
            Some(xudao_datapath::OUTBOUND_MARK),
            "candidate cannot remove the live bypass mark"
        );
        assert!(!pinned.sockets.shares_policy(&initial.sockets));
        assert!(Arc::ptr_eq(selector, pinned.egress.as_ref().unwrap()));
        let remote = "[2001:db8::1]:443".parse().unwrap();
        let selected = selector.device_for(remote, Some(&Arc::from("capture0")));
        if device.is_empty() {
            assert_eq!(selected.unwrap().as_deref(), Some("capture0"));
        } else {
            assert_eq!(selected.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}

#[tokio::test]
async fn live_download_lookup_does_not_contact_default_bootstrap_servers() {
    // Stop any engine DNS socket before connect or send, including public defaults.
    let sockets = OutboundSockets::default().with_egress_selector(|remote| {
        panic!("download lookup tried to contact engine DNS at {remote}")
    });
    let shared = Arc::new(SharedState {
        sockets,
        ..SharedState::new()
    });
    let mut config = Config::default();
    add_test_inbound(&mut config);
    config.dns.use_system_hosts = false;
    assert!(config.dns.default_nameservers.is_empty());
    let engine = Engine::with_shared(config, shared).unwrap();
    let dialer = crate::download_dialer(Some(&engine.current()), false);
    let addresses = dialer
        .resolve_direct_addresses("localhost", 443)
        .await
        .unwrap();
    assert!(!addresses.is_empty());
    assert!(addresses.iter().all(|address| address.ip().is_loopback()));
}

#[tokio::test]
async fn reload_provider_and_geo_downloads_cannot_bypass_the_live_socket_policy() {
    let origin = TcpListener::bind(EMBEDDED_DNS_LISTEN).await.unwrap();
    let address = origin.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    // Inject a denying selector even for loopback so a retry without the policy
    // would reach the origin without requiring a network device or privileges.
    let sockets = OutboundSockets::default().with_egress_selector(move |remote| {
        assert_eq!(remote, address);
        count.fetch_add(1, Ordering::Relaxed);
        Err(io::ErrorKind::PermissionDenied.into())
    });
    let shared = Arc::new(SharedState {
        sockets,
        ..SharedState::new()
    });
    let mut config = Config::default();
    add_test_inbound(&mut config);
    let engine = Arc::new(Engine::with_shared(config, shared).unwrap());
    let _server = Arc::clone(&engine).start().await.unwrap();
    let live = engine.current();
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path();
    let path = base.join("config.yaml");
    for source in [
        format!(
            r#"
rule-providers:
  remote: {{type: http, behavior: domain, url: 'http://{address}/rules', proxy: DIRECT, path: rules.yaml}}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']"#
        ),
        format!(
            r#"
geodata-mode: true
geodata-loader: standard
geox-url: {{geosite: 'http://{address}/geosite.dat'}}
rules: ['GEOSITE,ROUTE,REJECT', 'MATCH,DIRECT']"#
        ),
    ] {
        let candidate =
            format!("mixed-port: 7890\ninterface-name: candidate0\ntproxy-port: 7891\n{source}\n");
        std::fs::write(&path, candidate).unwrap();
        let result = tokio::select! {
            _ = origin.accept() => panic!("download reached origin without live socket policy"),
            result = engine.prepare_config_for_reload(path.clone(), base.into()) => result,
        };
        let error = result.err().expect("reject failed bind");
        assert!(error.to_string().contains("fetch-dial"), "{error}");
        assert!(Arc::ptr_eq(&live, &engine.current()));
    }
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert!(!base.join("rules.yaml").exists());
    assert!(!base.join(".xudao-geo/databases.v1").exists());
}

#[tokio::test]
async fn protected_sockets_keep_the_service_policy() {
    let shared = SharedState {
        sockets: OutboundSockets::protected(Arc::default()),
        ..SharedState::new()
    };
    let config = Config {
        interface_name: Some("wan0".into()),
        ..Config::default()
    };
    let (egress, sockets) = linux_egress_policy(&config, None, &shared);
    assert!(egress.is_none());
    assert!(sockets.shares_policy(&shared.sockets));
    assert!(validate_embedded_config(&config).is_err());

    let engine = Engine::with_shared(Config::default(), Arc::new(shared)).unwrap();
    let download = crate::download_dialer(Some(&engine.current()), false);
    assert!(matches!(
        download.resolve_direct_addresses("localhost", 443).await,
        Err(ProxyError::Unsupported(_))
    ));
}
