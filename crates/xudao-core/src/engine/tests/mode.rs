use super::*;

fn required_socket_configs() -> [Config; 3] {
    [(true, false), (false, true), (true, true)].map(|(tcp, udp)| {
        let mut config = Config {
            tun: Some(test_tun()),
            ..Config::default()
        };
        config.ebpf.enable = true;
        config.ebpf.tcp_socket = tcp;
        config.ebpf.udp_socket = udp;
        config.ebpf.require = true;
        config
    })
}

#[cfg(feature = "ebpf")]
#[tokio::test]
async fn required_socket_delivery_allows_mode_changes_and_reload_without_a_plan() {
    for mut config in required_socket_configs() {
        config.tun.as_mut().unwrap().auto_detect_interface = Some(true);
        config.dns.enable = true;
        config.rules = vec![Rule::parse_mihomo("MATCH,DIRECT").unwrap()];
        let engine = Arc::new(Engine::new(config.clone()).unwrap());
        let initial = engine.current();
        assert!(initial.fast_path_plan.is_none());
        assert_eq!(initial.outbound_mark, Some(xudao_datapath::OUTBOUND_MARK));
        engine.set_mode(Mode::Global).unwrap();
        // Exercise the admission and publication steps without opening privileged sockets.
        let (tc, local) = start_kernel_servers(&initial, None).unwrap();
        assert!(tc.is_none() && local.is_none());
        let mut server = RunningServer::new(
            Vec::new(),
            Vec::new(),
            running_generation(Arc::clone(&engine)),
            engine.reserve_start().unwrap(),
        );
        for mode in [Mode::Rule, Mode::Direct, Mode::Global] {
            engine.set_mode(mode).unwrap();
            assert_eq!(engine.mode(), mode);
        }

        config.dns.mode = ConfigDnsMode::FakeIp;
        config.sniffer.enable = true;
        config.rules = vec![Rule::parse_mihomo("MATCH,REJECT").unwrap()];
        server.reload(config).unwrap();
        assert_eq!(engine.mode(), Mode::Rule);
        let reloaded = engine.current();
        assert!(!Arc::ptr_eq(&initial, &reloaded));
        assert!(Arc::ptr_eq(
            initial.egress.as_ref().unwrap(),
            reloaded.egress.as_ref().unwrap()
        ));
        assert_eq!(reloaded.rules()[0].target(), "REJECT");
        assert!(reloaded.fast_path_plan.is_none());
        assert!(!server.monitors_fast_path());
    }
}

#[cfg(feature = "ebpf")]
#[test]
fn required_socket_delivery_does_not_relax_lan_or_local_tcp_plan_checks() {
    for local in [false, true] {
        for mut config in required_socket_configs() {
            if local {
                config.ebpf.local_tcp = true;
            } else {
                config.ebpf.interfaces.push("lan0".into());
            }
            config.rules = vec![Rule::parse_mihomo("MATCH,REJECT").unwrap()];
            let engine = Arc::new(Engine::new(config).unwrap());
            let state = engine.current();
            assert!(engine.set_mode(Mode::Global).is_err());
            assert_eq!(engine.mode(), Mode::Rule);
            assert!(matches!(
                start_kernel_servers(&state, None),
                Err(CoreError::Ebpf {
                    source: EbpfError::PlanUnsupported { .. }
                })
            ));
            let mut live = running_generation(engine);
            assert!(matches!(
                live.prepare_kernel(&state, &state),
                Err(CoreError::Ebpf {
                    source: EbpfError::PlanUnsupported { .. }
                })
            ));
        }
    }
}

#[cfg(feature = "ebpf")]
#[test]
fn tcp_socket_preserves_forwarded_rules_without_admitting_conditional_local_direct() {
    let mut config = local_ineligible_plan_config();
    config.tun = Some(test_tun());
    config.ebpf.tcp_socket = true;
    config.ebpf.interfaces.push("lan0".into());
    config.ebpf.require = true;
    config
        .rules
        .push(Rule::parse_mihomo("DST-PORT,9000,DIRECT").unwrap());

    for udp_socket in [false, true] {
        config.ebpf.udp_socket = udp_socket;
        let engine = Arc::new(Engine::new(config.clone()).unwrap());
        let state = engine.current();
        let plan = state.effective_plan().unwrap();
        assert_eq!(plan.has_proxy_udp4(), !udp_socket);
        assert_eq!(
            plan.tcp_direct(),
            Some(xudao_common::FastPathTcp::DstPort(9000))
        );

        // Local admission requires a literal DIRECT entry even with a usable LAN plan.
        let mut live = running_generation(engine);
        assert!(matches!(
            live.prepare_local_scope(plan, state.config.ebpf.require),
            Err(ScopeFailure {
                touched: false,
                error: EbpfError::LocalTcpPlan { .. }
            })
        ));
    }
}

#[test]
fn unavailable_socket_delivery_respects_require() {
    for mut config in required_socket_configs() {
        #[cfg(feature = "ebpf")]
        {
            let supported = Engine::new(config.clone()).unwrap();
            reject_unsupported_fast_path(&supported.current()).unwrap();
            config.tun = None;
        }
        let required = Engine::new(config.clone()).unwrap();
        assert!(matches!(
            reject_unsupported_fast_path(&required.current()),
            Err(CoreError::EbpfUnavailable { .. })
        ));
        config.ebpf.require = false;
        let optional = Engine::new(config).unwrap();
        reject_unsupported_fast_path(&optional.current()).unwrap();
    }
}

#[tokio::test]
async fn optional_fallback_switches_in_place_with_a_retained_plan() {
    let mut config = local_ineligible_plan_config();
    add_test_inbound(&mut config);
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = engine.clone().start().await.unwrap();
    let state = engine.current();
    let plan = state.effective_plan().expect("UDP-only plan");
    assert!(plan.has_proxy_udp4());
    assert!(!server.monitors_fast_path());
    for mode in [
        Mode::Rule,
        Mode::Direct,
        Mode::Direct,
        Mode::Global,
        Mode::Rule,
    ] {
        engine.set_mode(mode).unwrap();
        assert_eq!(engine.mode(), mode);
        assert!(Arc::ptr_eq(&state, &engine.current()));
        assert_eq!(state.effective_plan(), (mode == Mode::Rule).then_some(plan));
        assert!(!server.monitors_fast_path());
    }
}

#[test]
fn required_ebpf_allows_only_a_no_op_when_leaving_rule() {
    let mut config = local_ineligible_plan_config();
    config.ebpf.require = true;
    let engine = Engine::new(config).unwrap();
    let state = engine.current();
    engine.set_mode(Mode::Rule).unwrap();
    for mode in [Mode::Direct, Mode::Global] {
        assert_eq!(
            engine.set_mode(mode).unwrap_err(),
            "The requested mode is incompatible with required eBPF."
        );
        assert_eq!(engine.mode(), Mode::Rule);
        assert!(Arc::ptr_eq(&state, &engine.current()));
        assert!(state.effective_plan().is_some());
    }
}

#[tokio::test]
async fn startup_uses_the_preselected_mode_and_fences_further_changes() {
    let mut config = local_ineligible_plan_config();
    add_test_inbound(&mut config);
    let engine = Arc::new(Engine::new(config).unwrap());
    engine.set_mode(Mode::Direct).unwrap();
    {
        let _starting = engine.reserve_start().unwrap();
        engine.set_mode(Mode::Direct).unwrap();
        assert!(engine.set_mode(Mode::Rule).is_err());
        assert!(engine.current().effective_plan().is_none());
    }
    let mut server = engine.clone().start().await.unwrap();
    assert_eq!(engine.mode(), Mode::Direct);
    assert!(!server.monitors_fast_path());

    let mut replacement = local_ineligible_plan_config();
    add_test_inbound(&mut replacement);
    replacement.mode = Mode::Global;
    server.reload(replacement).unwrap();
    assert_eq!(engine.mode(), Mode::Global);
    assert!(engine.current().effective_plan().is_none());
    engine.set_mode(Mode::Rule).unwrap();
    assert!(engine.current().effective_plan().is_some());
}

#[tokio::test]
async fn provider_publication_uses_live_mode_and_refreshes_the_dormant_plan() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let rules = directory.path().join("rules.txt");
    std::fs::write(&rules, "IP-CIDR,198.51.100.0/24\n").unwrap();
    std::fs::write(
        &path,
        r#"
mixed-port: 7890
proxies:
  - {name: fixed, type: socks5, server: 192.0.2.1, port: 1080}
rule-providers:
  local: {type: file, path: rules.txt, behavior: classical, format: text}
rules: ['RULE-SET,local,fixed', 'MATCH,REJECT']
"#,
    )
    .unwrap();
    let mut config = load_from_path(&path).unwrap().config;
    config.inbounds[0].listen.set_port(0);
    config.ebpf.local_tcp = true;
    let engine = Arc::new(Engine::new(config).unwrap());
    let server = engine.clone().start().await.unwrap();
    let original = engine.current();
    assert!(original.effective_plan().is_some());

    std::fs::write(&rules, "IP-CIDR,203.0.113.0/24\n").unwrap();
    let (prepared, candidate) = original
        .stage_provider(ProviderSource::Rule, "local", None)
        .unwrap();
    engine.set_mode(Mode::Global).unwrap();
    let conflict = server
        .generation
        .lock()
        .unwrap()
        .install_provider(&original, prepared, candidate)
        .unwrap_err();
    assert_eq!(conflict.code(), "provider-generation-conflict");
    assert!(Arc::ptr_eq(&original, &engine.current()));
    assert!(original.effective_plan().is_none());

    engine
        .refresh_provider(ProviderSource::Rule, "local")
        .await
        .unwrap();
    let updated = engine.current();
    assert!(!Arc::ptr_eq(&updated, &original));
    assert_eq!(engine.mode(), Mode::Global);
    assert!(updated.effective_plan().is_none());
    engine.set_mode(Mode::Rule).unwrap();
    let plan = updated.effective_plan().expect("refreshed plan");
    assert_eq!(plan.v4_rules()[0].prefix.bytes(), [203, 0, 113, 0]);
}

#[cfg(feature = "ebpf")]
#[test]
fn tc_reattachment_requires_capture_before_probing_interfaces() {
    let mut config = Config::default();
    config.ebpf.interfaces.push("invalid/interface".into());
    config
        .rules
        .push(Rule::parse_mihomo("MATCH,DIRECT").unwrap());
    let engine = Arc::new(Engine::new(config).unwrap());
    let state = engine.current();
    let mut live = running_generation(engine);
    let failure = live
        .prepare_tc_scope(&state.config, state.effective_plan().unwrap(), true)
        .err()
        .unwrap();
    assert!(matches!(failure.error, EbpfError::Disabled));
    assert!(!failure.touched);
}

#[cfg(feature = "ebpf")]
#[tokio::test]
async fn failed_publication_and_partial_staging_restore_only_the_live_mode() {
    for (configured, runtime, scopes_per_restore) in
        [(Mode::Rule, Mode::Direct, 0), (Mode::Global, Mode::Rule, 2)]
    {
        let mut config = local_ineligible_plan_config();
        // Fail TC validation before any kernel access, even on privileged test hosts.
        config.ebpf.interfaces.push("invalid/interface".into());
        config.mode = configured;
        add_test_inbound(&mut config);
        let engine = Arc::new(Engine::new(config).unwrap());
        let server = engine.clone().start().await.unwrap();
        let state = engine.current();
        engine.set_mode(runtime).unwrap();
        let touched = ScopeState {
            resume: true,
            touched: true,
        };
        let staged = KernelStage {
            tc: touched,
            local: touched,
        };
        let mut live = server.generation.lock().unwrap();
        live.publish_reload(&state, staged, || {
            Err::<(), _>(ConfigError::Invalid("forced failure".into()))
        })
        .unwrap_err();
        let mut partial = KernelStage {
            tc: touched,
            ..Default::default()
        };
        live.record_scope(
            &state,
            &mut partial,
            KernelScope::Local,
            Err(ScopeFailure {
                touched: true,
                error: EbpfError::Shutdown,
            }),
        )
        .unwrap_err();
        assert_eq!(live.restore_attempts.load(Ordering::Relaxed), 2);
        assert_eq!(
            live.restore_scope_attempts.load(Ordering::Relaxed),
            2 * scopes_per_restore
        );
        assert_eq!(engine.mode(), runtime);
        assert!(Arc::ptr_eq(&state, &engine.current()));
    }
}
