use super::*;

fn dns_engine(rules: &[&str]) -> Engine {
    let mut config = Config {
        rules: rules
            .iter()
            .map(|rule| Rule::parse_mihomo(rule).expect("DNS route rule"))
            .collect(),
        ..Config::default()
    };
    config.outbounds.insert(
        "Edge".into(),
        ConfigOutbound::Socks5(xudao_config::Socks5Outbound {
            server: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
        }),
    );
    config
        .outbounds
        .insert("local".into(), ConfigOutbound::Direct);
    config
        .outbounds
        .insert("deny".into(), ConfigOutbound::Reject);
    config.groups.insert(
        "Pool".into(),
        ProxyGroup::new(
            "Pool",
            GroupKind::Select,
            vec!["edge".into(), "local".into(), "deny".into()],
        ),
    );
    Engine::new(config).expect("DNS engine")
}

#[tokio::test]
async fn strict_empty_policy_stops_client_direct_and_xudp_target_lookups() {
    let config = xudao_config::parse_mihomo(
        r#"
mixed-port: 7890
dns:
  enable: true
  strict: true
  use-hosts: false
  use-system-hosts: false
  nameserver: ['127.0.0.1#REJECT']
  fallback: ['127.0.0.2#REJECT']
  nameserver-policy:
    blocked.test: []
proxies:
  - {name: tunnel, type: vless, server: 127.0.0.1, port: 1,
     uuid: 11111111-1111-4111-8111-111111111111, udp: true, packet-encoding: xudp}
rules: ['MATCH,tunnel']
"#,
    )
    .expect("strict DNS config");
    let engine = Engine::new(config.config).expect("engine");
    let state = engine.current();
    let (_, tunnel) = state.find_outbound("tunnel").expect("XUDP outbound");

    // REJECT gives any fallthrough a distinct error without opening a socket.
    for (name, expected) in [
        ("blocked.test", "E_DNS_POLICY"),
        ("unmatched.test", "E_DNS_RESOLVE"),
    ] {
        let client = state
            .resolver
            .resolve(name, RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(client.code(), expected, "client: {name}");
        let direct = state.resolver.resolve_direct(name).await.unwrap_err();
        assert_eq!(direct.code(), expected, "DIRECT: {name}");

        let target = Target::new(TargetHost::Domain(name.into()), 443).unwrap();
        let Err(ProxyError::Dns { source, .. }) = tunnel.connect_udp(&target, &state.dialer).await
        else {
            panic!("XUDP must fail during target resolution for {name}");
        };
        let error = source.downcast_ref::<DnsError>().expect("XUDP DNS error");
        assert_eq!(error.code(), expected, "XUDP: {name}");
    }
}

#[test]
fn dns_rules_match_only_the_upstream_endpoint() {
    let engine = dns_engine(&[
        "SRC-IP-CIDR,0.0.0.0/0,REJECT",
        "IN-NAME,dns,REJECT",
        "DOMAIN,192.0.2.1,REJECT",
        "AND,((DOMAIN,resolver.test),(NETWORK,udp),(DST-PORT,53)),Pool",
        "IP-CIDR,192.0.2.0/24,local",
        "IP-CIDR6,2001:db8::/32,Edge",
    ]);
    let state = engine.current();
    let select = |host: &str, port, udp| state.dns_dialer.select_upstream(None, host, port, udp);
    assert_eq!(select("resolver.test", 53, true).unwrap(), "Edge");
    assert!(select("resolver.test", 53, false).is_err());
    assert!(select("resolver.test", 853, true).is_err());
    assert_eq!(select("192.0.2.1", 853, false).unwrap(), DIRECT);
    assert_eq!(select("2001:db8::1", 53, true).unwrap(), "Edge");
    assert_eq!(select("[2001:db8::1]", 443, false).unwrap(), "Edge");
}

#[test]
fn dns_selections_pin_leaves_and_follow_live_mode_unless_overridden() {
    let engine = dns_engine(&["MATCH,deny"]);
    let state = engine.current();
    let select = |selector: Option<&str>| {
        state
            .dns_dialer
            .select_upstream(selector, "resolver.test", 53, true)
    };
    assert!(select(None).is_err());
    assert!(select(Some("missing")).is_err());
    engine.set_mode(Mode::Direct).unwrap();
    assert_eq!(select(None).unwrap(), DIRECT);
    let pinned = select(Some("pool")).unwrap();
    assert_eq!(pinned, "Edge");

    engine.set_mode(Mode::Global).unwrap();
    engine.select_group(GLOBAL, "Pool").unwrap();
    assert_eq!(select(None).unwrap(), "Edge");
    engine.select_group("Pool", "local").unwrap();
    assert_eq!(select(None).unwrap(), DIRECT);
    assert_eq!(select(Some("Pool")).unwrap(), DIRECT);
    engine.select_group("Pool", "deny").unwrap();
    assert!(select(None).is_err());
    assert!(select(Some("Pool")).is_err());
    assert_eq!(
        state
            .dns_dialer
            .select_upstream(Some(&pinned), "resolver.test", 53, false)
            .unwrap(),
        "Edge"
    );
}
