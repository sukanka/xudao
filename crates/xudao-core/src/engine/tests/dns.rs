use super::*;
use hickory_proto::op::{MessageType, Query, ResponseCode};
use hickory_proto::rr::Name;
use tokio::net::TcpStream;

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

fn listener_config(primary: SocketAddr) -> Config {
    let mut config = Config::default();
    add_test_inbound(&mut config);
    config.dns.enable = true;
    config.dns.listen = Some(EMBEDDED_DNS_LISTEN);
    config.dns.use_system_hosts = false;
    config.dns.nameservers = vec![DnsServerSpec::parse(&format!("udp://{primary}"))];
    config
}

#[tokio::test]
async fn tcp_request_keeps_its_fallback_route_only_until_the_exchange_finishes() {
    async fn send(stream: &mut TcpStream, message: &Message) {
        let wire = message.to_vec().unwrap();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    }
    async fn receive(stream: &mut TcpStream) -> Message {
        let mut wire = vec![0; usize::from(stream.read_u16().await.unwrap())];
        stream.read_exact(&mut wire).await.unwrap();
        Message::from_vec(&wire).unwrap()
    }

    timeout(Duration::from_secs(3), async {
        let primary = UdpSocket::bind(EMBEDDED_DNS_LISTEN).await.unwrap();
        let fallback = TcpListener::bind(EMBEDDED_DNS_LISTEN).await.unwrap();
        let mut config = listener_config(primary.local_addr().unwrap());
        // A named DIRECT leaf exercises the engine dialer on loopback.
        config
            .outbounds
            .insert("local".into(), ConfigOutbound::Direct);
        config.dns.fallback = vec![DnsServerSpec::parse(&format!(
            "tcp://{}#local",
            fallback.local_addr().unwrap()
        ))];
        let engine = Arc::new(Engine::new(config.clone()).unwrap());
        let mut server = engine.clone().start().await.unwrap();
        let old = Arc::downgrade(&engine.current());
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .unwrap()
            .1;
        let mut client = TcpStream::connect(dns).await.unwrap();
        let name = Name::from_ascii("reload.test.").unwrap();
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name.clone(), RecordType::A));
        send(&mut client, &query).await;
        let mut buf = [0; 512];
        let (n, peer) = primary.recv_from(&mut buf).await.unwrap();
        let first = Message::from_vec(&buf[..n]).unwrap();

        config.outbounds.remove("local");
        config.dns.nameservers = vec![DnsServerSpec::parse("rcode://refused")];
        config.dns.fallback.clear();
        server.reload(config).unwrap();
        let mut failure = Message::response(first.metadata.id, OpCode::Query);
        failure.queries = first.queries.clone();
        failure.metadata.response_code = ResponseCode::ServFail;
        primary
            .send_to(&failure.to_vec().unwrap(), peer)
            .await
            .unwrap();

        let (mut retry, _) = fallback.accept().await.unwrap();
        let second = receive(&mut retry).await;
        assert_eq!(second.queries, first.queries);
        let mut answer = Message::response(second.metadata.id, OpCode::Query);
        answer.queries = second.queries;
        answer.add_answer(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, 7))));
        send(&mut retry, &answer).await;
        assert_eq!(receive(&mut client).await.answers, answer.answers);
        assert!(old.upgrade().is_none(), "idle TCP retained the old routes");
        send(&mut client, &query).await;
        assert_eq!(
            receive(&mut client).await.metadata.response_code,
            ResponseCode::Refused
        );
    })
    .await
    .expect("DNS fallback across reload");
}

#[tokio::test]
async fn cancelling_dashboard_exchange_releases_its_routing_generation() {
    let primary = UdpSocket::bind(EMBEDDED_DNS_LISTEN).await.unwrap();
    let config = listener_config(primary.local_addr().unwrap());
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let mut server = server_without_listeners(&engine);
    let old = Arc::downgrade(&engine.current());
    let mut exchange = Box::pin(async {
        engine
            .enabled_dns_snapshot()
            .unwrap()
            .exchange(Name::from_ascii("reload.test.").unwrap(), RecordType::A)
            .await
    });
    let mut buf = [0; 512];
    tokio::select! {
        result = &mut exchange => panic!("unexpected reply: {result:?}"),
        result = timeout(Duration::from_secs(3), primary.recv_from(&mut buf)) => result.unwrap().unwrap(),
    };
    server.reload(config).unwrap();
    assert!(old.upgrade().is_some());
    drop(exchange);
    assert!(old.upgrade().is_none());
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

#[tokio::test]
async fn xudp_dns_tcp_retry_keeps_the_bootstrapped_peer_and_selected_leaf() {
    const MUX: u8 = 3;
    const TCP: u8 = 1;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let config = xudao_config::parse_mihomo(&format!(
        r#"
mixed-port: 7890
hosts: {{resolver.test: 192.0.2.53}}
dns:
  enable: true
  strict: true
  use-hosts: true
  use-system-hosts: false
  nameserver: ['udp://resolver.test:5353#pool']
proxies:
  - {{name: edge, type: vless, server: 127.0.0.1, port: {port}, uuid: 00000000-0000-0000-0000-000000000000, udp: true, packet-encoding: xudp}}
proxy-groups:
  - {{name: pool, type: select, proxies: [edge, REJECT]}}
"#
    ))
    .unwrap();
    let engine = Engine::new(config.config).unwrap();
    let state = engine.current();
    let serve = async {
        let mut query = Vec::new();
        for command in [MUX, TCP] {
            let (mut peer, _) = proxy.accept().await.unwrap();
            let mut header = [0; 19];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header[18], command);
            if command == MUX {
                let mut meta = [0; 7];
                peer.read_exact(&mut meta).await.unwrap();
                assert_eq!(meta, [0, 12, 0, 0, 1, 1, 2]); // XUDP NEW, DATA, UDP.
            }
            let mut target = [0; 7];
            peer.read_exact(&mut target).await.unwrap();
            assert_eq!(target, [0x14, 0xe9, 1, 192, 0, 2, 53]); // Port 5353, IPv4.
            let mut wire = vec![0; usize::from(peer.read_u16().await.unwrap())];
            peer.read_exact(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire).unwrap();
            let mut reply = Message::response(request.metadata.id, OpCode::Query);
            reply.add_query(request.queries[0].clone());
            peer.write_all(&[0, 0]).await.unwrap();
            if command == MUX {
                query = wire;
                engine.select_group("pool", "REJECT").unwrap();
                reply.metadata.truncation = true;
                // XUDP KEEP with the original numeric reply source.
                peer.write_all(&[0, 12, 0, 0, 2, 1, 2]).await.unwrap();
                peer.write_all(&target).await.unwrap();
            } else {
                assert_eq!(wire, query);
                reply.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    60,
                    RData::A(A::new(192, 0, 2, 7)),
                ));
            }
            let wire = reply.to_vec().unwrap();
            peer.write_u16(wire.len() as u16).await.unwrap();
            peer.write_all(&wire).await.unwrap();
        }
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(serve, state.resolver.resolve("client.test", RecordType::A))
    })
    .await
    .expect("XUDP DNS retry deadline");
    assert_eq!(result.unwrap(), [IpAddr::from([192, 0, 2, 7])]);
}
