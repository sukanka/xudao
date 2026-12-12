use super::*;

fn sniff_config(tcp: SocketAddr, udp: SocketAddr) -> Config {
    let mut config = test_config();
    config.sniffer = SnifferConfig {
        enable: true,
        parse_pure_ip: true,
        override_destination: true,
        protocols: BTreeMap::from([(
            SnifferProtocol::Dns,
            [tcp.port(), udp.port()]
                .map(|port| PortRange::new(port, port).expect("port"))
                .to_vec(),
        )]),
        skip_domain: vec!["+.private.invalid".into()],
        ..SnifferConfig::default()
    };
    config.rules = [
        "DOMAIN,query.invalid,DIRECT",
        "DOMAIN,resolver.test,DIRECT",
        "DOMAIN,next.invalid,REJECT",
        "DOMAIN-SUFFIX,private.invalid,REJECT",
        "MATCH,DIRECT",
    ]
    .map(|rule| Rule::parse_mihomo(rule).expect("rule"))
    .to_vec();
    config
}

fn tcp_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = (message.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(message);
    frame
}

fn assert_route(
    engine: &Engine,
    network: &str,
    resolver: SocketAddr,
    host: Option<&str>,
    rule: &str,
) {
    let snapshot = engine.tracker().snapshot();
    let connection = snapshot
        .connections
        .iter()
        .find(|c| c.network.as_str() == network)
        .expect("tracked flow");
    assert_eq!(connection.host.as_deref(), host);
    assert_eq!(connection.rule.as_deref(), Some(rule));
    assert_eq!(connection.outbound, "DIRECT");
    assert_eq!(connection.destination, resolver.to_string());
    assert_eq!(connection.destination_ip, Some(resolver.ip()));
    assert_eq!(connection.destination_port, resolver.port());
}

async fn associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("SOCKS UDP control");
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("greeting and UDP ASSOCIATE");
    let mut method = [0; 2];
    control.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    let relay = read_socks5_associate_reply(&mut control).await;
    (control, relay)
}

// Real SOCKS inbounds and loopback peers exercise route selection, dialing,
// tracking and both directions of relay. The second query would match REJECT
// if the relay inspected it or opened another flow.
async fn exercise(
    config: Config,
    tcp: SocketAddr,
    udp: SocketAddr,
    first: &[u8],
    host: Option<&str>,
    rule: &str,
) {
    let engine = Arc::new(Engine::new(config).expect("engine"));
    let server = engine.clone().start().await.expect("server");
    let proxy = server
        .addresses()
        .iter()
        .find(|(name, _)| name == "mixed")
        .expect("mixed listener")
        .1;
    if let Some((_, dns)) = server.addresses().iter().find(|(name, _)| name == "dns") {
        assert_eq!(query_a(*dns, "resolver.test.").await, tcp.ip());
    }
    let next = query_bytes("next.invalid.", RecordType::AAAA, 2);

    let mut client = socks5_connect(proxy, tcp).await;
    let mut stream = tcp_frame(first);
    stream.extend_from_slice(&tcp_frame(&next));
    client
        .write_all(&stream[..1])
        .await
        .expect("partial length");
    tokio::time::sleep(Duration::from_millis(10)).await;
    client
        .write_all(&stream[1..])
        .await
        .expect("pipelined queries");
    let mut echoed = vec![0; stream.len()];
    client.read_exact(&mut echoed).await.expect("TCP echo");
    assert_eq!(echoed, stream);
    assert_route(&engine, "tcp", tcp, host, rule);

    let (control, relay) = associate(proxy).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("UDP client");
    for message in [first, &next] {
        socket
            .send_to(&socks5_udp_request(udp, message), relay)
            .await
            .expect("UDP send");
    }
    let mut buf = [0; 512];
    for message in [first, &next] {
        let (len, peer) = socket.recv_from(&mut buf).await.expect("UDP echo");
        assert_eq!(peer, relay);
        assert_eq!(parse_socks5_udp_reply(&buf[..len]), (udp, message));
    }
    assert_route(&engine, "udp", udp, host, rule);
    drop(control);
    drop(client);
    server.shutdown();
}

#[tokio::test]
async fn valid_question_selects_rule_and_preserves_resolver_and_bytes() {
    timeout(Duration::from_secs(5), async {
        let tcp = echo_server().await;
        let udp = udp_echo_server().await;
        let mut config = sniff_config(tcp, udp);
        config.rules = ["DOMAIN,query.invalid,DIRECT", "MATCH,REJECT"]
            .map(|r| Rule::parse_mihomo(r).expect("rule"))
            .to_vec();
        config.sniffer.force_dns_mapping = true;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("lookup detector");
        probe.set_nonblocking(true).expect("nonblocking probe");
        config.dns.nameservers = vec![DnsServerSpec::parse(&format!(
            "udp://{}",
            probe.local_addr().expect("address")
        ))];
        config.dns.use_system_hosts = false;
        config.dns.use_hosts = false;
        let msg = query_bytes("QuErY.invalid.", RecordType::HTTPS, 1);
        exercise(
            config,
            tcp,
            udp,
            &msg,
            Some("query.invalid"),
            "Domain,query.invalid",
        )
        .await;
        assert_eq!(
            probe
                .recv_from(&mut [0; 1])
                .expect_err("no DNS lookup")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    })
    .await
    .expect("valid query timed out");
}

#[tokio::test]
async fn sniffed_dns_flow_keeps_its_resolver_while_hosts_reload() {
    timeout(Duration::from_secs(5), async {
        let dns = free_local_addr();
        let mut config = sniff_config(dns, dns);
        config.dns = DnsConfig {
            enable: true,
            listen: Some(dns),
            use_hosts: true,
            use_system_hosts: false,
            ..Default::default()
        };
        config
            .dns
            .host_aliases
            .insert("query.invalid".into(), "a.nodes.invalid".into());
        let pattern = "*.nodes.invalid".to_string();
        let initial = IpAddr::from([192, 0, 2, 10]);
        let updated = IpAddr::from([192, 0, 2, 20]);
        config.dns.hosts.insert(pattern.clone(), vec![initial]);
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = engine.clone().start().await.expect("server");
        let proxy = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "mixed")
            .expect("mixed listener")
            .1;
        let (_control, relay) = associate(proxy).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("UDP client");
        for expected in [initial, updated] {
            if expected == updated {
                config.dns.hosts.insert(pattern.clone(), vec![updated]);
                server.reload(config.clone()).expect("reload hosts");
            }
            let request = query_bytes("query.invalid.", RecordType::A, 77);
            client
                .send_to(&socks5_udp_request(dns, &request), relay)
                .await
                .expect("DNS query");
            let mut buf = [0; 512];
            let (n, peer) = client.recv_from(&mut buf).await.expect("DNS reply");
            assert_eq!(peer, relay);
            let (source, wire) = parse_socks5_udp_reply(&buf[..n]);
            assert_eq!(source, dns);
            let reply = Message::from_vec(wire).expect("DNS answer");
            assert_eq!(reply.metadata.id, 77);
            assert!(
                reply
                    .answers
                    .iter()
                    .any(|rr| matches!(&rr.data, RData::A(a) if IpAddr::V4(a.0) == expected))
            );
            assert_route(
                &engine,
                "udp",
                dns,
                Some("query.invalid"),
                "Domain,query.invalid",
            );
        }
        server.shutdown();
    })
    .await
    .expect("DNS reload timed out");
}

#[tokio::test]
async fn ineligible_or_malformed_questions_relay_without_query_metadata() {
    timeout(Duration::from_secs(10), async {
        let tcp = echo_server().await;
        let udp = udp_echo_server().await;
        let config = sniff_config(tcp, udp);
        let query = query_bytes("query.invalid.", RecordType::A, 1);
        let mut truncated = query.clone();
        truncated.pop();
        let mut cycle = query.clone();
        cycle[12..14].copy_from_slice(&[0xc0, 12]);
        let response = a_response(&query, [192, 0, 2, 1]).expect("answer");
        let private = query_bytes("a.PRIVATE.invalid.", RecordType::A, 1);
        for message in [&truncated, &cycle, &response, &private] {
            exercise(config.clone(), tcp, udp, message, None, "Match").await;
        }

        let mut disabled = config.clone();
        disabled.sniffer.enable = false;
        let mut pure_ip_off = config.clone();
        pure_ip_off.sniffer.parse_pure_ip = false;
        let mut other_port = config.clone();
        other_port.sniffer.protocols.insert(
            SnifferProtocol::Dns,
            vec![PortRange::new(1, 1).expect("other port")],
        );
        let mut other_protocol = config;
        let ports = other_protocol
            .sniffer
            .protocols
            .remove(&SnifferProtocol::Dns)
            .expect("ports");
        other_protocol
            .sniffer
            .protocols
            .insert(SnifferProtocol::Tls, ports);
        for config in [disabled, pure_ip_off, other_port, other_protocol] {
            exercise(config, tcp, udp, &query, None, "Match").await;
        }
    })
    .await
    .expect("privacy and fallback cases timed out");
}

#[tokio::test]
async fn real_ip_mapping_precedence_and_skipped_question_fallback() {
    timeout(Duration::from_secs(10), async {
        let tcp = echo_server().await;
        let udp = udp_echo_server().await;
        for (prefer_map, name, host, rule) in [
            (
                true,
                "query.invalid",
                "resolver.test",
                "Domain,resolver.test",
            ),
            (
                false,
                "query.invalid",
                "query.invalid",
                "Domain,query.invalid",
            ),
            (
                false,
                "private.invalid",
                "resolver.test",
                "Domain,resolver.test",
            ),
        ] {
            let mut config = sniff_config(tcp, udp);
            config.sniffer.force_dns_mapping = prefer_map;
            let upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 1).await;
            config.dns = DnsConfig {
                enable: true,
                listen: Some("127.0.0.1:0".parse().expect("dns listen")),
                nameservers: vec![DnsServerSpec::parse(&format!("udp://{upstream}"))],
                use_system_hosts: false,
                use_hosts: false,
                ..Default::default()
            };
            exercise(
                config,
                tcp,
                udp,
                &query_bytes(name, RecordType::A, 1),
                Some(host),
                rule,
            )
            .await;
        }
    })
    .await
    .expect("mapping cases timed out");
}

#[tokio::test]
async fn explicit_and_fake_ip_targets_keep_the_resolver_domain() {
    timeout(Duration::from_secs(10), async {
        let tcp = echo_server().await;
        let udp = udp_echo_server().await;
        let upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 4).await;
        let mut config = sniff_config(tcp, udp);
        config.dns = DnsConfig {
            enable: true,
            listen: Some("127.0.0.1:0".parse().expect("dns listen")),
            mode: DnsMode::FakeIp,
            fake_ip_range: Some("198.18.0.0/24".parse().expect("fake range")),
            nameservers: vec![DnsServerSpec::parse(&format!("udp://{upstream}"))],
            use_system_hosts: false,
            use_hosts: false,
            ..Default::default()
        };
        config.rules = ["DOMAIN,resolver.test,DIRECT", "MATCH,REJECT"]
            .map(|r| Rule::parse_mihomo(r).expect("rule"))
            .to_vec();
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = engine.clone().start().await.expect("server");
        let listen = |name: &str| {
            server
                .addresses()
                .iter()
                .find(|(n, _)| n == name)
                .expect("listener")
                .1
        };
        let proxy = listen("mixed");
        let fake = query_a(listen("dns"), "resolver.test.").await;
        assert_ne!(fake, tcp.ip());
        let query = query_bytes("query.invalid.", RecordType::A, 7);
        let frame = tcp_frame(&query);
        for mut conn in [
            socks5_connect_domain(proxy, "resolver.test", tcp.port()).await,
            socks5_connect(proxy, SocketAddr::new(fake, tcp.port())).await,
        ] {
            conn.write_all(&frame).await.expect("TCP query");
            let mut buf = vec![0; frame.len()];
            conn.read_exact(&mut buf).await.expect("resolver TCP echo");
            assert_eq!(buf, frame);
        }

        let (_control, relay) = associate(proxy).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("UDP client");
        let mut named = b"\0\0\0\x03\x0dresolver.test".to_vec();
        named.extend_from_slice(&udp.port().to_be_bytes());
        named.extend_from_slice(&query);
        for packet in [
            named,
            socks5_udp_request(SocketAddr::new(fake, udp.port()), &query),
        ] {
            client.send_to(&packet, relay).await.expect("UDP query");
            let mut buf = [0; 512];
            let n = client.recv(&mut buf).await.expect("resolver UDP echo");
            assert_eq!(&buf[..n], packet);
        }
        let snapshot = engine.tracker().snapshot();
        let udp_flows: Vec<_> = snapshot
            .connections
            .iter()
            .filter(|c| c.network.as_str() == "udp")
            .collect();
        assert_eq!(udp_flows.len(), 2);
        assert!(
            udp_flows
                .iter()
                .all(|c| c.host.as_deref() == Some("resolver.test"))
        );
        server.shutdown();
    })
    .await
    .expect("mapped targets timed out");
}

#[tokio::test]
async fn incomplete_tcp_frame_falls_back_without_learning_a_prior_udp_question() {
    timeout(Duration::from_secs(5), async {
        let tcp = echo_server().await;
        let udp = udp_echo_server().await;
        let mut config = sniff_config(tcp, udp);
        config.sniffer.force_dns_mapping = true;
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = engine.clone().start().await.expect("server");
        let query = query_bytes("query.invalid.", RecordType::A, 1);
        assert_eq!(udp_roundtrip(engine.clone(), udp, &query).await, query);

        // The client withholds one byte until after the sniff budget expires.
        let frame = tcp_frame(&query);
        let (prefix, last) = frame.split_at(frame.len() - 1);
        let mut client = socks5_connect(server.addresses()[0].1, tcp).await;
        client.write_all(prefix).await.expect("incomplete frame");
        let mut echoed = vec![0; prefix.len()];
        client
            .read_exact(&mut echoed)
            .await
            .expect("timeout fallback");
        assert_eq!(echoed, prefix);
        assert_route(&engine, "tcp", tcp, None, "Match");
        client.write_all(last).await.expect("last byte");
        assert_eq!(client.read_u8().await.expect("last echo"), last[0]);
        server.shutdown();
    })
    .await
    .expect("incomplete TCP frame timed out");
}
