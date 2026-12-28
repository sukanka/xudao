use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xudao_config::{
    Config, DnsConfig, DnsMode, DnsServerSpec, GroupKind, HttpOutbound, Inbound, InboundProtocols,
    Outbound as ConfigOutbound, PortRange, ProxyGroup, SnifferConfig, SnifferProtocol,
    Socks5Outbound,
};
use xudao_core::Engine;
use xudao_proxy::{ConnectionMeta, InboundType, ProxyError, Target, TrafficHandler, UdpFlow};
use xudao_rules::Rule;

#[path = "sniff/dns.rs"]
mod dns_sniff;

#[test]
fn selects_proxy_group_member() {
    let mut config = test_config();
    config
        .groups
        .get_mut("auto")
        .expect("group")
        .members
        .push("REJECT".to_string());
    let engine = Engine::new(config).expect("engine");
    assert_eq!(engine.group_now("auto").as_deref(), Some("DIRECT"));
    engine
        .select_group("auto", "REJECT")
        .expect("select group member");
    assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));
}

#[tokio::test]
async fn health_checks_update_group_state() {
    timeout(Duration::from_secs(5), async {
        let health_server = spawn_health_server().await;
        let mut config = test_config();
        let mut group = ProxyGroup::new("auto", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
        group.url = Some(format!("http://{health_server}/generate_204"));
        group.interval_secs = Some(1);
        config.groups.insert("auto".to_string(), group);

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");

        let mut entry = None;
        for _ in 0..30 {
            entry = engine.health_entry("DIRECT");
            if entry.as_ref().and_then(|health| health.delay).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let entry = entry.expect("health entry");
        assert!(entry.alive, "health check should succeed");
        assert!(entry.delay.is_some(), "health check should record latency");

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

async fn spawn_health_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("health bind");
    let address = listener.local_addr().expect("health address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    address
}

#[tokio::test]
async fn socks5_and_http_connect_reach_direct_target() {
    timeout(Duration::from_secs(10), async {
        let echo = echo_server().await;
        let (proxy, server) = start_proxy().await;

        socks5_roundtrip(proxy, echo).await;
        http_connect_roundtrip(proxy, echo).await;

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn sniffer_domain_rules_reject_and_leave_stream_intact() {
    timeout(Duration::from_secs(20), async {
        let port = free_local_addr().port();
        let echo = echo_server_on(port).await;
        let hello = tls_client_hello("blocked.test");
        let mut expected = hello.clone();
        expected.extend_from_slice(b"ping");

        // Sniffing is enabled: the SNI domain must reach the rule engine and
        // REJECT must stop the connection before any echo bytes flow.
        let mut config = test_config();
        config.groups.clear();
        config.sniffer = tls_sniffer_config(port);
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,blocked.test,REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect(proxy, echo).await;
        client.write_all(&hello).await.expect("client hello");
        client.write_all(b"ping").await.expect("payload");
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(3), client.read(&mut byte))
            .await
            .expect("rejected connection should close");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "sniffed domain should be rejected, got {read:?}"
        );
        server.shutdown();

        // Sniffing a DIRECT route must not consume the bytes that the relay
        // forwards to the origin.
        let mut config = test_config();
        config.groups.clear();
        config.sniffer = tls_sniffer_config(port);
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,blocked.test,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect(proxy, echo).await;
        client.write_all(&hello).await.expect("client hello");
        client.write_all(b"ping").await.expect("payload");
        let mut echoed = vec![0u8; expected.len()];
        client
            .read_exact(&mut echoed)
            .await
            .expect("sniffed direct echo");
        assert_eq!(echoed, expected);
        server.shutdown();

        // With sniffing disabled the same bytes fall through to MATCH,DIRECT
        // and the echo server receives the complete stream.
        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,blocked.test,REJECT").expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ];
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect(proxy, echo).await;
        client.write_all(&hello).await.expect("client hello");
        client.write_all(b"ping").await.expect("payload");
        let mut echoed = vec![0u8; expected.len()];
        client
            .read_exact(&mut echoed)
            .await
            .expect("unsniffed direct echo");
        assert_eq!(echoed, expected);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn http_forward_proxy_relays_absolute_form() {
    timeout(Duration::from_secs(10), async {
        let origin = http_origin_server().await;
        let (proxy, server) = start_proxy().await;

        let mut client = TcpStream::connect(proxy).await.expect("forward proxy");
        let request = format!(
            "GET http://127.0.0.1:{}/path HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            origin.port(),
            origin.port()
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("forward request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("forward response");
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("hello"), "{response}");
        server.shutdown();

        let (proxy, server) = start_proxy().await;
        let mut client = TcpStream::connect(proxy).await.expect("forward proxy");
        client
            .write_all(
                b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("unsupported request");
        let head = read_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 400"), "response: {head:?}");
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn fake_ip_dns_routes_back_to_the_domain() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let dns_upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 1).await;

        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,example.test,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        config.dns = DnsConfig {
            enable: true,
            listen: Some(free_local_addr()),
            mode: DnsMode::FakeIp,
            nameservers: vec![DnsServerSpec::parse(&format!("udp://{dns_upstream}"))],
            fake_ip_range: Some("198.18.0.0/24".parse().expect("fake range")),
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .map(|(_, address)| *address)
            .expect("dns address");
        let proxy = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "mixed")
            .map(|(_, address)| *address)
            .expect("mixed address");

        let fake = query_a(dns, "example.test.").await;
        assert!(fake.is_ipv4());

        let mut client = socks5_connect(proxy, SocketAddr::new(fake, echo.port())).await;
        client.write_all(b"fake").await.expect("socks payload");
        let mut payload = [0u8; 4];
        client.read_exact(&mut payload).await.expect("socks echo");
        assert_eq!(&payload, b"fake");

        engine.flush_fake_ip().expect("flush mappings");
        assert_ne!(query_a(dns, "other.test.").await, fake);
        client.write_all(b"live").await.expect("established flow");
        client
            .read_exact(&mut payload)
            .await
            .expect("echo after flush");
        assert_eq!(&payload, b"live");

        for unmapped in [fake, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 254))] {
            let mut rejected = socks5_connect(proxy, SocketAddr::new(unmapped, echo.port())).await;
            let mut byte = [0u8; 1];
            let read = timeout(Duration::from_secs(3), rejected.read(&mut byte))
                .await
                .expect("unmapped fake IP should close the connection");
            assert!(matches!(read, Ok(0) | Err(_)), "unexpected data: {read:?}");
        }

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn provider_updates_preserve_fake_ip_routing_and_flush_quarantine() {
    use hickory_proto::op::ResponseCode;
    use std::fs;
    use xudao_core::ProviderSource;

    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().expect("provider directory");
        let config = dir.path().join("config.yaml");
        let rules = dir.path().join("rules.txt");
        let proxies = dir.path().join("nodes.yaml");
        let upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 1).await;
        fs::write(&rules, "initial.test\n").expect("seed rules");
        fs::write(&proxies, "proxies: []\n").expect("seed subscription");
        fs::write(
            &config,
            format!(
                r#"
mixed-port: 7890
dns:
  enable: true
  listen: '{}'
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.9/32
  use-hosts: false
  use-system-hosts: false
  nameserver: ['udp://{upstream}']
proxy-providers:
  nodes: {{type: file, path: nodes.yaml}}
rule-providers:
  allow: {{type: file, path: rules.txt, behavior: domain, format: text}}
rules: ['RULE-SET,allow,DIRECT', 'MATCH,REJECT']
"#,
                free_local_addr()
            ),
        )
        .expect("write config");
        let mut config = xudao_config::load_from_path(&config).expect("load").config;
        config.inbounds[0].listen.set_port(0);
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let addr = |kind| {
            server
                .addresses()
                .iter()
                .find(|(name, _)| name == kind)
                .expect("listener")
                .1
        };
        let dns = addr("dns");
        let proxy = addr("mixed");
        let fake = query_a(dns, "allowed.test.").await;
        let echo = echo_server().await;

        fs::write(&rules, "allowed.test\n").expect("change rule provider");
        engine
            .refresh_provider(ProviderSource::Rule, "allow")
            .await
            .expect("rule update");
        // A new SOCKS connection uses the cached address and the newly accepted rule.
        let mut client = socks5_connect(proxy, SocketAddr::new(fake, echo.port())).await;
        client.write_all(b"before").await.expect("send");
        let mut payload = [0; 6];
        client
            .read_exact(&mut payload)
            .await
            .expect("cached fake IP still routes");
        assert_eq!(&payload, b"before");

        fs::write(&proxies, "proxies: [{name: next, type: direct}]\n")
            .expect("change subscription");
        engine.flush_fake_ip().expect("flush");
        engine
            .refresh_provider(ProviderSource::Proxy, "nodes")
            .await
            .expect("proxy update");
        assert!(engine.knows_proxy("next"));
        let reply = query_a_message(dns, "different.test.").await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());
        client.write_all(b"pinned").await.expect("send after flush");
        client
            .read_exact(&mut payload)
            .await
            .expect("pinned stream");
        assert_eq!(&payload, b"pinned");
        server.shutdown();
    })
    .await
    .expect("provider fake-IP test timed out");
}

#[tokio::test]
async fn udp_direct_echo_roundtrip() {
    timeout(Duration::from_secs(10), async {
        let echo = udp_echo_server().await;
        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("NETWORK,UDP,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        let engine = Arc::new(Engine::new(config).expect("engine"));

        let reply = udp_roundtrip(engine, echo, b"udp-direct").await;
        assert_eq!(&reply, b"udp-direct");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn cold_url_test_dials_vless_for_both_tcp_and_udp_443() {
    check_url_test_dials(true, "tunnel").await;
}

#[tokio::test]
async fn url_test_falls_back_to_hysteria2_for_udp_443_when_vless_disables_udp() {
    check_url_test_dials(false, "native").await;
}

async fn check_url_test_dials(tunnel_udp: bool, expected_udp: &str) {
    timeout(Duration::from_secs(5), async {
        let vless = TcpListener::bind("127.0.0.1:0").await.expect("VLESS bind");
        let hy2 = UdpSocket::bind("127.0.0.1:0").await.expect("Hysteria2 bind");
        let config = xudao_config::parse_mihomo(&format!(
            r#"
mixed-port: 7890
proxies:
  - {{ name: tunnel, type: vless, server: 127.0.0.1, port: {},
       uuid: 11111111-1111-4111-8111-111111111111, udp: {tunnel_udp}, packet-encoding: xudp }}
  - {{ name: native, type: hysteria2, server: 127.0.0.1, port: {}, password: fixture, sni: localhost }}
proxy-groups:
  - {{ name: auto, type: url-test, proxies: [tunnel, native] }}
rules: ['MATCH,auto']
"#,
            vless.local_addr().unwrap().port(),
            hy2.local_addr().unwrap().port(),
        ))
        .expect("config")
        .config;
        let engine = Engine::new(config).expect("engine");
        assert_eq!(engine.group_now("auto").as_deref(), Some("tunnel"));
        let flow = udp_flow("127.0.0.1:443".parse().unwrap());
        let stream = TcpStream::connect(echo_server().await).await.expect("TCP input");
        let mut tcp = engine.handle_tcp(flow.target.clone(), Box::new(stream), flow.meta.clone());
        let mut buf = [0; 1500];
        let _tcp_peer = tokio::select! {
            result = &mut tcp => panic!("TCP flow ended before dialing VLESS: {result:?}"),
            _ = hy2.recv_from(&mut buf) => panic!("TCP dialed Hysteria2"),
            accepted = vless.accept() => accepted.expect("VLESS TCP dial"),
        };

        assert!(engine.health().snapshot().is_empty());
        if tunnel_udp {
            assert!(engine.health().selected("auto").is_none());
        } else {
            engine.health().set_selected("auto", "tunnel");
        }
        let (packets, input) = mpsc::channel(1);
        let (output, _replies) = mpsc::channel(1);
        let initial = include_bytes!("../../../tests/fixtures/quic/rfc9001-client-initial.bin");
        packets.send(initial.to_vec()).await.expect("client Initial");
        let mut udp = engine.handle_udp(flow, input, output);
        let dialed = tokio::select! {
            result = &mut udp => panic!("UDP flow ended before dialing: {result:?}"),
            accepted = vless.accept() => {
                accepted.expect("VLESS XUDP dial");
                "tunnel"
            }
            packet = hy2.recv_from(&mut buf) => {
                let (size, _) = packet.expect("Hysteria2 datagram");
                assert!(size >= 1200);
                assert_eq!(buf[0] & 0xb0, 0x80); // Long header, QUIC v1 Initial.
                assert_eq!(&buf[1..5], &[0, 0, 0, 1]);
                "native"
            }
        };
        assert_eq!(dialed, expected_udp, "UDP/443 dial");
        let connections = engine.tracker().snapshot().connections;
        for (network, member) in [("tcp", "tunnel"), ("udp", expected_udp)] {
            let route = connections.iter().find(|c| c.network.as_str() == network).unwrap();
            assert_eq!(route.chains().collect::<Vec<_>>(), [member, "auto"]);
        }
        assert_eq!(engine.group_now("auto").as_deref(), Some("tunnel"));
        engine.tracker().close_all();
        tcp.await.expect("cancel TCP flow");
        udp.await.expect("cancel UDP flow");
    })
    .await
    .expect("outbound dial timed out");
}

#[tokio::test]
async fn udp_quic_sni_routes_and_preserves_datagrams() {
    timeout(Duration::from_secs(10), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("udp bind");
        let address = socket.local_addr().expect("udp address");
        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,example.com,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        config.sniffer = SnifferConfig {
            enable: true,
            parse_pure_ip: true,
            override_destination: true,
            protocols: BTreeMap::from([(
                SnifferProtocol::Quic,
                vec![PortRange::new(address.port(), address.port()).expect("QUIC port")],
            )]),
            ..SnifferConfig::default()
        };
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let (packets_tx, packets_rx) = mpsc::channel(4);
        let (replies_tx, _replies_rx) = mpsc::channel(4);
        let source = "127.0.0.1:45678".parse().expect("source");
        let flow = UdpFlow {
            target: Target::parse_authority(&address.to_string()).expect("target"),
            client: source,
            meta: ConnectionMeta {
                inbound: Arc::from("tun"),
                inbound_port: 7893,
                source,
                client_remote: Some(address),
                process: None,
            },
        };
        let initial = include_bytes!("../../../tests/fixtures/quic/rfc9001-client-initial.bin");
        let followup = b"second datagram";
        packets_tx.send(initial.to_vec()).await.expect("Initial");
        packets_tx.send(followup.to_vec()).await.expect("follow-up");
        let relay_engine = Arc::clone(&engine);
        let relay =
            tokio::spawn(
                async move { relay_engine.handle_udp(flow, packets_rx, replies_tx).await },
            );

        let mut buffer = [0; 1500];
        for expected in [initial.as_slice(), followup] {
            let (len, _) = socket.recv_from(&mut buffer).await.expect("udp datagram");
            assert_eq!(&buffer[..len], expected);
        }
        let tracked = engine.tracker().snapshot().connections;
        let [connection] = tracked.as_slice() else {
            panic!("expected one tracked UDP flow, got {tracked:?}");
        };
        assert_eq!(connection.inbound_type, InboundType::Unknown);
        assert_eq!(connection.host.as_deref(), Some("example.com"));
        assert_eq!(connection.destination, address.to_string());
        assert_eq!(connection.destination_ip, Some(address.ip()));
        assert_eq!(connection.outbound, "DIRECT");
        assert_eq!(connection.upload(), (initial.len() + followup.len()) as u64);

        drop(packets_tx);
        relay.await.expect("relay task").expect("UDP handling");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn udp_fake_ip_routes_back_to_the_domain() {
    timeout(Duration::from_secs(20), async {
        let echo = udp_echo_server().await;
        let dns_upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 1).await;

        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,example.test,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        config.dns = DnsConfig {
            enable: true,
            listen: Some(free_local_addr()),
            mode: DnsMode::FakeIp,
            nameservers: vec![DnsServerSpec::parse(&format!("udp://{dns_upstream}"))],
            fake_ip_range: Some("198.18.0.0/24".parse().expect("fake range")),
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .map(|(_, address)| *address)
            .expect("dns address");

        let fake = query_a(dns, "example.test.").await;
        assert!(fake.is_ipv4());

        let flow = udp_flow(SocketAddr::new(fake, echo.port()));
        let (packets, incoming) = mpsc::channel(4);
        let (outgoing, mut replies) = mpsc::channel(4);
        let handler = Arc::clone(&engine);
        let relay = tokio::spawn(async move { handler.handle_udp(flow, incoming, outgoing).await });
        packets.send(b"first".to_vec()).await.expect("first packet");
        assert_eq!(replies.recv().await.as_deref(), Some(b"first".as_slice()));
        engine.flush_fake_ip().expect("flush mappings");
        packets
            .send(b"second".to_vec())
            .await
            .expect("second packet");
        assert_eq!(replies.recv().await.as_deref(), Some(b"second".as_slice()));
        drop(packets);
        relay
            .await
            .expect("relay task")
            .expect("established UDP flow");

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn udp_socks5_associate_roundtrip() {
    timeout(Duration::from_secs(10), async {
        let echo = udp_echo_server().await;
        let socks = socks5_udp_server().await;

        let mut config = test_config();
        config.groups.clear();
        config.outbounds.insert(
            "socks-udp".to_string(),
            ConfigOutbound::Socks5(Socks5Outbound {
                server: "127.0.0.1".to_string(),
                port: socks.port(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
            }),
        );
        config.rules = vec![Rule::parse_mihomo("MATCH,socks-udp").expect("rule")];

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let reply = udp_roundtrip(engine, echo, b"udp-socks").await;
        assert_eq!(&reply, b"udp-socks");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn proxied_udp_dns_dials_a_socks5_group_with_the_upstream_hostname() {
    check_proxied_udp_dns(async |config| {
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = engine.start().await.expect("server");
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .expect("DNS listener")
            .1;
        let answer = query_a(dns, "example.test.").await;
        server.shutdown();
        answer
    })
    .await;
}

#[tokio::test]
async fn proxied_udp_dns_skips_http_in_a_nested_fallback_group() {
    check_proxied_udp_dns(async |mut config| {
        config.outbounds.insert(
            "http".into(),
            ConfigOutbound::Http(HttpOutbound {
                server: "127.0.0.1".into(),
                port: 1,
                username: None,
                password: None,
            }),
        );
        let inner = config.groups.get_mut("inner").expect("inner selector");
        inner.kind = GroupKind::Fallback;
        inner.members.insert(0, "http".into());

        // Use the resolver directly so startup HTTP probes cannot reach the SOCKS5 fixture.
        let engine = Engine::new(config).expect("engine");
        assert_eq!(engine.group_now("inner").as_deref(), Some("http"));
        let resolver = engine.enabled_dns_resolver().expect("DNS resolver");
        let answers = resolver
            .resolve("example.test.", RecordType::A)
            .await
            .expect("UDP DNS through SOCKS5");
        *answers.first().expect("DNS answer")
    })
    .await;
}

async fn check_proxied_udp_dns(query: impl AsyncFnOnce(Config) -> IpAddr) {
    timeout(Duration::from_secs(10), async {
        let socks = TcpListener::bind("127.0.0.1:0").await.expect("SOCKS5 bind");
        let socks_addr = socks.local_addr().expect("SOCKS5 address");
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
        let relay_port = relay.local_addr().expect("relay address").port();
        let peer = async move {
            let (mut control, _) = socks.accept().await.expect("SOCKS5 accept");
            let mut greeting = [0u8; 3];
            control
                .read_exact(&mut greeting)
                .await
                .expect("SOCKS5 greeting");
            assert_eq!(greeting, [5, 1, 0]);
            control
                .write_all(&[5, 0])
                .await
                .expect("SOCKS5 authentication reply");
            let mut associate = [0u8; 10];
            control
                .read_exact(&mut associate)
                .await
                .expect("UDP ASSOCIATE");
            assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut bound = vec![5, 0, 0, 1, 127, 0, 0, 1];
            bound.extend_from_slice(&relay_port.to_be_bytes());
            control
                .write_all(&bound)
                .await
                .expect("UDP ASSOCIATE reply");

            let mut datagram = [0u8; 1500];
            let (length, client) = relay.recv_from(&mut datagram).await.expect("DNS datagram");
            let mut header = b"\0\0\0\x03\x08dns.test".to_vec();
            header.extend_from_slice(&5300u16.to_be_bytes());
            let request = datagram[..length]
                .strip_prefix(&*header)
                .expect("SOCKS5 domain target");
            let response = a_response(request, [192, 0, 2, 48]).expect("DNS response");
            header.extend_from_slice(&response);
            relay
                .send_to(&header, client)
                .await
                .expect("relay DNS answer");
        };

        let mut config = test_config();
        config.dns = DnsConfig {
            enable: true,
            listen: Some(free_local_addr()),
            nameservers: vec![DnsServerSpec::parse("udp://dns.test:5300#outer")],
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };
        config.outbounds.insert(
            "socks-dns".to_string(),
            ConfigOutbound::Socks5(Socks5Outbound {
                server: socks_addr.ip().to_string(),
                port: socks_addr.port(),
                username: None,
                password: None,
            }),
        );
        for (group, member) in [("outer", "inner"), ("inner", "socks-dns")] {
            config.groups.insert(
                group.to_owned(),
                ProxyGroup::new(group, GroupKind::Select, vec![member.to_owned()]),
            );
        }
        let (answer, ()) = tokio::join!(query(config), peer);
        assert_eq!(answer, IpAddr::from([192, 0, 2, 48]));
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn local_socks5_udp_associate_roundtrip() {
    timeout(Duration::from_secs(10), async {
        let echo = udp_echo_server().await;
        let mut config = test_config();
        config.groups.clear();
        config.rules = vec![
            Rule::parse_mihomo("NETWORK,UDP,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let listen = server.addresses()[0].1;

        let (control, relay) = open_udp_association(listen).await;
        assert_eq!(relay.ip(), listen.ip());
        assert_eq!(
            relay.port(),
            listen.port(),
            "the UDP relay must use the inbound port"
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let request = socks5_udp_request(echo, b"local-socks-udp");
        client
            .send_to(&request, relay)
            .await
            .expect("send datagram");

        let mut buffer = vec![0u8; 65_535];
        let (length, source) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
            .await
            .expect("reply timeout")
            .expect("reply");
        assert_eq!(source, relay, "replies come from the inbound socket");
        let (origin, payload) = parse_socks5_udp_reply(&buffer[..length]);
        assert_eq!(origin, echo, "reply header carries the destination");
        assert_eq!(payload, b"local-socks-udp");

        drop(control);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

async fn open_udp_association(listen: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(listen).await.expect("control connect");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("SOCKS greeting");
    let mut greeting = [0u8; 2];
    control
        .read_exact(&mut greeting)
        .await
        .expect("SOCKS method reply");
    assert_eq!(greeting, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("UDP ASSOCIATE request");
    let relay = read_socks5_associate_reply(&mut control).await;
    (control, relay)
}

#[tokio::test]
async fn provider_rotation_keeps_the_outbound_of_an_established_socks_udp_flow() {
    timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir().expect("provider directory");
        let path = dir.path().join("config.yaml");
        let nodes = dir.path().join("nodes.yaml");
        std::fs::write(&nodes, "proxies: [{name: original, type: direct}]\n").expect("nodes");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  local: {type: file, path: nodes.yaml}
proxy-groups:
  - {name: exit, type: select, use: [local]}
rules: ['NETWORK,UDP,exit', 'MATCH,REJECT']
"#,
        )
        .expect("config");
        let mut config = xudao_config::load_from_path(&path).expect("load").config;
        config.inbounds[0].listen.set_port(0);
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let (_control, relay) = open_udp_association(server.addresses()[0].1).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("UDP client");
        let first = udp_echo_server().await;
        let second = udp_echo_server().await;
        for (echo, payload) in [(first, "before"), (first, "established"), (second, "new")] {
            let datagram = socks5_udp_request(echo, payload.as_bytes());
            client
                .send_to(&datagram, relay)
                .await
                .expect("send UDP datagram");
            let mut buf = [0; 128];
            let length = client.recv(&mut buf).await.expect("UDP reply");
            assert_eq!(
                parse_socks5_udp_reply(&buf[..length]),
                (echo, payload.as_bytes())
            );
            if payload == "before" {
                std::fs::write(&nodes, "proxies: [{name: replacement, type: direct}]\n")
                    .expect("rotate nodes");
                engine
                    .refresh_provider(xudao_core::ProviderSource::Proxy, "local")
                    .await
                    .expect("provider commit");
                assert!(!engine.knows_proxy("original"));
            }
        }
        let flows = engine.tracker().snapshot().connections;
        for (echo, outbound) in [(first, "original"), (second, "replacement")] {
            assert!(
                flows
                    .iter()
                    .any(|flow| flow.destination_port == echo.port() && flow.outbound == outbound)
            );
        }
    })
    .await
    .expect("UDP association completed");
}

#[tokio::test]
async fn http_only_inbound_does_not_bind_udp() {
    timeout(Duration::from_secs(10), async {
        let mut config = test_config();
        config.inbounds[0].protocols = InboundProtocols::HTTP;
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let listen = server.addresses()[0].1;

        // A SOCKS-enabled inbound would hold this UDP address. HTTP-only
        // listeners must leave it free and reject SOCKS requests instead.
        let probe = UdpSocket::bind(listen)
            .await
            .expect("HTTP-only inbounds must not bind UDP");
        drop(probe);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn udp_unsupported_outbound_returns_a_clear_error() {
    timeout(Duration::from_secs(10), async {
        let echo = udp_echo_server().await;
        let mut config = test_config();
        config.groups.clear();
        config.outbounds.insert(
            "http".to_string(),
            ConfigOutbound::Http(HttpOutbound {
                server: "127.0.0.1".to_string(),
                port: 1,
                username: None,
                password: None,
            }),
        );
        config.rules = vec![Rule::parse_mihomo("MATCH,http").expect("rule")];

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let (packets_tx, packets_rx) = mpsc::channel(4);
        let (replies_tx, mut replies_rx) = mpsc::channel(4);
        let source: SocketAddr = "127.0.0.1:45679".parse().expect("source");
        let flow = UdpFlow {
            target: Target::parse_authority(&echo.to_string()).expect("target"),
            client: source,
            meta: ConnectionMeta {
                inbound: Arc::from("mixed"),
                inbound_port: 7890,
                source,
                client_remote: None,
                process: None,
            },
        };

        let error = engine
            .handle_udp(flow, packets_rx, replies_tx)
            .await
            .expect_err("HTTP UDP must not fall back to DIRECT");
        assert!(matches!(error, ProxyError::Unsupported(_)), "{error:?}");
        assert!(error.to_string().contains("HTTP"), "{error}");
        assert!(
            error.to_string().contains("does not support UDP"),
            "{error}"
        );
        drop(packets_tx);
        assert!(replies_rx.try_recv().is_err(), "no reply may be sent");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn tcp_dns_upstream_resolves_through_the_engine_group() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let dns_upstream = spawn_tcp_dns_upstream([127, 0, 0, 1], 1).await;

        let mut config = test_config();
        config.groups.clear();
        config.groups.insert(
            "dns-direct".to_string(),
            ProxyGroup::new("dns-direct", GroupKind::Select, vec!["DIRECT".to_string()]),
        );
        config.rules = vec![
            Rule::parse_mihomo("DOMAIN,example.test,DIRECT").expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ];
        config.dns = DnsConfig {
            enable: false,
            nameservers: vec![DnsServerSpec::parse(&format!(
                "tcp://{dns_upstream}#dns-direct"
            ))],
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect_domain(proxy, "example.test", echo.port()).await;
        client.write_all(b"dialer").await.expect("socks payload");
        let mut payload = [0u8; 6];
        client.read_exact(&mut payload).await.expect("socks echo");
        assert_eq!(&payload, b"dialer");

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn proxy_server_hostname_is_resolved_by_the_engine() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let dns_upstream = spawn_udp_dns_upstream([127, 0, 0, 1], 1).await;
        let socks_proxy = socks5_echo_server().await;

        let mut config = test_config();
        config.groups.clear();
        config.outbounds.insert(
            "named".to_string(),
            ConfigOutbound::Socks5(Socks5Outbound {
                server: "proxy.test".to_string(),
                port: socks_proxy.port(),
                username: None,
                password: None,
            }),
        );
        config.rules = vec![Rule::parse_mihomo("MATCH,named").expect("rule")];
        config.dns = DnsConfig {
            enable: false,
            nameservers: vec![DnsServerSpec::parse(&format!("udp://{dns_upstream}"))],
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let address = server.addresses()[0].1;

        let mut client = socks5_connect(address, echo).await;
        client.write_all(b"named").await.expect("socks payload");
        let mut payload = [0u8; 5];
        client.read_exact(&mut payload).await.expect("socks echo");
        assert_eq!(&payload, b"named");

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

fn test_config() -> Config {
    let mut config = Config::default();
    config.inbounds.push(Inbound {
        name: "mixed".to_string(),
        listen: "127.0.0.1:0".parse().expect("listen address"),
        protocols: InboundProtocols::MIXED,
        transparent: false,
        block_quic: false,
    });
    config.groups.insert(
        "auto".to_string(),
        ProxyGroup::new("auto", GroupKind::Select, vec!["DIRECT".to_string()]),
    );
    config.rules.push(Rule::Match {
        target: "auto".to_string(),
    });
    config
}

async fn start_proxy() -> (SocketAddr, xudao_core::RunningServer) {
    let engine = Arc::new(Engine::new(test_config()).expect("engine"));
    let server = Arc::clone(&engine).start().await.expect("server");
    let address = server.addresses()[0].1;
    (address, server)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let address = listener.local_addr().expect("echo address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn echo_server_on(port: u16) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("echo bind");
    let address = listener.local_addr().expect("echo address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("udp echo bind");
    let address = socket.local_addr().expect("udp echo address");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if socket.send_to(&buffer[..length], peer).await.is_err() {
                break;
            }
        }
    });
    address
}

fn udp_flow(target: SocketAddr) -> UdpFlow {
    let source: SocketAddr = "127.0.0.1:45678".parse().expect("source");
    UdpFlow {
        target: Target::parse_authority(&target.to_string()).expect("target"),
        client: source,
        meta: ConnectionMeta {
            inbound: Arc::from("mixed"),
            inbound_port: 7890,
            source,
            client_remote: None,
            process: None,
        },
    }
}

async fn udp_roundtrip(engine: Arc<Engine>, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (packets_tx, packets_rx) = mpsc::channel(256);
    let (replies_tx, mut replies_rx) = mpsc::channel(256);
    let flow = udp_flow(target);
    let handle = tokio::spawn(async move { engine.handle_udp(flow, packets_rx, replies_tx).await });
    packets_tx
        .send(payload.to_vec())
        .await
        .expect("udp payload");
    let reply = timeout(Duration::from_secs(5), replies_rx.recv())
        .await
        .expect("udp reply timeout")
        .expect("udp reply");
    drop(packets_tx);
    timeout(Duration::from_secs(5), handle)
        .await
        .expect("udp flow timeout")
        .expect("udp flow task")
        .expect("udp flow");
    reply
}

async fn socks5_udp_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("socks udp bind");
    let address = listener.local_addr().expect("socks udp address");
    let relay = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("socks udp relay bind"),
    );
    let relay_address = relay.local_addr().expect("socks udp relay address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let relay = Arc::clone(&relay);
            tokio::spawn(async move {
                let _ = socks5_udp_session(stream, relay, relay_address).await;
            });
        }
    });
    address
}

async fn socks5_udp_session(
    mut control: TcpStream,
    relay: Arc<UdpSocket>,
    relay_address: SocketAddr,
) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await?;
    let mut methods = vec![0u8; greeting[1] as usize];
    control.read_exact(&mut methods).await?;
    if !methods.contains(&0x02) {
        let _ = control.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }
    control.write_all(&[0x05, 0x02]).await?;

    let mut auth_head = [0u8; 2];
    control.read_exact(&mut auth_head).await?;
    if auth_head[0] != 0x01 {
        let _ = control.write_all(&[0x01, 0x01]).await;
        return Ok(());
    }
    let mut username = vec![0u8; auth_head[1] as usize];
    control.read_exact(&mut username).await?;
    let mut length = [0u8; 1];
    control.read_exact(&mut length).await?;
    let mut password = vec![0u8; length[0] as usize];
    control.read_exact(&mut password).await?;
    if username != b"user" || password != b"pass" {
        let _ = control.write_all(&[0x01, 0x01]).await;
        return Ok(());
    }
    control.write_all(&[0x01, 0x00]).await?;

    let mut request = [0u8; 4];
    control.read_exact(&mut request).await?;
    if request[0] != 0x05 || request[1] != 0x03 {
        let _ = control
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    match request[3] {
        0x01 => {
            let mut address = [0u8; 6];
            control.read_exact(&mut address).await?;
        }
        0x04 => {
            let mut address = [0u8; 18];
            control.read_exact(&mut address).await?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            control.read_exact(&mut length).await?;
            let mut address = vec![0u8; length[0] as usize + 2];
            control.read_exact(&mut address).await?;
        }
        _ => return Ok(()),
    }

    let IpAddr::V4(relay_ip) = relay_address.ip() else {
        return Ok(());
    };
    let mut reply = vec![0x05, 0x00, 0x00, 0x01];
    reply.extend_from_slice(&relay_ip.octets());
    reply.extend_from_slice(&relay_address.port().to_be_bytes());
    control.write_all(&reply).await?;

    let udp_task = tokio::spawn(socks5_udp_relay(Arc::clone(&relay)));
    let mut byte = [0u8; 1];
    let _ = control.read(&mut byte).await;
    udp_task.abort();
    Ok(())
}

async fn socks5_udp_relay(relay: Arc<UdpSocket>) -> std::io::Result<()> {
    let outbound = UdpSocket::bind("127.0.0.1:0").await?;
    let mut buffer = vec![0u8; 65_535];
    let mut response = vec![0u8; 65_535];
    loop {
        let (length, peer) = relay.recv_from(&mut buffer).await?;
        let datagram = &buffer[..length];
        if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
            continue;
        }
        let Some((target, consumed)) = socks5_test_udp_target(&datagram[3..]) else {
            continue;
        };
        outbound.send_to(&datagram[3 + consumed..], target).await?;
        let (reply_length, from) = outbound.recv_from(&mut response).await?;
        let mut reply = vec![0x00, 0x00, 0x00];
        socks5_test_encode_addr(from, &mut reply);
        reply.extend_from_slice(&response[..reply_length]);
        relay.send_to(&reply, peer).await?;
    }
}

fn socks5_test_udp_target(input: &[u8]) -> Option<(SocketAddr, usize)> {
    match *input.first()? {
        0x01 => {
            let octets: [u8; 4] = input.get(1..5)?.try_into().ok()?;
            let port = u16::from_be_bytes([*input.get(5)?, *input.get(6)?]);
            Some((SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port), 7))
        }
        0x04 => {
            let octets: [u8; 16] = input.get(1..17)?.try_into().ok()?;
            let port = u16::from_be_bytes([*input.get(17)?, *input.get(18)?]);
            Some((
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(octets)), port),
                19,
            ))
        }
        _ => None,
    }
}

fn socks5_test_encode_addr(address: SocketAddr, out: &mut Vec<u8>) {
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

async fn read_socks5_associate_reply(control: &mut TcpStream) -> SocketAddr {
    let mut head = [0u8; 4];
    control
        .read_exact(&mut head)
        .await
        .expect("UDP ASSOCIATE reply");
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE must succeed");
    match head[3] {
        0x01 => {
            let mut address = [0u8; 6];
            control
                .read_exact(&mut address)
                .await
                .expect("relay address");
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                u16::from_be_bytes([address[4], address[5]]),
            )
        }
        0x04 => {
            let mut address = [0u8; 18];
            control
                .read_exact(&mut address)
                .await
                .expect("relay address");
            let octets: [u8; 16] = address[..16].try_into().expect("ipv6 octets");
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                u16::from_be_bytes([address[16], address[17]]),
            )
        }
        other => panic!("unexpected BND.ATYP {other}"),
    }
}

fn socks5_udp_request(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut request = vec![0x00, 0x00, 0x00];
    socks5_test_encode_addr(target, &mut request);
    request.extend_from_slice(payload);
    request
}

fn parse_socks5_udp_reply(datagram: &[u8]) -> (SocketAddr, &[u8]) {
    assert!(datagram.len() >= 4, "short SOCKS5 UDP reply");
    assert_eq!(datagram[0], 0);
    assert_eq!(datagram[1], 0);
    assert_eq!(datagram[2], 0);
    let (target, consumed) = match datagram[3] {
        0x01 => {
            let octets: [u8; 4] = datagram[4..8].try_into().expect("ipv4 octets");
            let port = u16::from_be_bytes([datagram[8], datagram[9]]);
            (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port),
                10usize,
            )
        }
        0x04 => {
            let octets: [u8; 16] = datagram[4..20].try_into().expect("ipv6 octets");
            let port = u16::from_be_bytes([datagram[20], datagram[21]]);
            (
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(octets)), port),
                22usize,
            )
        }
        other => panic!("unexpected reply ATYP {other}"),
    };
    (target, &datagram[consumed..])
}

async fn http_origin_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("http origin bind");
    let address = listener.local_addr().expect("http origin address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

fn tls_sniffer_config(port: u16) -> SnifferConfig {
    let mut protocols = BTreeMap::new();
    protocols.insert(
        SnifferProtocol::Tls,
        vec![PortRange::new(port, port).expect("sniff port")],
    );
    SnifferConfig {
        enable: true,
        force_dns_mapping: false,
        parse_pure_ip: true,
        override_destination: false,
        protocols,
        skip_domain: Vec::new(),
        ..SnifferConfig::default()
    }
}

fn tls_client_hello(domain: &str) -> Vec<u8> {
    let name = domain.as_bytes();
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes()); // server_name
    extensions.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
    extensions.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    extensions.push(0); // host_name
    extensions.extend_from_slice(&(name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(name);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x5a; 32]);
    hello.push(0);
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(proxy).await.expect("socks connect");
    client
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut greeting = [0u8; 2];
    client
        .read_exact(&mut greeting)
        .await
        .expect("greeting reply");
    assert_eq!(greeting, [0x05, 0x00]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("test target is IPv4");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.expect("socks request");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("socks reply");
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    client
}

async fn socks5_roundtrip(proxy: SocketAddr, target: SocketAddr) {
    let mut client = socks5_connect(proxy, target).await;

    client.write_all(b"ping").await.expect("socks payload");
    let mut payload = [0u8; 4];
    client.read_exact(&mut payload).await.expect("socks echo");
    assert_eq!(&payload, b"ping");
}

async fn stalled_socks_engine() -> (Arc<Engine>, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let mut config = test_config();
    config.max_tcp_connections = Some(1);
    config.outbounds.insert(
        "stalled".into(),
        ConfigOutbound::Socks5(Socks5Outbound {
            server: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: None,
            password: None,
        }),
    );
    config.rules = vec![Rule::parse_mihomo("MATCH,stalled").unwrap()];
    (Arc::new(Engine::new(config).expect("engine")), listener)
}

async fn accept_greeting(listener: &TcpListener) -> TcpStream {
    let (mut peer, _) = listener.accept().await.expect("upstream accept");
    let mut greeting = [0; 3];
    peer.read_exact(&mut greeting).await.expect("greeting");
    assert_eq!(greeting, [5, 1, 0]);
    peer
}

async fn advance_past_setup_deadline() {
    // Keep real time running for loopback I/O on either side of this jump.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    tokio::task::yield_now().await;
}

#[tokio::test]
async fn stalled_tcp_setup_releases_the_only_slot_on_api_close_timeout_and_shutdown() {
    let (engine, listener) = stalled_socks_engine().await;
    let server = Arc::clone(&engine).start().await.expect("server");
    let proxy = server.addresses()[0].1;
    let stall = || async {
        let client = socks5_connect(proxy, "127.0.0.1:443".parse().unwrap()).await;
        let peer = accept_greeting(&listener).await;
        assert_eq!(engine.tcp_admission_snapshot().active, 1);
        (client, peer)
    };
    let wait = Duration::from_secs(2);
    let released = |mut client: TcpStream, mut peer: TcpStream| {
        let engine = Arc::clone(&engine);
        async move {
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(engine.tracker().snapshot().connections.is_empty());
            let admission = engine.tcp_admission_snapshot();
            assert_eq!((admission.active, admission.handshake_timeouts), (0, 0));
        }
    };

    let (client, peer) = timeout(wait, stall()).await.expect("first setup");
    let id = engine.tracker().snapshot().connections[0].id;
    assert!(engine.tracker().close(id));
    timeout(wait, released(client, peer))
        .await
        .expect("API close");

    let (client, peer) = timeout(wait, stall()).await.expect("reuse after close");
    advance_past_setup_deadline().await;
    timeout(wait, released(client, peer))
        .await
        .expect("outbound timeout");

    let (client, peer) = timeout(wait, stall()).await.expect("reuse after timeout");
    server.shutdown();
    timeout(wait, released(client, peer))
        .await
        .expect("cancelled handler");
}

#[tokio::test]
async fn api_close_cancels_stalled_udp_setup_before_the_protocol_deadline() {
    timeout(Duration::from_secs(2), async {
        let (engine, listener) = stalled_socks_engine().await;
        let (packets, input) = mpsc::channel(1);
        let (output, mut replies) = mpsc::channel(1);
        let flow = udp_flow("127.0.0.1:443".parse().unwrap());
        let handler = Arc::clone(&engine);
        let task = tokio::spawn(async move { handler.handle_udp(flow, input, output).await });
        let mut peer = accept_greeting(&listener).await;
        assert_eq!(engine.tracker().snapshot().connections.len(), 1);
        engine.tracker().close_all();
        task.await.expect("UDP handler").expect("API close");
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(packets.is_closed());
        assert!(replies.recv().await.is_none());
        assert!(engine.tracker().snapshot().connections.is_empty());
    })
    .await
    .expect("UDP setup must stop promptly");
}

#[tokio::test]
async fn outbound_setup_deadline_leaves_established_tcp_relays_open() {
    let (proxy, server) = start_proxy().await;
    let mut client = timeout(Duration::from_secs(2), async {
        let mut client = socks5_connect(proxy, echo_server().await).await;
        client.write_u8(1).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 1);
        client
    })
    .await
    .expect("establish relay");
    advance_past_setup_deadline().await;
    client.write_u8(2).await.unwrap();
    let echo = timeout(Duration::from_secs(2), client.read_u8())
        .await
        .expect("idle relay");
    assert_eq!(echo.unwrap(), 2);
    server.shutdown();
}

#[tokio::test]
async fn tracks_active_connection_bytes() {
    timeout(Duration::from_secs(10), async {
        let echo = echo_server().await;
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect(proxy, echo).await;
        client.write_all(b"hello").await.expect("client payload");
        let mut payload = [0u8; 5];
        client.read_exact(&mut payload).await.expect("client echo");
        assert_eq!(&payload, b"hello");

        let mut tracked = None;
        for _ in 0..50 {
            let snapshot = engine.tracker().snapshot();
            if let Some(record) = snapshot.connections.first()
                && record.upload() >= 5
                && record.download() >= 5
            {
                tracked = Some(Arc::clone(record));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let record = tracked.expect("tracked connection with counters");
        assert_eq!(record.inbound, "mixed");
        assert_eq!(record.outbound, "DIRECT");
        assert_eq!(record.destination_port, echo.port());

        drop(client);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

async fn socks5_connect_domain(proxy: SocketAddr, domain: &str, port: u16) -> TcpStream {
    let mut client = TcpStream::connect(proxy).await.expect("socks connect");
    client
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut greeting = [0u8; 2];
    client
        .read_exact(&mut greeting)
        .await
        .expect("greeting reply");
    assert_eq!(greeting, [0x05, 0x00]);

    assert!(domain.len() <= 255, "test domain must fit in SOCKS");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).await.expect("socks request");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("socks reply");
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    client
}

async fn http_connect_roundtrip(proxy: SocketAddr, target: SocketAddr) {
    let mut client = TcpStream::connect(proxy).await.expect("http connect");
    let authority = target.to_string();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .await
        .expect("http request");
    let head = read_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 200"), "response: {head:?}");

    client.write_all(b"pong").await.expect("http payload");
    let mut payload = [0u8; 4];
    client.read_exact(&mut payload).await.expect("http echo");
    assert_eq!(&payload, b"pong");
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.expect("read head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

fn free_local_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    listener.local_addr().expect("probe address")
}

fn query_bytes(name: &str, qtype: RecordType, id: u16) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("query name"),
        qtype,
    ));
    message.to_vec().expect("query encode")
}

fn a_response(request: &[u8], address: [u8; 4]) -> Option<Vec<u8>> {
    let request = Message::from_vec(request).ok()?;
    let query = request.queries.first()?.clone();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    response.add_answer(Record::from_rdata(
        query.name().clone(),
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    ));
    response.to_vec().ok()
}

async fn spawn_tcp_dns_upstream(address: [u8; 4], expected: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("dns tcp bind");
    let listen = listener.local_addr().expect("dns tcp address");
    tokio::spawn(async move {
        for _ in 0..expected {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut length = [0u8; 2];
            if stream.read_exact(&mut length).await.is_err() {
                continue;
            }
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            if stream.read_exact(&mut request).await.is_err() {
                continue;
            }
            let Some(response) = a_response(&request, address) else {
                continue;
            };
            let _ = stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await;
            let _ = stream.write_all(&response).await;
        }
    });
    listen
}

async fn spawn_udp_dns_upstream(address: [u8; 4], expected: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("dns udp bind");
    let listen = socket.local_addr().expect("dns udp address");
    tokio::spawn(async move {
        for _ in 0..expected {
            let mut buffer = [0u8; 1500];
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let Some(response) = a_response(&buffer[..length], address) else {
                continue;
            };
            let _ = socket.send_to(&response, peer).await;
        }
    });
    listen
}

async fn query_a_message(server: SocketAddr, name: &str) -> Message {
    let request = query_bytes(name, RecordType::A, 7);
    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("dns client bind");
    client.send_to(&request, server).await.expect("dns send");
    let mut buffer = [0u8; 1500];
    let (length, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("dns response timeout")
        .expect("dns response");
    Message::from_vec(&buffer[..length]).expect("dns response parse")
}

async fn query_a(server: SocketAddr, name: &str) -> IpAddr {
    let message = query_a_message(server, name).await;
    let answer = message.answers.first().expect("dns answer");
    match &answer.data {
        RData::A(address) => IpAddr::V4(address.0),
        other => panic!("expected an A answer, got {other:?}"),
    }
}

async fn socks5_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("socks echo bind");
    let listen = listener.local_addr().expect("socks echo address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socks5_echo_session(stream).await;
            });
        }
    });
    listen
}

async fn socks5_echo_session(mut stream: TcpStream) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    let remaining = match request[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            length[0] as usize + 2
        }
        _ => return Ok(()),
    };
    let mut rest = vec![0u8; remaining];
    stream.read_exact(&mut rest).await?;
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let (mut reader, mut writer) = stream.into_split();
    tokio::io::copy(&mut reader, &mut writer).await?;
    Ok(())
}
