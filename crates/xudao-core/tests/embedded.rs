#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xudao_config::{
    Config, DnsMode, DnsServerSpec, GroupKind, Mode, ProxyGroup, ProxyProviderKind,
    RuleProviderCache,
};
use xudao_core::{CoreError, Engine, ProviderSource};
use xudao_proxy::{ConnectionMeta, ProxyError, Target, TargetHost, TrafficHandler, UdpFlow};
use xudao_rules::Rule;

const DEADLINE: Duration = Duration::from_secs(5);
const EPHEMERAL: &str = "127.0.0.1:0";

#[tokio::test]
async fn embedded_profile_switch_resets_live_choices_only_on_success() {
    let mut config = Config::default();
    let mut group = ProxyGroup::new(
        "manual",
        GroupKind::Select,
        vec!["DIRECT".into(), "REJECT".into()],
    );
    group.default_selected = Some("REJECT".into());
    config.groups.insert("manual".into(), group);
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start_embedded().await.expect("start");
    engine.set_mode(Mode::Direct).expect("override mode");
    engine.select_group("GLOBAL", "DIRECT").expect("select");
    engine.select_group("manual", "DIRECT").expect("select");

    let mut incompatible = config.clone();
    incompatible.dns.enable = true;
    assert!(matches!(
        server.reload_embedded_profile(incompatible, false),
        Err(CoreError::RestartRequired("DNS listener"))
    ));
    assert_eq!(engine.mode(), Mode::Direct);
    assert_eq!(engine.group_fixed("GLOBAL").as_deref(), Some("DIRECT"));
    assert_eq!(engine.group_fixed("manual").as_deref(), Some("DIRECT"));

    config.mode = Mode::Global;
    server
        .reload_embedded_profile(config, false)
        .expect("switch profile");
    assert_eq!(engine.mode(), Mode::Global);
    assert_eq!(engine.group_fixed("GLOBAL"), None);
    assert_eq!(engine.group_fixed("manual"), None);
    assert_eq!(engine.group_now("GLOBAL").as_deref(), Some("manual"));
    assert_eq!(engine.group_now("manual").as_deref(), Some("REJECT"));
}

#[tokio::test]
async fn embedded_profile_refresh_preserves_only_live_overrides() {
    let mut config = Config::default();
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start_embedded().await.expect("start");
    engine.set_mode(Mode::Global).expect("override mode");
    engine.select_group("GLOBAL", "REJECT").expect("select");

    config.mode = Mode::Direct;
    server
        .reload_embedded_profile(config.clone(), true)
        .expect("refresh profile");
    assert_eq!(engine.mode(), Mode::Global);
    assert_eq!(engine.config().mode, Mode::Direct);
    assert_eq!(engine.group_fixed("GLOBAL").as_deref(), Some("REJECT"));

    engine.set_mode(Mode::Direct).expect("restore default");
    config.mode = Mode::Rule;
    server
        .reload_embedded_profile(config.clone(), true)
        .expect("refresh without override");
    assert_eq!(engine.mode(), Mode::Rule);

    engine.set_mode(Mode::Global).expect("override mode");
    server.reload(config).expect("standard reload");
    assert_eq!(engine.mode(), Mode::Rule);
    assert_eq!(engine.group_fixed("GLOBAL").as_deref(), Some("REJECT"));
}

#[tokio::test]
async fn embedded_handler_pins_flows_across_reload_without_inbounds() {
    timeout(DEADLINE, async {
        let config = Config {
            mode: Mode::Direct,
            ..Config::default()
        };
        let engine = Arc::new(Engine::new(config).expect("engine"));
        assert!(matches!(
            Arc::clone(&engine).start().await,
            Err(CoreError::NoInbounds)
        ));
        let mut server = Arc::clone(&engine)
            .start_embedded()
            .await
            .expect("embedded start");
        assert!(server.addresses().is_empty());
        assert!(!server.monitors_fast_path());
        assert!(Arc::ptr_eq(&engine, &server.engine()));
        assert!(matches!(
            Arc::clone(&engine).start_embedded().await,
            Err(CoreError::AlreadyRunning)
        ));

        let echo = UdpSocket::bind(EPHEMERAL).await.expect("echo socket");
        let remote = echo.local_addr().expect("echo address");
        let client = "10.0.0.2:12345".parse().expect("client address");
        let flow = UdpFlow {
            target: Target::new(TargetHost::Ip(remote.ip()), remote.port()).expect("target"),
            client,
            meta: ConnectionMeta {
                inbound: "embedded".into(),
                inbound_port: 0,
                source: client,
                client_remote: None,
                process: None,
            },
        };
        let (packets, input) = mpsc::channel(1);
        let (output, mut replies) = mpsc::channel(1);
        let handler: Arc<dyn TrafficHandler> = server.engine();
        let old_flow = flow.clone();
        let relay = tokio::spawn(async move { handler.handle_udp(old_flow, input, output).await });
        echo_packet(&echo, &packets, &mut replies, b"before reload").await;

        server
            .reload(Config {
                rules: vec![Rule::Match {
                    target: "REJECT".into(),
                }],
                ..Config::default()
            })
            .expect("reload");
        let (_packets, input) = mpsc::channel(1);
        let (output, _replies) = mpsc::channel(1);
        assert!(matches!(
            server.engine().handle_udp(flow, input, output).await,
            Err(ProxyError::Rejected)
        ));
        echo_packet(&echo, &packets, &mut replies, b"after reload").await;
        drop(packets);
        relay.await.expect("relay task").expect("closed flow");
        server.shutdown();
        Arc::clone(&engine)
            .start_embedded()
            .await
            .expect("restart same engine")
            .shutdown();
    })
    .await
    .expect("embedded traffic deadline");
}

async fn echo_packet(
    echo: &UdpSocket,
    packets: &mpsc::Sender<Vec<u8>>,
    replies: &mut mpsc::Receiver<Vec<u8>>,
    payload: &[u8],
) {
    packets.send(payload.to_vec()).await.expect("send payload");
    let mut buffer = [0; 64];
    let (length, peer) = echo.recv_from(&mut buffer).await.expect("echo input");
    assert_eq!(&buffer[..length], payload);
    echo.send_to(payload, peer).await.expect("echo reply");
    assert_eq!(replies.recv().await.as_deref(), Some(payload));
}

fn dns_query() -> Vec<u8> {
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii("embedded.example.").expect("name"),
        RecordType::A,
    ));
    query.to_vec().expect("encode DNS query")
}

fn dns_answer(response: &[u8]) -> IpAddr {
    let message = Message::from_vec(response).expect("decode DNS reply");
    assert_eq!(message.metadata.id, 7);
    match &message.answers[0].data {
        RData::A(address) => address.0.into(),
        other => panic!("expected an A answer, got {other:?}"),
    }
}

async fn send_udp_query(client: &UdpSocket, dns: SocketAddr) {
    client
        .send_to(&dns_query(), dns)
        .await
        .expect("send DNS query");
}

#[tokio::test]
async fn embedded_dns_shares_one_loopback_port_and_rolls_back_invalid_reload() {
    timeout(DEADLINE, async {
        let mut config = Config::default();
        config.dns.enable = true;
        config.dns.use_system_hosts = false;
        let name = "embedded.example";
        let before = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let after = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        config.dns.hosts.insert(name.into(), vec![before]);
        let mut server = Arc::new(Engine::new(config.clone()).expect("engine"))
            .start_embedded()
            .await
            .expect("start DNS");
        let [(listener, dns)] = server.addresses() else {
            panic!("expected only DNS")
        };
        assert_eq!(listener, "dns");
        let dns = *dns;
        assert_eq!(dns.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(dns.port(), 0);

        let client = UdpSocket::bind(EPHEMERAL).await.expect("DNS client");
        let mut response = [0; 512];
        send_udp_query(&client, dns).await;
        let (length, peer) = client.recv_from(&mut response).await.expect("DNS reply");
        assert_eq!(peer, dns);
        assert_eq!(dns_answer(&response[..length]), before);

        config.dns.listen = Some(EPHEMERAL.parse().expect("normalized DNS address"));
        config.dns.hosts.insert(name.into(), vec![after]);
        server.reload(config.clone()).expect("reload DNS data");
        let snapshot = server.engine().config();
        let mut invalid = config.clone();
        invalid.dns.nameservers = vec![DnsServerSpec::parse("")];
        assert!(matches!(server.reload(invalid), Err(CoreError::Dns { .. })));
        let mut rebind = config.clone();
        rebind.dns.listen = Some("127.0.0.1:1053".parse().expect("fixed DNS address"));
        assert!(matches!(
            server.reload(rebind),
            Err(CoreError::RestartRequired("DNS listener"))
        ));
        config.dns.enable = false;
        assert!(matches!(
            server.reload(config),
            Err(CoreError::RestartRequired("DNS listener"))
        ));
        assert!(Arc::ptr_eq(&snapshot, &server.engine().config()));
        assert_eq!(server.addresses()[0].1, dns);

        let mut tcp = TcpStream::connect(dns).await.expect("DNS TCP connection");
        let request = dns_query();
        tcp.write_u16(request.len() as u16)
            .await
            .expect("DNS frame length");
        tcp.write_all(&request).await.expect("DNS TCP query");
        let length = usize::from(tcp.read_u16().await.expect("DNS reply length"));
        let mut response = vec![0; length];
        tcp.read_exact(&mut response).await.expect("DNS TCP reply");
        assert_eq!(dns_answer(&response), after);
    })
    .await
    .expect("embedded DNS deadline");
}

#[tokio::test]
async fn embedded_reload_hands_off_cached_fake_ips_only_on_success() {
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.mode = DnsMode::FakeIp;
    config.dns.use_system_hosts = false;
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start_embedded().await.expect("start");
    let old = engine.enabled_dns_resolver().expect("old resolver");
    let cached = old.fake_ip_for("cached.test").expect("cached answer");

    let mut invalid = config.clone();
    invalid.dns.enable = false;
    assert!(matches!(
        server.reload(invalid),
        Err(CoreError::RestartRequired("DNS listener"))
    ));
    let filtered = old.fake_ip_for("filtered.test").expect("still allocating");

    config.dns.fake_ip_filter.push("filtered.test".into());
    server.reload(config).expect("reload");
    let live = engine.enabled_dns_resolver().expect("new resolver");
    assert_eq!(live.domain_for_ip(cached).as_deref(), Some("cached.test"));
    assert_eq!(live.domain_for_ip(filtered), None);
    assert_eq!(live.fake_ip_for("cached.test"), Some(cached));
    assert_eq!(old.fake_ip_for("late.test"), None);
}

#[tokio::test]
async fn embedded_shutdown_cancels_dns_and_health_work() {
    timeout(DEADLINE, async {
        let upstream = TcpListener::bind(EPHEMERAL).await.expect("DNS upstream");
        let health = TcpListener::bind(EPHEMERAL).await.expect("health upstream");
        let mut config = Config::default();
        config.dns.enable = true;
        config.dns.nameservers = vec![DnsServerSpec::parse(&format!(
            "tcp://{}",
            upstream.local_addr().expect("DNS upstream address")
        ))];
        let mut group = ProxyGroup::new("health", GroupKind::UrlTest, vec!["DIRECT".into()]);
        group.url = Some(format!(
            "http://{}/health",
            health.local_addr().expect("health upstream address")
        ));
        group.timeout_ms = Some(60_000);
        config.groups.insert("health".into(), group);
        let server = Arc::new(Engine::new(config).expect("engine"))
            .start_embedded()
            .await
            .expect("start");
        let dns = server.addresses()[0].1;
        let client = UdpSocket::bind(EPHEMERAL).await.expect("DNS client");
        send_udp_query(&client, dns).await;

        let (mut query, _) = upstream.accept().await.expect("upstream DNS connection");
        let length = usize::from(query.read_u16().await.expect("upstream DNS length"));
        let mut request = vec![0; length];
        query
            .read_exact(&mut request)
            .await
            .expect("upstream DNS query");
        let (mut probe, _) = health.accept().await.expect("scheduled health probe");
        assert_eq!(probe.read_u8().await.expect("health request"), b'G');

        let engine = server.engine();
        server.shutdown();
        assert_eq!(
            query.read(&mut [0; 1]).await.expect("DNS upstream closed"),
            0
        );
        probe
            .read_to_end(&mut Vec::new())
            .await
            .expect("probe canceled");
        assert_eq!(
            engine
                .refresh_provider(ProviderSource::Rule, "unused")
                .await
                .expect_err("worker stopped")
                .code(),
            "provider-refresh-unavailable"
        );
    })
    .await
    .expect("embedded shutdown deadline");
}

#[tokio::test]
async fn embedded_refreshes_local_providers_and_rejects_remote_reload() {
    timeout(DEADLINE, async {
        let directory = tempfile::tempdir().expect("config directory");
        let path = directory.path().join("config.yaml");
        let rules = directory.path().join("local.txt");
        fs::write(
            &path,
            r#"
mixed-port: 7890
rule-providers:
  local: {type: file, path: local.txt, behavior: domain, format: text}
rules: ['RULE-SET,local,REJECT', 'MATCH,DIRECT']
"#,
        )
        .expect("write config");
        fs::write(&rules, "first.example\n").expect("seed rules");
        let mut config = xudao_config::load_from_path(&path)
            .expect("load config")
            .config;
        config.inbounds.clear();
        config.dns.enable = true;
        config.dns.listen = Some(EPHEMERAL.parse().expect("normalized DNS address"));
        let mut server = Arc::new(Engine::new(config.clone()).expect("engine"))
            .start_embedded()
            .await
            .expect("start");
        let engine = server.engine();
        let dns = server.addresses()[0].1;

        engine.set_mode(Mode::Global).expect("override mode");
        fs::write(rules, "first.example\nsecond.example\n").expect("update rules");
        engine
            .refresh_provider(ProviderSource::Rule, "local")
            .await
            .expect("refresh changed file");
        assert_eq!(engine.config().rule_providers["local"].rule_count, 2);
        assert!(engine.config().inbounds.is_empty());
        assert_eq!(engine.config().dns.listen, config.dns.listen);
        assert_eq!(server.addresses()[0].1, dns);

        let snapshot = engine.config();
        assert!(matches!(
            server.reload_embedded_profile(config.clone(), false),
            Err(CoreError::Config(_))
        ));
        assert!(Arc::ptr_eq(&snapshot, &engine.config()));

        config.rule_provider_caches.insert(
            "remote".into(),
            RuleProviderCache {
                kind: ProxyProviderKind::Http,
                url: Some("http://127.0.0.1:9/unavailable".into()),
                path: directory.path().join("remote.txt"),
                interval_secs: Some(60),
                headers: Default::default(),
                proxy: None,
            },
        );
        assert!(matches!(
            server.reload(config),
            Err(CoreError::Unsupported(_))
        ));
        assert!(Arc::ptr_eq(&snapshot, &engine.config()));

        let mut refreshed = xudao_config::load_from_path(&path)
            .expect("reload config")
            .config;
        refreshed.inbounds.clear();
        refreshed.dns = snapshot.dns.clone();
        server
            .reload_embedded_profile(refreshed, true)
            .expect("refresh after provider update");
        assert_eq!(engine.mode(), Mode::Global);
    })
    .await
    .expect("provider deadline");
}

#[tokio::test]
async fn embedded_accepts_pure_inline_providers() {
    timeout(DEADLINE, async {
        let directory = tempfile::tempdir().expect("config directory");
        let path = directory.path().join("config.yaml");
        fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  inline: {type: inline, payload: [{name: node, type: socks5, server: 127.0.0.1, port: 1}]}
rule-providers:
  inline: {type: inline, behavior: domain, payload: ['+.example.com']}
rules: ['RULE-SET,inline,REJECT', 'MATCH,DIRECT']
"#,
        )
        .expect("write config");
        let mut config = xudao_config::load_from_path(&path)
            .expect("load config")
            .config;
        config.inbounds.clear();
        config.dns.enable = true;
        config.dns.listen = Some(EPHEMERAL.parse().expect("normalized DNS address"));
        let mut server = Arc::new(Engine::new(config).expect("engine"))
            .start_embedded()
            .await
            .expect("start");
        let engine = server.engine();
        assert_eq!(
            engine.config().proxy_providers["inline"].kind,
            ProxyProviderKind::Inline
        );
        engine
            .refresh_provider(ProviderSource::Proxy, "INLINE")
            .await
            .expect("inline proxy no-op");
        engine
            .refresh_provider(ProviderSource::Rule, "inline")
            .await
            .expect("inline rule no-op");

        // A URL-backed inline provider still fails closed as remote.
        let mut remote = (*engine.config()).clone();
        remote
            .proxy_providers
            .get_mut("inline")
            .expect("inline provider")
            .url = Some("https://example.invalid/list".into());
        assert!(matches!(
            server.reload(remote),
            Err(CoreError::Unsupported(_))
        ));
        server.shutdown();
    })
    .await
    .expect("inline provider deadline");
}

#[tokio::test]
async fn embedded_rejects_linux_and_public_listen_settings() {
    let mut config = Config::default();
    config.ebpf.interfaces.push("lan0".to_string());
    let engine = Arc::new(Engine::new(config).expect("engine"));
    assert!(matches!(
        engine.start_embedded().await,
        Err(CoreError::Unsupported(_))
    ));

    let mut config = Config {
        routing_mark: Some(1),
        ..Config::default()
    };
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    assert!(matches!(
        engine.start_embedded().await,
        Err(CoreError::Unsupported(_))
    ));

    config.routing_mark = None;
    config.dns.enable = true;
    config.dns.listen = Some("0.0.0.0:0".parse().expect("public DNS address"));
    let engine = Arc::new(Engine::new(config).expect("engine"));
    assert!(matches!(
        engine.start_embedded().await,
        Err(CoreError::Unsupported(_))
    ));
}
