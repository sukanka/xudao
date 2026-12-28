use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use xudao_config::{
    Config, DnsConfig, DnsServerSpec, GroupKind, Inbound, InboundProtocols,
    Outbound as ConfigOutbound, ProxyGroup,
};
use xudao_core::Engine;
use xudao_rules::Rule;

fn test_config() -> Config {
    let mut config = Config::default();
    config.inbounds.push(Inbound {
        name: "mixed".to_string(),
        listen: "127.0.0.1:0".parse().expect("listen address"),
        protocols: InboundProtocols::MIXED,
        transparent: false,
        block_quic: false,
    });
    config
        .outbounds
        .insert("alt".to_string(), ConfigOutbound::Direct);
    config.rules.push(Rule::Match {
        target: "DIRECT".to_string(),
    });
    config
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

async fn roundtrip(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.expect("payload");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(echoed, payload);
}

fn mixed_address(server: &xudao_core::RunningServer) -> SocketAddr {
    server
        .addresses()
        .iter()
        .find(|(name, _)| name == "mixed")
        .map(|(_, address)| *address)
        .expect("mixed address")
}

/// Serve one HTTP provider response, then close the connection.
fn serve_provider_once(body: &'static str) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("provider bind");
    let address = listener.local_addr().expect("provider address");
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("provider accept");
        let mut request = [0u8; 2048];
        let _ = stream.read(&mut request);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    (format!("http://{address}/rules.txt"), handle)
}

#[tokio::test]
async fn rule_provider_update_routes_new_flows_and_keeps_live_connection() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let directory = tempfile::tempdir().expect("temp dir");
        let (url, provider_server) = serve_provider_once("127.0.0.1/32\n");
        std::fs::write(directory.path().join("rules.txt"), "198.51.100.0/24\n")
            .expect("initial cache");
        let config_path = directory.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"version = 1

[inbounds.mixed]
listen = "127.0.0.1:0"

[outbounds.alt]
type = "direct"

[rule-providers.switch]
type = "http"
behavior = "ipcidr"
format = "text"
url = "{url}"
path = "rules.txt"
interval = 3600

[[rules]]
type = "rule-set"
provider = "switch"
target = "alt"

[[rules]]
type = "match"
target = "DIRECT"
"#
            ),
        )
        .expect("config file");

        let loaded = xudao_config::load_from_path_with_base(&config_path, directory.path())
            .expect("load config");
        let engine = Arc::new(Engine::new(loaded.config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = mixed_address(&server);

        let mut live = socks5_connect(proxy, echo).await;
        roundtrip(&mut live, b"before").await;

        engine
            .refresh_provider(xudao_core::ProviderSource::Rule, "switch")
            .await
            .expect("apply HTTP rule provider");
        provider_server.join().expect("provider server");

        roundtrip(&mut live, b"after").await;

        // A new connection is routed by the refreshed rule set to `alt`.
        let mut fresh = socks5_connect(proxy, echo).await;
        roundtrip(&mut fresh, b"new").await;
        let record = engine
            .tracker()
            .snapshot()
            .connections
            .iter()
            .find(|record| record.outbound == "alt" && record.destination_port == echo.port())
            .cloned()
            .expect("new connection tracked through the alt outbound");
        assert_eq!(record.outbound, "alt");

        drop(fresh);
        drop(live);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn reload_keeps_live_connection_and_applies_new_rules() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let proxy = mixed_address(&server);

        let mut live = socks5_connect(proxy, echo).await;
        roundtrip(&mut live, b"before").await;

        let mut next = test_config();
        next.rules = vec![Rule::Match {
            target: "alt".to_string(),
        }];
        server.reload(next).expect("reload");

        assert_eq!(engine.rules()[0].target(), "alt");

        // The connection that started before the reload keeps its original
        // snapshot and keeps relaying.
        roundtrip(&mut live, b"after").await;

        // A new connection uses the new snapshot and the new outbound.
        let mut fresh = socks5_connect(proxy, echo).await;
        roundtrip(&mut fresh, b"new").await;
        let record = engine
            .tracker()
            .snapshot()
            .connections
            .iter()
            .find(|record| record.outbound == "alt" && record.destination_port == echo.port())
            .cloned()
            .expect("new connection tracked through the alt outbound");
        assert_eq!(record.outbound, "alt");

        drop(fresh);
        drop(live);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn invalid_reload_keeps_the_old_snapshot() {
    timeout(Duration::from_secs(20), async {
        let echo = echo_server().await;
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let proxy = mixed_address(&server);

        let mut invalid = test_config();
        let mut group = ProxyGroup::new("bad", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
        group.url = Some("not a url".to_string());
        invalid.groups.insert("bad".to_string(), group);
        let error = server
            .reload(invalid)
            .expect_err("invalid reload must fail");
        assert!(
            error.to_string().contains("health check URL"),
            "unexpected error: {error}"
        );
        assert_eq!(engine.rules()[0].target(), "DIRECT");

        // The old snapshot still serves and still routes through DIRECT.
        let mut client = socks5_connect(proxy, echo).await;
        roundtrip(&mut client, b"still-old").await;
        drop(client);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn topology_changes_require_a_restart() {
    timeout(Duration::from_secs(20), async {
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let proxy = mixed_address(&server);

        let mut moved_listener = test_config();
        moved_listener.inbounds[0].listen = free_local_addr();
        let error = server
            .reload(moved_listener)
            .expect_err("moving a listener must be rejected");
        assert!(
            error.to_string().contains("process restart"),
            "unexpected error: {error}"
        );

        let mut transparent = test_config();
        transparent.inbounds.push(Inbound {
            name: "tproxy".to_string(),
            listen: "127.0.0.1:0".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: true,
            block_quic: false,
        });
        let error = server
            .reload(transparent)
            .expect_err("adding a transparent inbound must be rejected");
        assert!(
            error.to_string().contains("process restart"),
            "unexpected error: {error}"
        );

        let mut dns = test_config();
        dns.dns.enable = true;
        dns.dns.listen = Some(free_local_addr());
        let error = server
            .reload(dns)
            .expect_err("enabling the DNS listener must be rejected");
        assert!(
            error.to_string().contains("process restart"),
            "unexpected error: {error}"
        );

        let ebpf_changes: [fn(&mut Config); 6] = [
            |config| config.ebpf.enable = !config.ebpf.enable,
            |config| config.ebpf.interfaces.push("lan0".to_string()),
            |config| config.ebpf.tcp_socket = true,
            |config| config.ebpf.udp_socket = true,
            |config| config.ebpf.require = true,
            |config| config.ebpf.max_rules = config.ebpf.max_rules.saturating_sub(1),
        ];
        for change in ebpf_changes {
            let mut next = test_config();
            change(&mut next);
            let error = server
                .reload(next)
                .expect_err("eBPF topology changes must be rejected");
            assert!(
                error.to_string().contains("eBPF topology"),
                "unexpected error: {error}"
            );
        }

        let mut policy = test_config();
        policy
            .set_inbound_access(
                "mixed",
                &["127.0.0.1/32"],
                &[],
                &[],
                &[("user", "pass")],
                true,
            )
            .expect("policy");
        let error = server
            .reload(policy)
            .expect_err("changing live access policy must await reauth");
        assert!(
            error.to_string().contains("inbound access policy"),
            "unexpected error: {error}"
        );

        // None of the rejected reloads changed the live listener.
        assert_eq!(mixed_address(&server), proxy);
        let mut client = TcpStream::connect(proxy).await.expect("old listener");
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
        drop(client);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn reload_replaces_dns_resolver_without_rebinding() {
    timeout(Duration::from_secs(20), async {
        let (first_upstream, first_task) = spawn_udp_dns_upstream([192, 0, 2, 10]).await;
        let (second_upstream, second_task) = spawn_udp_dns_upstream([192, 0, 2, 20]).await;
        let dns_listen = SocketAddr::from(([127, 0, 0, 1], 0));

        let mut config = test_config();
        config.dns = DnsConfig {
            enable: true,
            listen: Some(dns_listen),
            nameservers: vec![DnsServerSpec::parse(&format!("udp://{first_upstream}"))],
            use_hosts: false,
            use_system_hosts: false,
            ..DnsConfig::default()
        };

        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let dns = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .map(|(_, address)| *address)
            .expect("dns address");
        assert_ne!(dns.port(), 0);

        let answer = query_a(dns, "first.example.").await;
        assert_eq!(answer, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));

        let mut next = config;
        next.dns.nameservers = vec![DnsServerSpec::parse(&format!("udp://{second_upstream}"))];
        server.reload(next).expect("reload DNS resolver");

        let dns_after = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .map(|(_, address)| *address)
            .expect("dns address");
        assert_eq!(dns_after, dns, "DNS socket must stay bound");

        let answer = query_a(dns, "second.example.").await;
        assert_eq!(answer, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)));

        drop(server);
        first_task.await.expect("first upstream");
        second_task.await.expect("second upstream");
    })
    .await
    .expect("test timed out");
}

fn free_local_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    listener.local_addr().expect("probe address")
}

async fn health_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("health bind");
    let address = listener.local_addr().expect("health address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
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
async fn reload_starts_health_loops_for_new_groups() {
    timeout(Duration::from_secs(20), async {
        let health = health_server().await;
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");

        let mut next = test_config();
        let mut group = ProxyGroup::new("auto", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
        group.url = Some(format!("http://{health}/generate_204"));
        group.interval_secs = Some(1);
        next.groups.insert("auto".to_string(), group);
        server.reload(next).expect("reload health group");

        let mut checked = false;
        for _ in 0..50 {
            if engine
                .health_entry("DIRECT")
                .and_then(|entry| entry.delay)
                .is_some()
            {
                checked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(checked, "new group health loop did not run after reload");
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

fn query_bytes(name: &str, id: u16) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("query name"),
        RecordType::A,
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

async fn spawn_udp_dns_upstream(address: [u8; 4]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("dns udp bind");
    let listen = socket.local_addr().expect("dns udp address");
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
            return;
        };
        if let Some(response) = a_response(&buffer[..length], address) {
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (listen, task)
}

async fn query_a(server: SocketAddr, name: &str) -> IpAddr {
    let request = query_bytes(name, 7);
    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("dns client bind");
    client.send_to(&request, server).await.expect("dns send");
    let mut buffer = [0u8; 1500];
    let (length, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("dns response timeout")
        .expect("dns response");
    let message = Message::from_vec(&buffer[..length]).expect("dns response parse");
    let answer = message.answers.first().expect("dns answer");
    match &answer.data {
        RData::A(address) => IpAddr::V4(address.0),
        other => panic!("expected an A answer, got {other:?}"),
    }
}

#[tokio::test]
async fn unchanged_inbound_access_policy_reloads() {
    timeout(Duration::from_secs(20), async {
        let mut config = test_config();
        config
            .set_inbound_access(
                "mixed",
                &["127.0.0.1/32"],
                &[],
                &[],
                &[("user", "pass")],
                true,
            )
            .expect("policy");
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut server = Arc::clone(&engine).start().await.expect("server");
        server
            .reload(config)
            .expect("an unchanged access policy must reload");
    })
    .await
    .expect("test timed out");
}
