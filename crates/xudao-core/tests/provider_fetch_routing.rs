use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{advance, pause, resume, timeout};
use xudao_config::{Config, load_from_path};
use xudao_core::{Engine, ReloadNotifier, RunningServer};

const PROXY_BODY: &str = "proxies: [{name: downloaded, type: http, server: 127.0.0.1, port: 80}]\n";
const RULE_BODY: &str = "payload: [blocked.example, other.example]\n";

fn load_for_test(path: &Path) -> Config {
    let mut config = load_from_path(path).expect("load seeded config").config;
    config.inbounds[0].listen.set_port(0);
    config
}

async fn start(path: &Path) -> (Arc<Engine>, RunningServer, mpsc::UnboundedReceiver<()>) {
    let config = load_for_test(path);
    let engine = Arc::new(Engine::new(config).expect("build engine"));
    let (notify, events) = mpsc::unbounded_channel();
    pause();
    let server = Arc::clone(&engine)
        .start_with_reload(ReloadNotifier::new(move || {
            notify.send(()).expect("notify")
        }))
        .await
        .expect("start server");
    tokio::task::yield_now().await;
    (engine, server, events)
}

async fn advance_to_refresh() {
    advance(Duration::from_secs(60)).await;
    resume();
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096, "request header size");
        bytes.push(stream.read_u8().await.expect("read request byte"));
    }
    String::from_utf8(bytes).expect("ASCII request")
}

async fn accept_tunnel(peer: &TcpListener, authority: &str) -> (TcpStream, String) {
    let (mut stream, _) = peer.accept().await.expect("accept proxy connection");
    let connect = read_head(&mut stream).await;
    assert!(
        connect.starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n")),
        "{connect}"
    );
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .expect("open tunnel");
    let request = read_head(&mut stream).await;
    (stream, request)
}

#[tokio::test]
async fn scheduled_proxy_and_rule_downloads_follow_selected_outbound_and_reload_together() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let proxy_cache = directory.path().join("proxy.yaml");
    let rule_cache = directory.path().join("rule.yaml");
    fs::write(&proxy_cache, "proxies: []\n").expect("seed proxies");
    fs::write(&rule_cache, "payload: [old.example]\n").expect("seed rules");
    let peer = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let port = peer.local_addr().expect("proxy address").port();
    let proxy_dns = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind proxy DNS");
    let dns_addr = proxy_dns.local_addr().expect("proxy DNS address");
    let unused_dns = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind normal DNS trap");
    let unused_addr = unused_dns.local_addr().expect("normal DNS address");
    fs::write(
        &config,
        format!(
            r#"
mode: direct
mixed-port: 7890
dns:
  enable: false
  nameserver: ["udp://{unused_addr}"]
  proxy-server-nameserver: ["udp://{dns_addr}"]
proxies:
  - {{name: transport, type: http, server: bootstrap.invalid, port: {port}}}
proxy-groups:
  - {{name: download, type: select, proxies: [REJECT, transport]}}
proxy-providers:
  shared:
    type: http
    url: http://proxy-origin.invalid/old?token=secret
    path: proxy.yaml
    proxy: DoWnLoAd
    interval: 60
    header: {{X-Download: [one, two]}}
rule-providers:
  shared:
    type: http
    behavior: domain
    url: http://rule-origin.invalid/rules
    path: rule.yaml
    proxy: transport
    interval: 60
rules: ['RULE-SET,shared,REJECT', 'MATCH,DIRECT']
"#
        ),
    )
    .expect("write config");

    let (engine, mut server, mut events) = start(&config).await;
    assert!(!engine.knows_proxy("downloaded"));
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 1);
    engine
        .select_group("download", "transport")
        .expect("select the configured proxy");
    let dns = tokio::spawn(async move {
        loop {
            let mut buffer = [0; 1500];
            let (size, sender) = proxy_dns
                .recv_from(&mut buffer)
                .await
                .expect("read DNS query");
            let request = Message::from_vec(&buffer[..size]).expect("decode query");
            let query = request.queries.first().expect("question");
            assert_eq!(query.name().to_ascii(), "bootstrap.invalid.");
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A::new(127, 0, 0, 1)),
            ));
            proxy_dns
                .send_to(&response.to_vec().expect("encode answer"), sender)
                .await
                .expect("proxy DNS answer");
        }
    });
    let requests = tokio::spawn(async move {
        let (mut stream, request) = accept_tunnel(&peer, "proxy-origin.invalid:80").await;
        assert!(
            request.starts_with("GET /old?token=secret HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("x-download: one\r\n"), "{request}");
        assert!(request.contains("x-download: two\r\n"), "{request}");
        stream
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("redirect");

        let (mut stream, request) = accept_tunnel(&peer, "proxy-origin.invalid:80").await;
        assert!(request.starts_with("GET /new HTTP/1.1\r\n"), "{request}");
        assert!(
            request.contains("host: proxy-origin.invalid\r\n"),
            "{request}"
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{PROXY_BODY}\r\n0\r\n\r\n",
            PROXY_BODY.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("serve chunked proxies");

        let (mut stream, request) = accept_tunnel(&peer, "rule-origin.invalid:80").await;
        assert!(request.starts_with("GET /rules HTTP/1.1\r\n"), "{request}");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{RULE_BODY}",
            RULE_BODY.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("serve rules");
    });
    advance_to_refresh().await;
    timeout(Duration::from_secs(3), requests)
        .await
        .expect("proxy requests completed")
        .expect("proxy peer");
    assert_eq!(
        timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("reload due"),
        Some(())
    );
    dns.abort();
    assert!(dns.await.expect_err("stop DNS peer").is_cancelled());
    assert!(
        unused_dns.try_recv(&mut [0; 1500]).is_err(),
        "provider origins stay unresolved locally"
    );
    assert!(
        events.try_recv().is_err(),
        "one notification for both providers"
    );
    assert_eq!(
        fs::read_to_string(&proxy_cache).expect("proxy cache"),
        PROXY_BODY
    );
    assert_eq!(
        fs::read_to_string(&rule_cache).expect("rule cache"),
        RULE_BODY
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for cache in [&proxy_cache, &rule_cache] {
            assert_eq!(
                fs::metadata(cache)
                    .expect("cache metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    assert!(!engine.knows_proxy("downloaded"));
    server
        .reload(load_for_test(&config))
        .expect("apply refresh");
    assert!(engine.knows_proxy("downloaded"));
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 2);

    fs::write(&rule_cache, "payload: [\n").expect("write invalid rules");
    assert!(load_from_path(&config).is_err());
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 2);
}

#[tokio::test]
async fn selected_proxy_rejection_cannot_fall_back_to_a_reachable_origin() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let cache = directory.path().join("rule.yaml");
    let cached = "payload: [old.example]\n";
    fs::write(&cache, cached).expect("seed rules");
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let origin = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin trap");
    let address = origin.local_addr().expect("origin address");
    let port = proxy.local_addr().expect("proxy address").port();
    fs::write(
        &config,
        format!(
            r#"
mixed-port: 7890
proxies:
  - {{name: transport, type: http, server: 127.0.0.1, port: {port}}}
rule-providers:
  blocked:
    type: http
    behavior: domain
    url: http://{address}/rules
    path: rule.yaml
    proxy: transport
    interval: 60
rules: ['RULE-SET,blocked,REJECT', 'MATCH,DIRECT']
"#
        ),
    )
    .expect("write config");
    let (_engine, _server, mut events) = start(&config).await;
    advance_to_refresh().await;
    let (mut stream, _) = timeout(Duration::from_secs(3), proxy.accept())
        .await
        .expect("selected proxy contacted")
        .expect("accept proxy");
    assert!(
        read_head(&mut stream)
            .await
            .starts_with(&format!("CONNECT {address} HTTP/1.1\r\n"))
    );
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        .await
        .expect("reject tunnel");
    drop(stream);

    tokio::select! {
        _ = origin.accept() => panic!("provider dialed the origin directly"),
        _ = events.recv() => panic!("rejected provider triggered a reload"),
        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    assert_eq!(fs::read_to_string(cache).expect("cache retained"), cached);
}

async fn serve_body(mut stream: TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .expect("send body");
}

#[tokio::test]
async fn missing_literal_direct_caches_are_validated_together_before_publication() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let proxy_cache = directory.path().join("proxy.yaml");
    let rule_cache = directory.path().join("rule.txt");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let address = origin.local_addr().expect("origin address");
    fs::write(&config, format!(r#"
mixed-port: 7890
proxy-providers:
  proxies: {{type: http, url: 'http://{address}/proxies', path: proxy.yaml, proxy: DIRECT}}
rule-providers:
  rules: {{type: http, url: 'http://{address}/rules', path: rule.txt, proxy: direct, behavior: ipcidr, format: text}}
proxy-groups:
  - {{name: exit, type: select, use: [proxies]}}
rules: ['RULE-SET,rules,exit', 'MATCH,DIRECT']
"#)).expect("write config");
    let peer = tokio::spawn(async move {
        for rules in ["<html>login required</html>", "198.51.100.0/24\n"] {
            let (mut stream, _) = origin.accept().await.expect("accept proxy provider GET");
            assert!(
                read_head(&mut stream)
                    .await
                    .starts_with("GET /proxies HTTP/1.1\r\n")
            );
            serve_body(stream, PROXY_BODY).await;
            let (mut stream, _) = origin.accept().await.expect("accept rule provider GET");
            assert!(
                read_head(&mut stream)
                    .await
                    .starts_with("GET /rules HTTP/1.1\r\n")
            );
            serve_body(stream, rules).await;
        }
    });
    let prepare = || xudao_core::prepare_config(config.clone(), directory.path().to_path_buf());
    let error = match prepare().await {
        Ok(_) => panic!("invalid rule provider accepted"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("is not a CIDR"), "{error}");
    assert!(!proxy_cache.exists());
    assert!(!rule_cache.exists());

    let prepared = prepare().await.expect("prepare valid downloads");
    assert!(!proxy_cache.exists());
    assert!(!rule_cache.exists());
    let engine = Engine::new(prepared.loaded.config.clone()).expect("runtime validation");
    assert!(engine.knows_proxy("downloaded"));
    prepared.publish().expect("publish validated seeds");
    peer.await.expect("origin task");
    assert_eq!(
        fs::read_to_string(&proxy_cache).expect("proxy cache"),
        PROXY_BODY
    );
    assert_eq!(
        fs::read_to_string(&rule_cache).expect("rule cache"),
        "198.51.100.0/24\n"
    );
    Engine::new(
        prepare()
            .await
            .expect("offline restart")
            .publish()
            .expect("use seeds")
            .config,
    )
    .expect("restart engine");
}

#[tokio::test]
async fn invalid_downloads_keep_both_caches_and_the_running_snapshot_across_retries() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let proxy_cache = directory.path().join("proxy.yaml");
    let rule_cache = directory.path().join("rule.yaml");
    fs::write(&proxy_cache, PROXY_BODY).expect("seed proxies");
    let initial_rules = "payload: [198.51.100.0/24]\n";
    fs::write(&rule_cache, initial_rules).expect("seed rules");
    let peer = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let port = peer.local_addr().expect("proxy address").port();
    fs::write(&config, format!(r#"
mixed-port: 7890
proxies:
  - {{name: transport, type: http, server: 127.0.0.1, port: {port}}}
proxy-providers:
  remote: {{type: http, url: 'http://proxy.invalid/proxies', path: proxy.yaml, proxy: transport, interval: 60}}
rule-providers:
  remote: {{type: http, behavior: ipcidr, url: 'http://rule.invalid/rules', path: rule.yaml, proxy: transport, interval: 60}}
proxy-groups:
  - {{name: exit, type: select, use: [remote]}}
rules: ['RULE-SET,remote,exit', 'MATCH,DIRECT']
"#)).expect("write config");
    let (engine, server, mut events) = start(&config).await;
    let (sent, mut received) = mpsc::unbounded_channel();
    let responses = tokio::spawn(async move {
        for (proxy, rule) in [
            ("<html>login required</html>", "<html>login required</html>"),
            ("proxies: [\n", "payload: [\n"),
            (
                "proxies: [{name: invalid, type: http, server: 127.0.0.1, port: 0}]\n",
                "payload: [wrong-entry]\n",
            ),
            ("proxies: []\n", "payload: [not-a-cidr]\n"),
            ("proxies: []\n", "payload: [not-a-cidr]\n"),
        ] {
            let (stream, _) = accept_tunnel(&peer, "proxy.invalid:80").await;
            serve_body(stream, proxy).await;
            let (stream, _) = accept_tunnel(&peer, "rule.invalid:80").await;
            serve_body(stream, rule).await;
            sent.send(()).expect("report round");
        }
    });
    for attempt in 0..5 {
        if attempt != 0 {
            pause();
        }
        advance_to_refresh().await;
        assert_eq!(
            timeout(Duration::from_secs(3), received.recv())
                .await
                .expect("round sent"),
            Some(())
        );
        assert!(
            timeout(Duration::from_millis(40), events.recv())
                .await
                .is_err(),
            "invalid round triggered reload"
        );
        assert_eq!(
            fs::read_to_string(&proxy_cache).expect("proxy cache"),
            PROXY_BODY
        );
        assert_eq!(
            fs::read_to_string(&rule_cache).expect("rule cache"),
            initial_rules
        );
        assert_eq!(engine.group_now("exit").as_deref(), Some("downloaded"));
    }
    responses.await.expect("proxy task");
    server.shutdown();
    let restart =
        Engine::new(load_for_test(&config)).expect("offline restart from original caches");
    assert!(restart.knows_proxy("downloaded"));
    assert_eq!(restart.config().rule_providers["remote"].rule_count, 1);
}

#[tokio::test]
async fn reloading_during_a_partial_download_keeps_the_previous_cache() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let cache = directory.path().join("proxy.yaml");
    fs::write(&cache, "proxies: []\n").expect("seed proxies");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let address = origin.local_addr().expect("origin address");
    fs::write(&config, format!(r#"
mixed-port: 7890
proxy-providers:
  remote: {{type: http, url: 'http://{address}/proxies', path: proxy.yaml, proxy: DIRECT, interval: 60}}
rules: ['MATCH,DIRECT']
"#)).expect("write config");
    let (engine, mut server, mut events) = start(&config).await;
    advance_to_refresh().await;
    let (mut stream, _) = timeout(Duration::from_secs(3), origin.accept())
        .await
        .expect("refresh request")
        .expect("connect");
    read_head(&mut stream).await;
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nproxies:",
                PROXY_BODY.len()
            )
            .as_bytes(),
        )
        .await
        .expect("send partial body");
    let mut prepared = xudao_core::prepare_config(config.clone(), directory.path().to_path_buf())
        .await
        .expect("prepare reload from last good cache");
    prepared.loaded.config.inbounds[0].listen.set_port(0);
    server
        .reload_prepared(prepared)
        .expect("retire old schedule");
    let mut buf = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("old fetch closed")
            .expect("read EOF"),
        0
    );
    assert!(events.try_recv().is_err());
    assert_eq!(
        fs::read_to_string(cache).expect("old cache"),
        "proxies: []\n"
    );
    assert!(!engine.knows_proxy("downloaded"));
}
