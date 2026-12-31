use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{advance, pause, resume, timeout};
use xudao_config::{Config, load_from_path};
use xudao_core::{Engine, ProviderSource, RunningServer};

const PROXY_BODY: &str = "proxies: [{name: downloaded, type: http, server: 127.0.0.1, port: 80}]\n";
const RULE_BODY: &str = "payload: [blocked.example, other.example]\n";

fn load_for_test(path: &Path) -> Config {
    let mut config = load_from_path(path).expect("load seeded config").config;
    config.inbounds[0].listen.set_port(0);
    config
}

async fn start(path: &Path) -> (Arc<Engine>, RunningServer) {
    let engine = Arc::new(Engine::new(load_for_test(path)).expect("build engine"));
    pause();
    let server = Arc::clone(&engine).start().await.expect("start server");
    (engine, server)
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
async fn scheduled_proxy_and_rule_downloads_follow_selected_outbound_and_go_live() {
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

    let (engine, _server) = start(&config).await;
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
    timeout(Duration::from_secs(3), async {
        while engine.config().rule_providers["shared"].rule_count != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("scheduled rule update committed");
    dns.abort();
    assert!(dns.await.expect_err("stop DNS peer").is_cancelled());
    assert!(
        unused_dns.try_recv(&mut [0; 1500]).is_err(),
        "provider origins stay unresolved locally"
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
    let (engine, _server) = start(&config).await;
    resume();
    let manual = tokio::spawn(async move {
        engine
            .refresh_provider(ProviderSource::Rule, "blocked")
            .await
    });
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

    assert_eq!(
        timeout(Duration::from_secs(3), manual)
            .await
            .expect("completed download")
            .expect("task")
            .expect_err("rejected route")
            .code(),
        "fetch-dial"
    );
    assert_eq!(
        origin
            .into_std()
            .expect("trap socket")
            .accept()
            .expect_err("origin must remain untouched")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn strict_untagged_provider_uses_engine_hosts_at_startup_and_on_schedule() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    fs::write(
        &path,
        format!(
            r#"
mixed-port: 7890
hosts: {{seed.invalid: 127.0.0.1}}
dns: {{strict: true, use-system-hosts: false}}
rule-providers:
  remote: {{type: http, behavior: domain, url: 'http://seed.invalid:{port}/rules', path: rules.yaml, interval: 60}}
rules: ['RULE-SET,remote,REJECT', 'MATCH,REJECT']
"#
        ),
    )
    .unwrap();
    let serve = async |body: &str| {
        let (mut stream, _) = origin.accept().await.unwrap();
        let request = read_head(&mut stream).await;
        assert!(request.contains(&format!("host: seed.invalid:{port}\r\n")));
        serve_body(stream, body).await;
    };
    let (prepared, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            xudao_core::prepare_config(path, dir.path().into()),
            serve("payload: [old.example]\n")
        )
    })
    .await
    .unwrap();
    let mut config = prepared.unwrap().publish().unwrap().config;
    assert!(config.rule_provider_caches["remote"].proxy.is_none());
    config.inbounds[0].listen.set_port(0);
    // Provider publication revalidates the fixed DNS port required without capture.
    let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.dns.listen = Some(dns.local_addr().unwrap());
    drop(dns);
    let engine = Arc::new(Engine::new(config).unwrap());
    pause();
    let _server = Arc::clone(&engine).start().await.unwrap();
    advance_to_refresh().await;
    timeout(Duration::from_secs(5), async {
        serve(RULE_BODY).await;
        while engine.config().rule_providers["remote"].rule_count != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("scheduled DIRECT download with engine DNS");
}

#[tokio::test]
async fn strict_provider_refresh_never_falls_back_to_the_system_client() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    fs::write(dir.path().join("rules.yaml"), RULE_BODY).unwrap();
    fs::write(dir.path().join("nodes.yaml"), PROXY_BODY).unwrap();
    fs::write(
        &path,
        format!(
            r#"
mixed-port: 7890
dns: {{strict: true, use-system-hosts: false, nameserver: ['127.0.0.1']}}
proxy-providers:
  nodes: {{type: http, url: 'http://localhost:{port}/private', path: nodes.yaml}}
rule-providers:
  rules: {{type: http, behavior: domain, proxy: REJECT, url: 'http://127.0.0.1:{port}/private', path: rules.yaml}}
rules: ['RULE-SET,rules,REJECT', 'MATCH,DIRECT']
"#
        ),
    )
    .unwrap();
    let mut config = load_for_test(&path);
    config.dns.listen = Some("127.0.0.1:0".parse().unwrap());
    let engine = Arc::new(Engine::new(config).unwrap());
    let _server = Arc::clone(&engine).start().await.unwrap();
    for (source, name) in [
        (ProviderSource::Proxy, "nodes"),
        (ProviderSource::Rule, "rules"),
    ] {
        tokio::select! {
            _ = origin.accept() => panic!("strict fetch reached the direct origin"),
            result = engine.refresh_provider(source, name) => {
                let error = result.unwrap_err();
                assert_eq!(error.code(), "fetch-dial");
                assert!(!error.to_string().contains("private"));
            }
        }
    }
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
async fn cold_literal_direct_download_precedes_dns_geosite_validation() {
    let directory = tempfile::tempdir().expect("data directory");
    let base = directory.path().to_path_buf();
    let config = base.join("config.yaml");
    let cache = base.join("rules.yaml");
    fs::write(base.join("GeoSite.dat"), [0xff]).expect("write invalid DNS GeoSite database");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let address = origin.local_addr().expect("origin address");
    fs::write(
        &config,
        format!(
            r#"
mixed-port: 7890
dns:
  enable: true
  nameserver-policy:
    'geosite:geosite-test@cn': ['127.0.0.1']
rule-providers:
  remote: {{type: http, behavior: domain, url: 'http://{address}/rules', proxy: direct, path: rules.yaml}}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#
        ),
    )
    .expect("write config");

    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("accept provider request");
        assert!(
            read_head(&mut stream)
                .await
                .starts_with("GET /rules HTTP/1.1\r\n")
        );
        serve_body(stream, RULE_BODY).await;
    });
    let prepared = timeout(
        Duration::from_secs(3),
        xudao_core::prepare_config(config, base),
    )
    .await
    .expect("local download finished")
    .expect("stage literal-IP provider");
    peer.await.expect("origin task");
    let error = Engine::new(prepared.loaded.config.clone())
        .err()
        .expect("final engine rejects invalid DNS GeoSite database");
    assert!(
        error.to_string().contains("geosite data for DNS settings"),
        "{error}"
    );
    assert!(!cache.exists());
}

#[tokio::test]
async fn cold_start_uses_nested_direct_selection_for_four_hostname_subscriptions() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = origin.local_addr().expect("origin address").port();
    let direct_dns = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind direct DNS");
    let dns_addr = direct_dns.local_addr().expect("direct DNS address");
    let unused_dns = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind normal DNS trap");
    let unused_addr = unused_dns.local_addr().expect("normal DNS address");
    let mut yaml = format!(
        r#"
mixed-port: 7890
dns:
  enable: false
  nameserver: ['udp://{unused_addr}']
  direct-nameserver: ['udp://{dns_addr}']
proxy-groups:
  - {{name: downloads, type: select, proxies: [REJECT, initial], default-selected: INITIAL}}
  - {{name: initial, type: select, proxies: [DIRECT, auto, default]}}
  - {{name: auto, type: url-test, use: [p0, p1]}}
  - {{name: default, type: select, use: [p2, p3]}}
rule-providers:
  r: {{type: http, url: 'http://rules.test:{port}/rules', path: rules.yaml, proxy: downloads, behavior: domain}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
proxy-providers:
"#
    );
    for id in 0..4 {
        yaml.push_str(&format!("  p{id}: {{type: http, url: 'http://p{id}.test:{port}/p{id}', path: p{id}.yaml, proxy: DownLoads}}\n"));
    }
    fs::write(&config, yaml).expect("write config");

    let dns = tokio::spawn(async move {
        for host in [
            "p0.test.",
            "p1.test.",
            "p2.test.",
            "p3.test.",
            "rules.test.",
        ] {
            let mut buffer = [0; 1500];
            let (size, sender) = direct_dns
                .recv_from(&mut buffer)
                .await
                .expect("read DNS query");
            let request = Message::from_vec(&buffer[..size]).expect("decode DNS query");
            let question = request.queries.first().expect("DNS question");
            assert_eq!(question.name().to_ascii(), host);
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.metadata.recursion_available = true;
            response.add_query(question.clone());
            response.add_answer(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A::new(127, 0, 0, 1)),
            ));
            direct_dns
                .send_to(&response.to_vec().expect("encode DNS reply"), sender)
                .await
                .expect("send DNS reply");
        }
    });
    let requests = tokio::spawn(async move {
        for id in 0..4 {
            let (mut stream, _) = origin.accept().await.expect("accept subscription GET");
            let request = read_head(&mut stream).await;
            assert!(
                request.starts_with(&format!("GET /p{id} HTTP/1.1\r\n")),
                "{request}"
            );
            assert!(
                request.contains(&format!("host: p{id}.test:{port}\r\n")),
                "{request}"
            );
            serve_body(
                stream,
                &format!(
                    "proxies: [{{name: node-{id}, type: http, server: 127.0.0.1, port: 80}}]\n"
                ),
            )
            .await;
        }
        let (mut stream, _) = origin.accept().await.expect("accept rules GET");
        assert!(
            read_head(&mut stream)
                .await
                .starts_with("GET /rules HTTP/1.1\r\n")
        );
        serve_body(stream, RULE_BODY).await;
    });

    let base = directory.path().to_path_buf();
    let prepared = xudao_core::prepare_config(config.clone(), base.clone())
        .await
        .expect("cold load");
    dns.await.expect("direct DNS task");
    requests.await.expect("origin task");
    assert_eq!(
        unused_dns
            .try_recv_from(&mut [0; 1500])
            .expect_err("normal DNS untouched")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    for name in ["p0.yaml", "p1.yaml", "p2.yaml", "p3.yaml", "rules.yaml"] {
        assert!(!base.join(name).exists());
    }
    let engine = Engine::new(prepared.loaded.config.clone()).expect("validate complete engine");
    assert_eq!(engine.group_now("downloads").as_deref(), Some("initial"));
    assert_eq!(engine.group_now("initial").as_deref(), Some("DIRECT"));
    assert!(engine.knows_proxy("node-3"));
    let error = xudao_core::prepare_config_for_reload(config.clone(), base.clone())
        .await
        .err()
        .expect("reload requires group-routed caches");
    assert!(
        error.to_string().contains("provider-route-cache-required"),
        "{error}"
    );
    prepared.publish().expect("publish validated seeds");
    let reloaded = xudao_core::prepare_config_for_reload(config, base)
        .await
        .expect("reload offline");
    assert_eq!(reloaded.loaded.config.proxy_providers.len(), 4);
    assert_eq!(reloaded.loaded.config.rule_providers["r"].rule_count, 2);
}

#[tokio::test]
async fn cold_native_rule_download_tunnels_origin_hostname_through_initial_proxy() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.toml");
    let origin = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin trap");
    let origin_port = origin.local_addr().expect("origin address").port();
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_port = proxy.local_addr().expect("proxy address").port();
    fs::write(
        &config,
        format!(
            r#"
version = 1
[inbounds.mixed]
listen = '127.0.0.1:7890'
[dns.hosts]
'proxy.test' = '127.0.0.1'
'origin.test' = '127.0.0.1'
[outbounds.transport]
type = 'http'
server = 'proxy.test'
port = {proxy_port}
[proxy-groups.download]
type = 'select'
proxies = ['transport', 'DIRECT']
[rule-providers.r]
type = 'http'
behavior = 'domain'
path = 'rules.yaml'
url = 'http://origin.test:{origin_port}/rules'
proxy = 'DOWNLOAD'
[[rules]]
type = 'rule-set'
provider = 'r'
target = 'REJECT'
"#
        ),
    )
    .expect("write config");
    let peer = tokio::spawn(async move {
        let (stream, request) = accept_tunnel(&proxy, &format!("origin.test:{origin_port}")).await;
        assert!(request.starts_with("GET /rules HTTP/1.1\r\n"), "{request}");
        serve_body(stream, RULE_BODY).await;
    });
    let base = directory.path().to_path_buf();
    let prepared = xudao_core::prepare_config(config.clone(), base.clone())
        .await
        .expect("cold load through proxy");
    peer.await.expect("proxy task");
    assert!(!base.join("rules.yaml").exists());
    let deferred = xudao_core::prepare_config(config, base)
        .await
        .expect("closed proxy defers the rule provider");
    assert_eq!(deferred.loaded.config.rule_providers["r"].rule_count, 0);
    assert!(
        deferred
            .loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("fetch-transport"))
    );
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err(),
        "bootstrap reached the direct origin"
    );
    Engine::new(prepared.loaded.config.clone()).expect("validate engine");
    prepared.publish().expect("publish rules");
}

#[tokio::test]
async fn cold_direct_https_combines_address_absence_and_temporary_failure() {
    use tokio::net::TcpSocket;

    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("local DNS");
    let dns_addr = upstream.local_addr().expect("DNS address");
    // Reserve the port without listening, so the A address refuses TCP.
    let refused = TcpSocket::new_v4().expect("TCP socket");
    refused
        .bind("127.0.0.1:0".parse().expect("loopback"))
        .expect("reserve port");
    let port = refused.local_addr().expect("reserved address").port();
    fs::write(&config, format!(r#"
mixed-port: 7890
dns:
  enable: true
  ipv6: true
  use-hosts: false
  use-system-hosts: false
  nameserver: ['udp://{dns_addr}']
rule-providers:
  r: {{type: http, url: 'https://origin.test:{port}/rules', path: rules.yaml, proxy: DIRECT, behavior: domain}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
"#)).expect("write config");

    for (a, aaaa, deferred) in [
        (None, ResponseCode::NoError, true),
        (Some(ResponseCode::ServFail), ResponseCode::NoError, true),
        (Some(ResponseCode::Refused), ResponseCode::ServFail, false),
        (Some(ResponseCode::NXDomain), ResponseCode::ServFail, false),
    ] {
        let serve_dns = async {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let mut buffer = [0; 1500];
                let (size, peer) = upstream.recv_from(&mut buffer).await.expect("DNS query");
                let request = Message::from_vec(&buffer[..size]).expect("decode query");
                let question = &request.queries[0];
                assert_eq!(question.name().to_ascii(), "origin.test.");
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.add_query(question.clone());
                let code = match question.query_type() {
                    RecordType::A => a,
                    RecordType::AAAA => Some(aaaa),
                    ty => panic!("unexpected query type {ty}"),
                };
                if let Some(code) = code {
                    response.metadata.response_code = code;
                } else {
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(A::new(127, 0, 0, 1)),
                    ));
                }
                upstream
                    .send_to(&response.to_vec().expect("encode answer"), peer)
                    .await
                    .expect("send reply");
                seen.push(question.query_type());
            }
            assert!(seen.contains(&RecordType::A) && seen.contains(&RecordType::AAAA));
        };
        let prepare = xudao_core::prepare_config(config.clone(), directory.path().to_owned());
        let (prepared, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(prepare, serve_dns)
        })
        .await
        .expect("both DNS lookups and cold preparation finished");
        if deferred {
            let prepared = prepared.expect("temporary outage defers the uncached provider");
            assert_eq!(prepared.loaded.config.rule_providers["r"].rule_count, 0);
            assert!(
                prepared
                    .loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("fetch-transport"))
            );
        } else {
            let error = prepared
                .err()
                .expect("a hard DNS result fails the cold load");
            assert!(error.to_string().contains("[fetch-dial]"), "{error}");
        }
        assert!(!directory.path().join("rules.yaml").exists());
    }
}

#[tokio::test]
async fn cold_provider_dns_can_wait_for_an_omitted_subscription_group() {
    use tokio::net::TcpSocket;

    let directory = tempfile::tempdir().expect("data directory");
    let base = directory.path();
    let config = base.join("config.yaml");
    fs::write(
        base.join("local.yaml"),
        "proxies: [{name: local-direct, type: direct}]\n",
    )
    .expect("seed the local proxy provider");

    let subscription = TcpSocket::new_v4().expect("subscription TCP socket");
    subscription
        .bind("127.0.0.1:0".parse().expect("loopback"))
        .expect("reserve a port that refuses subscription requests");
    let subscription_addr = subscription.local_addr().expect("subscription address");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin trap");
    let origin_port = origin.local_addr().expect("origin port").port();
    let dns_trap = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("routed DNS trap");
    let trap_addr = dns_trap.local_addr().expect("routed DNS address");
    let alternate = UdpSocket::bind("127.0.0.1:0").await.expect("alternate DNS");
    let alternate_addr = alternate.local_addr().expect("alternate address");

    for (selector, answer, download_route, fallback, deferred) in [
        (
            "PrOxY-DnS",
            Some(ResponseCode::NoError),
            "DIRECT",
            None,
            true,
        ),
        (
            "proxy-dns",
            Some(ResponseCode::NoError),
            "DIRECT",
            Some("REJECT"),
            true,
        ),
        (
            "dns-chain",
            Some(ResponseCode::Refused),
            "resumed",
            Some("REJECT"),
            true,
        ),
        ("proxy-dns", None, "DIRECT", Some("DIRECT"), true),
        (
            "unknown",
            Some(ResponseCode::NoError),
            "DIRECT",
            None,
            false,
        ),
        ("REJECT", Some(ResponseCode::NoError), "DIRECT", None, false),
        (
            "selected-reject",
            Some(ResponseCode::NoError),
            "DIRECT",
            Some("REJECT"),
            false,
        ),
        (
            "reject-only",
            Some(ResponseCode::NoError),
            "DIRECT",
            Some("REJECT"),
            false,
        ),
    ] {
        let fallback_key =
            fallback.map_or(String::new(), |name| format!(", empty-fallback: {name}"));
        let subscriptions = "nodes, peer-1, peer-2, peer-3";
        fs::write(
            &config,
            format!(
                r#"
mixed-port: 7890
dns:
  enable: true
  ipv6: true
  use-hosts: false
  use-system-hosts: false
  nameserver: ['udp://{trap_addr}#{selector}', 'udp://{alternate_addr}']
  default-nameserver: ['udp://{alternate_addr}']
proxy-providers:
  nodes: {{type: http, url: 'http://{subscription_addr}/subscription', path: nodes.yaml, proxy: DIRECT}}
  peer-1: {{type: http, url: 'http://{subscription_addr}/subscription', path: peer-1.yaml, proxy: DIRECT}}
  peer-2: {{type: http, url: 'http://{subscription_addr}/subscription', path: peer-2.yaml, proxy: DIRECT}}
  peer-3: {{type: http, url: 'http://{subscription_addr}/subscription', path: peer-3.yaml, proxy: DIRECT}}
  local: {{type: file, path: local.yaml}}
proxy-groups:
  - {{name: proxy-dns, type: url-test, use: [{subscriptions}]{fallback_key}}}
  - {{name: dns-chain, type: select, proxies: [dns-fallback, DIRECT]}}
  - {{name: dns-fallback, type: fallback, proxies: [dns-first, dns-second, dns-third]}}
  - {{name: dns-first, type: fallback, use: [{subscriptions}], empty-fallback: REJECT}}
  - {{name: dns-second, type: fallback, use: [{subscriptions}], empty-fallback: REJECT}}
  - {{name: dns-third, type: fallback, use: [{subscriptions}], empty-fallback: REJECT}}
  - {{name: selected-reject, type: select, proxies: [proxy-dns, REJECT], default-selected: REJECT}}
  - {{name: reject-only, type: fallback, proxies: [selected-reject, REJECT]}}
  - {{name: resumed, type: select, use: [local]}}
rule-providers:
  r: {{type: http, url: 'https://origin.test:{origin_port}/rules', path: rules.yaml, proxy: {download_route}, behavior: domain}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
"#
            ),
        )
        .expect("write config");

        let mut queries = Vec::new();
        let mut trapped = [0; 1500];
        let serve_dns = async {
            loop {
                let mut buffer = [0; 1500];
                let (size, peer) = alternate.recv_from(&mut buffer).await.expect("DNS query");
                let request = Message::from_vec(&buffer[..size]).expect("decode query");
                let question = &request.queries[0];
                assert_eq!(question.name().to_ascii(), "origin.test.");
                queries.push(question.query_type());
                let code = match question.query_type() {
                    RecordType::A => answer,
                    RecordType::AAAA => Some(ResponseCode::NoError),
                    ty => panic!("unexpected query type {ty}"),
                };
                if let Some(code) = code {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.add_query(question.clone());
                    response.metadata.response_code = code;
                    alternate
                        .send_to(&response.to_vec().expect("encode reply"), peer)
                        .await
                        .expect("send reply");
                }
            }
        };
        let prepared = timeout(Duration::from_secs(9), async {
            tokio::select! {
                () = serve_dns => unreachable!(),
                _ = dns_trap.recv_from(&mut trapped) => panic!("cold DNS dialed the group fallback"),
                _ = origin.accept() => panic!("cold provider dialed the origin"),
                result = xudao_core::prepare_config(config.clone(), base.to_owned()) => result,
            }
        })
        .await
        .expect("cold preparation finished");
        assert!(
            queries.contains(&RecordType::A) && queries.contains(&RecordType::AAAA),
            "selector {selector}: {queries:?}"
        );
        if deferred {
            let prepared = prepared.expect("startup DNS outage defers the rule provider");
            let config = &prepared.loaded.config;
            let source = config.provider_source.as_ref().expect("provider source");
            assert_eq!(
                source.provider_initial_failure(ProviderSource::Rule, "r"),
                Some("fetch-transport")
            );
            assert!(config.startup_pending_dns_groups.is_empty());
            let engine = Engine::new(config.clone()).expect("build live engine");
            assert_eq!(
                engine.group_now("proxy-dns").as_deref(),
                Some(fallback.unwrap_or("REJECT"))
            );
            for name in ["dns-first", "dns-second", "dns-third"] {
                assert_eq!(engine.group_now(name).as_deref(), Some("REJECT"));
            }
        } else {
            let error = prepared
                .err()
                .expect("hard DNS selector must fail the load");
            assert!(error.to_string().contains("[fetch-dial]"), "{error}");
        }
        assert!(!base.join("rules.yaml").exists());
    }
}

#[tokio::test]
async fn cold_proxy_endpoint_dns_failure_defers_without_contacting_origin() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin trap");
    let origin_addr = origin.local_addr().expect("origin address");
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("local DNS");
    let dns_addr = dns.local_addr().expect("DNS address");
    fs::write(&config, format!(r#"
mixed-port: 7890
dns:
  enable: true
  nameserver: ['udp://{dns_addr}']
  proxy-server-nameserver: ['udp://{dns_addr}']
proxies:
  - {{name: transport, type: http, server: proxy.test, port: 8080}}
rule-providers:
  r: {{type: http, url: 'http://{origin_addr}/rules', path: rules.yaml, proxy: transport, behavior: domain}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
"#)).expect("write config");
    let serve_dns = async {
        loop {
            let mut buffer = [0; 1500];
            let (size, peer) = dns.recv_from(&mut buffer).await.expect("DNS query");
            let request = Message::from_vec(&buffer[..size]).expect("decode query");
            assert_eq!(request.queries[0].name().to_ascii(), "proxy.test.");
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(request.queries[0].clone());
            response.metadata.response_code = ResponseCode::ServFail;
            dns.send_to(&response.to_vec().expect("encode answer"), peer)
                .await
                .expect("send reply");
        }
    };
    let prepared = timeout(Duration::from_secs(3), async {
        tokio::select! {
            result = xudao_core::prepare_config(config, directory.path().to_owned()) => result,
            _ = serve_dns => unreachable!(),
            _ = origin.accept() => panic!("the selected proxy fell back to DIRECT"),
        }
    })
    .await
    .expect("cold preparation finished")
    .expect("proxy DNS outage deferred the provider");
    assert_eq!(prepared.loaded.config.rule_providers["r"].rule_count, 0);
    assert!(
        prepared
            .loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("fetch-transport"))
    );
    assert!(!directory.path().join("rules.yaml").exists());
}

#[tokio::test]
async fn deferred_providers_retry_or_recover_manually_and_reject_stale_reload() {
    let directory = tempfile::tempdir().expect("data directory");
    let base = directory.path();
    let path = base.join("config.yaml");
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve address");
    let address = probe.local_addr().expect("origin address");
    drop(probe);
    fs::write(&path, format!(r#"
mixed-port: 7890
proxy-providers:
  shared: {{type: http, url: 'http://{address}/proxy', proxy: DIRECT, interval: 86400, path: proxy.yaml}}
rule-providers:
  shared: {{type: http, url: 'http://{address}/rule', proxy: DIRECT, interval: 0, path: rule.txt, behavior: classical, format: text}}
proxy-groups:
  - {{name: exit, type: select, proxies: [DIRECT], use: [shared], default-selected: downloaded}}
rules: ['RULE-SET,shared,exit', 'MATCH,REJECT']
"#)).expect("configuration");
    let mut prepared = xudao_core::prepare_config(path.clone(), base.to_owned())
        .await
        .expect("cold load during transport failure");
    let mut stale = xudao_core::prepare_config_for_reload(path.clone(), base.to_owned())
        .await
        .expect("prepare reload before recovery");
    prepared.loaded.config.inbounds[0].listen.set_port(0);
    stale.loaded.config.inbounds[0].listen.set_port(0);
    let config = prepared
        .publish()
        .expect("publish deferred configuration")
        .config;
    let engine = Arc::new(Engine::new(config).expect("build engine"));
    assert_eq!(engine.group_now("exit").as_deref(), Some("REJECT"));
    assert!(!base.join("proxy.yaml").exists() && !base.join("rule.txt").exists());

    pause();
    let mut server = Arc::clone(&engine).start().await.expect("start server");
    let origin = TcpListener::bind(address)
        .await
        .expect("restore provider origin");
    advance(Duration::from_secs(1)).await;
    resume();
    let accept = || async {
        timeout(Duration::from_secs(5), origin.accept())
            .await
            .expect("provider request")
            .expect("accept provider request")
            .0
    };
    let mut stream = accept().await;
    assert!(
        read_head(&mut stream)
            .await
            .starts_with("GET /proxy HTTP/1.1\r\n")
    );
    serve_body(stream, "proxies: [\n").await;

    let mut stream = accept().await;
    assert!(
        read_head(&mut stream)
            .await
            .starts_with("GET /proxy HTTP/1.1\r\n")
    );
    assert!(!base.join("proxy.yaml").exists());
    assert_eq!(engine.group_now("exit").as_deref(), Some("REJECT"));
    serve_body(stream, PROXY_BODY).await;
    timeout(Duration::from_secs(3), async {
        while !engine.knows_proxy("downloaded") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("live proxy recovery");
    assert_eq!(engine.group_now("exit").as_deref(), Some("downloaded"));
    assert!(!base.join("rule.txt").exists());

    for error in [
        server
            .reload(stale.loaded.config.clone())
            .expect_err("reject plain stale load"),
        server
            .reload_prepared(stale)
            .expect_err("reject stale prepared load"),
    ] {
        assert!(
            error.to_string().contains("provider-cache-conflict"),
            "{error}"
        );
    }
    assert!(engine.knows_proxy("downloaded"));
    assert_eq!(
        fs::read_to_string(base.join("proxy.yaml")).unwrap(),
        PROXY_BODY
    );

    let manual = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .refresh_provider(ProviderSource::Rule, "shared")
                .await
        }
    });
    let mut stream = accept().await;
    assert!(
        read_head(&mut stream)
            .await
            .starts_with("GET /rule HTTP/1.1\r\n")
    );
    serve_body(stream, "DOMAIN,blocked.example\n").await;
    manual.await.expect("join update").expect("manual recovery");
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 1);
    assert!(engine.knows_proxy("downloaded"));
    pause();
    advance(Duration::from_secs(60)).await;
    resume();
    assert!(
        timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );

    drop(origin);
    fs::remove_file(base.join("proxy.yaml")).expect("external cache removal");
    let mut missing = xudao_core::prepare_config_for_reload(path, base.to_owned())
        .await
        .expect("prepare with the missing cache and unavailable origin");
    missing.loaded.config.inbounds[0].listen.set_port(0);
    for error in [
        server
            .reload(missing.loaded.config.clone())
            .expect_err("plain reload lost last good"),
        server
            .reload_prepared(missing)
            .expect_err("prepared reload lost last good"),
    ] {
        assert!(
            error.to_string().contains("provider-cache-conflict"),
            "{error}"
        );
    }
    assert_eq!(engine.group_now("exit").as_deref(), Some("downloaded"));
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 1);
    assert!(!base.join("proxy.yaml").exists());
}

#[tokio::test]
async fn uncached_url_test_rule_provider_with_no_interval_initializes_once_after_start() {
    uncached_url_test_rule_provider("", false).await;
}

#[tokio::test]
async fn uncached_url_test_rule_provider_with_zero_interval_recovers_by_manual_update() {
    uncached_url_test_rule_provider(", interval: 0", true).await;
}

async fn uncached_url_test_rule_provider(interval: &str, outage: bool) {
    const UNAVAILABLE: &[u8] =
        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let directory = tempfile::tempdir().expect("data directory");
    let base = directory.path();
    let path = base.join("config.yaml");
    let cache = base.join("rules.yaml");
    let subscriptions = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind subscriptions");
    let subscriptions_addr = subscriptions.local_addr().expect("subscriptions address");
    let trap = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind direct origin trap");
    let origin = trap.local_addr().expect("trapped origin address");
    let slow = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind first proxy");
    let preferred = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind preferred proxy");
    let slow_port = slow.local_addr().expect("first proxy address").port();
    let preferred_port = preferred
        .local_addr()
        .expect("preferred proxy address")
        .port();

    fs::write(&path, format!(r#"
mixed-port: 7890
proxies:
  - {{name: empty-exit, type: http, server: 127.0.0.1, port: {slow_port}}}
proxy-providers:
  p0: {{type: http, url: 'http://{subscriptions_addr}/p0', proxy: DIRECT, path: p0.yaml}}
  p1: {{type: http, url: 'http://{subscriptions_addr}/p1', proxy: DIRECT, path: p1.yaml}}
  p2: {{type: http, url: 'http://{subscriptions_addr}/p2', proxy: DIRECT, path: p2.yaml}}
  p3: {{type: http, url: 'http://{subscriptions_addr}/p3', proxy: DIRECT, path: p3.yaml}}
proxy-groups:
  - {{name: downloads, type: url-test, use: [p0, p1, p2, p3], empty-fallback: empty-exit, url: 'http://{origin}/health', expected-status: 200, interval: 86400, max-failed-times: 1}}
rule-providers:
  r: {{type: http, url: 'http://{origin}/rules', proxy: dOwNlOaDs, path: rules.yaml, behavior: domain{interval}}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
"#)).expect("configuration");
    let seed_server =
        tokio::spawn(async move {
            for i in 0..4 {
                let (mut stream, _) = subscriptions
                    .accept()
                    .await
                    .expect("accept subscription GET");
                assert!(
                    read_head(&mut stream)
                        .await
                        .starts_with(&format!("GET /p{i} HTTP/1.1\r\n"))
                );
                if outage && i == 2 {
                    stream
                        .write_all(UNAVAILABLE)
                        .await
                        .expect("temporary subscription outage");
                    continue;
                }
                let port = if i == 3 { preferred_port } else { slow_port };
                serve_body(stream, &format!(
                "proxies: [{{name: node-{i}, type: http, server: 127.0.0.1, port: {port}}}]\n"
            )).await;
            }
            subscriptions
        });
    let (rule_requests, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let preferred_peer = tokio::spawn(async move {
        let mut fail_next = outage;
        loop {
            let (mut stream, request) = accept_tunnel(&preferred, &origin.to_string()).await;
            if request.starts_with("GET /rules HTTP/1.1\r\n") {
                if std::mem::take(&mut fail_next) {
                    stream
                        .write_all(UNAVAILABLE)
                        .await
                        .expect("serve failed initialization");
                } else {
                    serve_body(stream, RULE_BODY).await;
                }
                rule_requests.send(()).expect("record rule request");
            } else {
                assert!(request.starts_with("GET /health HTTP/1.1\r\n"), "{request}");
                serve_body(stream, "").await;
            }
        }
    });
    let slow_peer = tokio::spawn(async move {
        loop {
            let (mut stream, request) = accept_tunnel(&slow, &origin.to_string()).await;
            assert!(request.starts_with("GET /health HTTP/1.1\r\n"), "{request}");
            stream
                .write_all(UNAVAILABLE)
                .await
                .expect("serve failed health check");
        }
    });

    let mut prepared = timeout(
        Duration::from_secs(5),
        xudao_core::prepare_config(path.clone(), base.to_owned()),
    )
    .await
    .expect("cold config deadline")
    .expect("prepare four uncached subscriptions");
    let subscriptions = timeout(Duration::from_secs(1), seed_server)
        .await
        .expect("one request per subscription")
        .expect("seed server");
    assert_eq!(
        subscriptions
            .into_std()
            .expect("subscription listener")
            .accept()
            .expect_err("no additional cold request")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    for name in ["p0.yaml", "p1.yaml", "p2.yaml", "p3.yaml", "rules.yaml"] {
        assert!(!base.join(name).exists(), "{name} is unpublished");
    }
    let source = prepared
        .loaded
        .config
        .provider_source
        .as_ref()
        .expect("provider source");
    assert!(source.provider_initialization_pending(ProviderSource::Rule, "r"));
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Rule, "r"),
        None
    );
    assert!(
        prepared
            .loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("[provider-route-pending]"))
    );
    assert!(
        requests.try_recv().is_err(),
        "cold load must leave the URL-test route to the live engine"
    );
    prepared.loaded.config.inbounds[0].listen.set_port(0);
    let profile = xudao_core::ProfileStore::new(base);
    let engine = Arc::new(
        profile
            .build_engine(&prepared)
            .expect("build expanded engine"),
    );
    prepared.publish().expect("publish subscriptions");
    if outage {
        assert!(!base.join("p2.yaml").exists());
        assert!(!engine.knows_proxy("node-2"));
        assert_eq!(
            engine
                .config()
                .provider_source
                .as_ref()
                .expect("provider source")
                .provider_initial_failure(ProviderSource::Proxy, "p2"),
            Some("fetch-http-status")
        );
    } else {
        assert!(
            xudao_core::prepare_config_for_reload(path, base.to_owned())
                .await
                .err()
                .expect("reload requires a seed")
                .to_string()
                .contains("provider-route-cache-required")
        );
    }
    assert!(engine.knows_proxy("node-3"));
    assert_eq!(engine.config().rule_providers["r"].rule_count, 0);
    let flow = xudao_rules::Flow {
        ingress: Default::default(),
        domain: Some("blocked.example"),
        dst_ip: None,
        dst_port: 443,
        src_ip: None,
        src_port: 0,
        inbound: None,
        inbound_port: 0,
        network: xudao_rules::Network::Tcp,
        process_name: None,
        process_path: None,
        uid: None,
    };
    assert_eq!(
        xudao_rules::Engine::new(engine.rules()).route(&flow),
        Some("DIRECT")
    );

    // Give the fourth member a measured delay so runtime selection differs from
    // the configured order even if the startup download wins the task race.
    engine
        .probe_delay("node-3", &format!("http://{origin}/health"))
        .await
        .expect("probe preferred member");
    assert_eq!(engine.group_now("downloads").as_deref(), Some("node-3"));
    let server = Arc::clone(&engine)
        .start()
        .await
        .expect("start live provider worker");
    timeout(Duration::from_secs(4), requests.recv())
        .await
        .expect("immediate live download")
        .expect("rule request");
    // The same worker processes this after it finishes the scheduled request.
    assert_eq!(
        engine
            .refresh_provider(ProviderSource::Rule, "missing")
            .await
            .expect_err("unknown fixture provider")
            .code(),
        "provider-not-found"
    );
    assert!(
        timeout(Duration::from_millis(100), requests.recv())
            .await
            .is_err()
    );
    pause();
    advance(Duration::from_secs(120)).await;
    resume();
    assert!(
        timeout(Duration::from_millis(100), requests.recv())
            .await
            .is_err(),
        "startup must not enable polling"
    );
    if outage {
        assert!(!cache.exists());
        assert_eq!(engine.config().rule_providers["r"].rule_count, 0);
        let config = engine.config();
        assert!(
            config
                .provider_source
                .as_ref()
                .expect("provider source")
                .provider_initialization_pending(ProviderSource::Rule, "r")
        );
        engine
            .refresh_provider(ProviderSource::Rule, "r")
            .await
            .expect("manual retry");
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .expect("manual request was recorded")
            .expect("manual retry used the same tunnel");
    }

    assert_eq!(
        fs::read_to_string(&cache).expect("committed rules"),
        RULE_BODY
    );
    let config = engine.config();
    assert_eq!(config.rule_providers["r"].rule_count, 2);
    assert!(
        !config
            .provider_source
            .as_ref()
            .expect("provider source")
            .is_provider_deferred(ProviderSource::Rule, "r")
    );
    assert_eq!(
        xudao_rules::Engine::new(engine.rules()).route(&flow),
        Some("REJECT")
    );
    assert_eq!(
        trap.into_std()
            .expect("origin trap")
            .accept()
            .expect_err("no direct origin connection")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    server.shutdown();
    assert!(
        !slow_peer.is_finished() && !preferred_peer.is_finished(),
        "unexpected proxy request"
    );
    slow_peer.abort();
    preferred_peer.abort();
}

#[tokio::test]
async fn live_download_guards_only_the_selected_waiting_branch() {
    let directory = tempfile::tempdir().expect("data directory");
    let base = directory.path();
    let path = base.join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin trap");
    let address = origin.local_addr().expect("origin address");
    let proxy = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("shared transport");
    let port = proxy.local_addr().expect("proxy address").port();
    fs::write(&path, format!(r#"
mixed-port: 7890
proxies:
  - {{name: transport, type: http, server: 127.0.0.1, port: {port}}}
proxy-providers:
  p: {{type: http, url: 'http://{address}/subscription', path: p.yaml, proxy: DIRECT}}
proxy-groups:
  - {{name: download, type: select, proxies: [waiting, ready]}}
  - {{name: waiting, type: select, use: [p], empty-fallback: transport}}
  - {{name: ready, type: select, proxies: [transport]}}
rule-providers:
  r: {{type: http, url: 'http://{address}/rules', proxy: dOwNlOaD, path: rules.yaml, behavior: domain, interval: 86400}}
rules: ['RULE-SET,r,REJECT', 'MATCH,waiting']
"#)).expect("configuration");

    let mut prepared =
        xudao_config::prepare_from_path_with_routes(&path, base, &|_, outbound, url, _| {
            assert_eq!((outbound, url.path()), ("DIRECT", "/subscription"));
            Err(xudao_config::ProviderRefreshError::http_status(503))
        })
        .expect("prepare during subscription outage");
    prepared.loaded.config.inbounds[0].listen.set_port(0);
    let engine =
        Arc::new(Engine::new(prepared.publish().expect("publish").config).expect("engine"));
    assert_eq!(engine.group_now("waiting").as_deref(), Some("transport"));
    assert_eq!(engine.group_now("download").as_deref(), Some("waiting"));
    let (committed, mut updates) = tokio::sync::mpsc::unbounded_channel();
    let observer = xudao_core::ReloadNotifier::new(move || {
        let _ = committed.send(());
    });
    let server = Arc::clone(&engine)
        .start_with_reload(observer)
        .await
        .expect("start live worker");

    let error = timeout(
        Duration::from_secs(3),
        engine.refresh_provider(ProviderSource::Rule, "r"),
    )
    .await
    .expect("guarded update completed")
    .expect_err("selected branch is waiting");
    assert_eq!(error.code(), "provider-route-unavailable");
    assert!(!base.join("rules.yaml").exists());
    assert!(
        timeout(Duration::from_millis(50), proxy.accept())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );

    let proxy_peer = tokio::spawn(async move {
        loop {
            let (stream, request) = accept_tunnel(&proxy, &address.to_string()).await;
            assert!(request.starts_with("GET /rules HTTP/1.1\r\n"), "{request}");
            serve_body(stream, RULE_BODY).await;
        }
    });
    engine
        .select_group("download", "ready")
        .expect("select independent branch");
    timeout(Duration::from_secs(4), updates.recv())
        .await
        .expect("retry preceded the regular interval")
        .expect("same transport is usable through ready");
    engine
        .select_group("download", "waiting")
        .expect("select waiting branch again");
    let error = timeout(
        Duration::from_secs(3),
        engine.refresh_provider(ProviderSource::Rule, "r"),
    )
    .await
    .expect("guarded refresh completed")
    .expect_err("selected fallback cannot refresh the cache");
    assert_eq!(error.code(), "provider-route-unavailable");
    assert_eq!(
        fs::read_to_string(base.join("rules.yaml")).expect("rule cache"),
        RULE_BODY
    );
    assert_eq!(engine.config().rule_providers["r"].rule_count, 2);
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    server.shutdown();
    assert!(
        !proxy_peer.is_finished(),
        "expected only tunneled rule requests"
    );
    proxy_peer.abort();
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
    let (engine, server) = start(&config).await;
    resume();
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
        }
    });
    for _ in 0..5 {
        for source in [ProviderSource::Proxy, ProviderSource::Rule] {
            let error = timeout(
                Duration::from_secs(3),
                engine.refresh_provider(source, "remote"),
            )
            .await
            .expect("operation completed")
            .expect_err("invalid update");
            assert_eq!(error.code(), "provider-candidate-invalid");
        }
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
async fn dns_invalid_provider_snapshot_keeps_the_cache_and_retries() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let cache = directory.path().join("rules.txt");
    let geo = directory.path().join("GeoSite.dat");
    let valid_geo = include_bytes!("../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");
    fs::write(&geo, valid_geo).expect("seed GeoSite");
    fs::write(&cache, "old.test\n").expect("seed provider");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = origin.local_addr().expect("origin address");
    fs::write(&config, format!(r#"
mixed-port: 7890
dns:
  enable: false
  nameserver-policy: {{'geosite:geosite-test@cn': ['127.0.0.1']}}
rule-providers:
  remote: {{type: http, behavior: domain, format: text, url: 'http://{addr}/rules', proxy: DIRECT, path: rules.txt}}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#)).expect("write config");
    let (engine, server) = start(&config).await;
    resume();
    let origin = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = origin.accept().await.expect("GET");
            assert!(read_head(&mut stream).await.starts_with("GET /rules "));
            serve_body(stream, "new.test\n").await;
        }
    });
    let before = engine.rules();
    fs::write(&geo, [0xff]).expect("invalidate DNS GeoSite");
    let error = engine
        .refresh_provider(ProviderSource::Rule, "remote")
        .await
        .expect_err("reject snapshot");
    assert_eq!(error.code(), "provider-candidate-engine-invalid");
    assert_eq!(fs::read(&cache).expect("old cache"), b"old.test\n");
    assert_eq!(engine.rules(), before);
    fs::write(&geo, valid_geo).expect("restore GeoSite");
    engine
        .refresh_provider(ProviderSource::Rule, "remote")
        .await
        .expect("retry");
    assert_eq!(fs::read(cache).expect("new cache"), b"new.test\n");
    origin.await.expect("origin task");
    server.shutdown();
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
    let (engine, mut server) = start(&config).await;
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
    let mut queued = Box::pin(engine.refresh_provider(ProviderSource::Proxy, "remote"));
    tokio::select! { biased; result = &mut queued => panic!("early result {result:?}"), _ = tokio::task::yield_now() => {} }
    server
        .reload_prepared(prepared)
        .expect("retire old schedule");
    assert_eq!(
        timeout(Duration::from_secs(3), queued)
            .await
            .expect("queued request completed")
            .expect_err("retired request")
            .code(),
        "provider-refresh-retired"
    );
    let mut buf = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("old fetch closed")
            .expect("read EOF"),
        0
    );
    assert_eq!(
        fs::read_to_string(cache).expect("old cache"),
        "proxies: []\n"
    );
    assert!(!engine.knows_proxy("downloaded"));
}

#[tokio::test]
async fn manual_update_queued_during_scheduled_fetch_wins_and_stale_reload_fails() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let cache = directory.path().join("shared.txt");
    fs::write(&cache, "old.example\n").expect("seed rules");
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let address = origin.local_addr().expect("address");
    fs::write(&config, format!(r#"
mixed-port: 7890
rule-providers:
  shared: {{type: http, url: 'http://{address}/rules', path: shared.txt, behavior: domain, format: text, proxy: DIRECT, interval: 60}}
rules: ['RULE-SET,shared,REJECT', 'MATCH,DIRECT']
"#)).expect("config");
    let (engine, mut server) = start(&config).await;
    let mut stale = xudao_core::prepare_config(config.clone(), directory.path().to_owned())
        .await
        .expect("prepare reload");
    stale.loaded.config.inbounds[0].listen.set_port(0);
    let plain = stale.loaded.config.clone();
    advance_to_refresh().await;
    timeout(Duration::from_secs(5), async {
        let (mut scheduled, _) = origin.accept().await.expect("scheduled request");
        read_head(&mut scheduled).await;
        let mut manual = Box::pin(engine.refresh_provider(ProviderSource::Rule, "shared"));
        // Poll until the receiver has the manual request, while the first GET
        // still waits for its response. An early acknowledgement is a failure.
        tokio::select! { biased; result = &mut manual => panic!("early result {result:?}"), _ = tokio::task::yield_now() => {} }
        serve_body(scheduled, "scheduled.example\nsecond.example\n").await;
        let (mut second, _) = origin.accept().await.expect("manual GET");
        read_head(&mut second).await;
        assert_eq!(engine.config().rule_providers["shared"].rule_count, 2);
        assert_eq!(fs::read_to_string(&cache).expect("scheduled cache"), "scheduled.example\nsecond.example\n");
        serve_body(second, "final.example\nfinal2.example\nfinal3.example\n").await;
        manual.await.expect("manual commit");
        assert_eq!(engine.config().rule_providers["shared"].rule_count, 3);
        for result in [server.reload_prepared(stale), server.reload(plain)] {
            assert!(result.expect_err("stale load rejected").to_string().contains("provider-cache-conflict"));
        }
        assert_eq!(engine.config().rule_providers["shared"].rule_count, 3);
        assert_eq!(fs::read_to_string(cache).expect("manual cache"), "final.example\nfinal2.example\nfinal3.example\n");
    }).await.expect("both operations completed");
}

#[tokio::test]
async fn file_poll_consumes_only_the_changed_provider_and_reconciles_membership() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let nodes = directory.path().join("nodes.yaml");
    let rules = directory.path().join("peer.txt");
    fs::write(&nodes, "proxies: [{name: original, type: direct}]\n").expect("nodes");
    fs::write(&rules, "old.example\n").expect("rules");
    fs::write(
        &config,
        r#"
mixed-port: 7890
proxy-providers:
  shared: {type: file, path: nodes.yaml, interval: 60}
rule-providers:
  shared: {type: file, path: peer.txt, behavior: domain, format: text}
proxy-groups:
  - {name: exit, type: select, use: [shared]}
rules: ['RULE-SET,shared,exit', 'MATCH,DIRECT']
"#,
    )
    .expect("config");
    let (engine, _server) = start(&config).await;
    engine.select_group("exit", "original").expect("selection");
    engine.health().record("original", Some(25));
    fs::write(&rules, "bad peer contents\n").expect("unrelated file edit");
    let replacement = "proxies: [{name: replacement, type: direct}]\n";
    fs::write(&nodes, replacement).expect("file rotation");
    advance_to_refresh().await;
    timeout(Duration::from_secs(3), async {
        while !engine.knows_proxy("replacement") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("scheduled file update applied");
    assert_eq!(engine.group_now("exit").as_deref(), Some("replacement"));
    assert!(!engine.knows_proxy("original"));
    assert!(engine.health().get("original").is_none());
    assert_eq!(engine.config().rule_providers["shared"].rule_count, 1);
    assert_eq!(
        fs::read_to_string(&nodes).expect("operator file"),
        replacement
    );
    let snapshot = engine.config();
    let error = engine
        .refresh_provider(ProviderSource::Rule, "shared")
        .await
        .expect_err("invalid file");
    assert_eq!(error.code(), "provider-candidate-invalid");
    assert!(Arc::ptr_eq(&snapshot, &engine.config()));
    assert_eq!(
        fs::read_to_string(&rules).expect("operator file"),
        "bad peer contents\n"
    );
    engine
        .refresh_provider(ProviderSource::Proxy, "shared")
        .await
        .expect("unchanged file");
    assert!(Arc::ptr_eq(&snapshot, &engine.config()));
}

#[tokio::test]
async fn live_provider_health_probes_follow_rotated_lazy_membership() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let nodes = directory.path().join("nodes.yaml");
    let health = TcpListener::bind("127.0.0.1:0").await.expect("health peer");
    let address = health.local_addr().expect("address");
    fs::write(&nodes, "proxies: [{name: old, type: direct}]\n").expect("seed nodes");
    fs::write(
        &config,
        format!(
            r#"
mixed-port: 7890
proxy-providers:
  local:
    type: file
    path: nodes.yaml
    health-check: {{enable: true, lazy: true, url: 'http://{address}/check', interval: 3600}}
rules: ['MATCH,DIRECT']
"#
        ),
    )
    .expect("config");
    let (engine, _server) = start(&config).await;
    resume();
    timeout(Duration::from_secs(5), async {
        assert!(engine.health_entry("old").is_none());
        let (mut old, _) = health.accept().await.expect("first-use probe");
        read_head(&mut old).await;
        fs::write(&nodes, "proxies: [{name: new, type: direct}]\n").expect("rotate nodes");
        engine
            .refresh_provider(ProviderSource::Proxy, "local")
            .await
            .expect("update membership");
        assert_eq!(old.read(&mut [0u8; 1]).await.expect("retired probe"), 0);
        let (mut new, _) = health.accept().await.expect("activated replacement probe");
        read_head(&mut new).await;
        serve_body(new, "").await;
        while !engine
            .health()
            .get("new")
            .is_some_and(|entry| entry.alive && entry.delay.is_some())
        {
            tokio::task::yield_now().await;
        }
        assert!(engine.health().get("old").is_none());
        assert_eq!(engine.config().proxy_providers["local"].nodes, ["new"]);
    })
    .await
    .expect("provider health operations completed");
}

#[tokio::test]
async fn conflicting_subscriptions_validate_against_the_last_commit() {
    let directory = tempfile::tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let seed = "proxies: []\n";
    for name in ["a", "b"] {
        fs::write(directory.path().join(name), seed).expect("seed");
    }
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let address = origin.local_addr().expect("origin address");
    fs::write(
        &config,
        format!(
            r#"
mixed-port: 7890
proxy-providers:
  a: {{type: http, url: 'http://{address}/a', path: a}}
  b: {{type: http, url: 'http://{address}/b', path: b}}
rules: ['MATCH,DIRECT']
"#
        ),
    )
    .expect("config");
    let (engine, server) = start(&config).await;
    resume();
    timeout(Duration::from_secs(5), async {
        let serve = async {
            for _ in 0..2 {
                let (mut stream, _) = origin.accept().await.expect("download");
                read_head(&mut stream).await;
                serve_body(stream, PROXY_BODY).await;
            }
        };
        let (a, b, ()) = tokio::join!(
            engine.refresh_provider(ProviderSource::Proxy, "a"),
            engine.refresh_provider(ProviderSource::Proxy, "b"),
            serve
        );
        let (winner, loser, error) = match (a, b) {
            (Ok(()), Err(error)) => ("a", "b", error),
            (Err(error), Ok(())) => ("b", "a", error),
            result => panic!("expected exactly one commit, got {result:?}"),
        };
        assert_eq!(error.code(), "provider-candidate-invalid");
        assert_eq!(
            fs::read_to_string(directory.path().join(winner)).expect("accepted cache"),
            PROXY_BODY
        );
        assert_eq!(
            fs::read_to_string(directory.path().join(loser)).expect("rejected cache"),
            seed
        );
        let active = engine.config();
        assert_eq!(active.proxy_providers[winner].nodes, ["downloaded"]);
        assert!(active.proxy_providers[loser].nodes.is_empty());
        server.shutdown();
        drop(origin);
        let restart = Engine::new(load_for_test(&config)).expect("restart offline");
        assert_eq!(restart.config().proxy_providers, active.proxy_providers);
    })
    .await
    .expect("both refreshes completed");
}
