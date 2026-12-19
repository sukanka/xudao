use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const BINARY: &str = env!("CARGO_BIN_EXE_xudao");
const PROXY: &str = "/providers/proxies/shared";
const RULE: &str = "/providers/rules/shared";
const AUTH: &str = "Authorization: Bearer dashboard-test\r\n";

struct Daemon(Child);

impl Daemon {
    async fn start(config: &Path, api: SocketAddr) -> Self {
        let mut daemon = Self(
            Command::new(BINARY)
                .arg("run")
                .arg("-f")
                .arg(config)
                .stdout(Stdio::null())
                .spawn()
                .expect("start daemon"),
        );
        timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    daemon.0.try_wait().expect("poll daemon").is_none(),
                    "daemon exited during startup"
                );
                if TcpStream::connect(api).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("controller bound");
        daemon
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn check(config: &Path) {
    let output = Command::new(BINARY)
        .arg("check")
        .arg("-f")
        .arg(config)
        .output()
        .expect("run config check");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn request(api: SocketAddr, method: &str, path: &str, auth: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(api)
        .await
        .expect("connect to controller");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("send request");
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .await
        .expect("read response");
    let (head, body) = reply.split_once("\r\n\r\n").expect("response headers");
    let status = head
        .split_whitespace()
        .nth(1)
        .expect("response status")
        .parse()
        .expect("status code");
    (status, body.into())
}

async fn get(api: SocketAddr, path: &str) -> Value {
    let (status, body) = request(api, "GET", path, AUTH).await;
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).expect("controller JSON")
}

async fn download_request(origin: &TcpListener) -> TcpStream {
    let (mut stream, _) = origin.accept().await.expect("accept download");
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 8192);
        headers.push(stream.read_u8().await.expect("request byte"));
    }
    assert!(headers.starts_with(b"GET /rule?token=test-origin-secret HTTP/1.1\r\n"));
    stream
}

async fn http_update(
    api: SocketAddr,
    origin: &TcpListener,
    body: &str,
    expected_active: usize,
) -> (u16, String) {
    let put = tokio::spawn(async move { request(api, "PUT", RULE, AUTH).await });
    let mut stream = download_request(origin).await;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .expect("response header");
    stream
        .write_all(&body.as_bytes()[..1])
        .await
        .expect("partial body");
    assert_eq!(get(api, RULE).await["ruleCount"], expected_active);
    assert!(!put.is_finished(), "PUT acknowledged a partial response");
    stream
        .write_all(&body.as_bytes()[1..])
        .await
        .expect("complete response");
    put.await.expect("PUT finished")
}

#[tokio::test]
async fn authenticated_put_waits_for_publication_and_restart_reads_last_good_cache() {
    timeout(Duration::from_secs(20), async {
        let directory = tempfile::tempdir().expect("data directory");
        let config = directory.path().join("config.yaml");
        let nodes = directory.path().join("nodes.yaml");
        let cache = directory.path().join("rules.txt");
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
        let address = origin.local_addr().expect("origin address");
        let controller = TcpListener::bind("127.0.0.1:0").await.expect("reserve controller");
        let api = controller.local_addr().expect("controller address");
        let inbound = TcpListener::bind("127.0.0.1:0").await.expect("reserve inbound");
        let port = inbound.local_addr().expect("inbound address").port();
        fs::write(&nodes, "proxies: [{name: before, type: direct}]\n").expect("seed nodes");
        fs::write(&cache, "198.51.100.0/24\n").expect("seed rules");
        fs::write(&config, format!(r#"
port: {port}
external-controller: '{api}'
secret: dashboard-test
proxy-providers:
  shared: {{type: file, path: nodes.yaml}}
rule-providers:
  shared: {{type: http, proxy: DIRECT, interval: 0, url: 'http://{address}/rule?token=test-origin-secret', path: rules.txt, behavior: ipcidr, format: text}}
proxy-groups:
  - {{name: exit, type: select, use: [shared]}}
rules: ['RULE-SET,shared,REJECT', 'MATCH,exit']
"#)).expect("write configuration");
        check(&config);
        drop((controller, inbound));
        let daemon = Daemon::start(&config, api).await;
        let valid_file = "proxies: [{name: after, type: direct}]\n";
        fs::write(&nodes, valid_file).expect("rotate operator file");
        for path in [RULE, PROXY] {
            assert_eq!(request(api, "PUT", path, "").await.0, 401);
            assert_eq!(request(api, "PUT", path, "Authorization: Bearer wrong\r\n").await.0, 401);
            let (status, body) = request(api, "PUT", &path.replace("shared", "missing"), AUTH).await;
            assert_eq!(status, 404);
            assert_eq!(serde_json::from_str::<Value>(&body).expect("error JSON")["code"], "provider-not-found");
        }
        assert_eq!(get(api, PROXY).await["proxies"][0]["name"], "before");
        assert_eq!(request(api, "PUT", "/providers/proxies/SHARED", AUTH).await, (204, String::new()));
        assert_eq!(get(api, PROXY).await["proxies"][0]["name"], "after");
        assert_eq!(get(api, "/proxies/exit").await["now"], "after");
        fs::write(&nodes, "proxies: [\n").expect("invalid operator file");
        let (status, body) = request(api, "PUT", PROXY, AUTH).await;
        assert_eq!(status, 422);
        assert_eq!(serde_json::from_str::<Value>(&body).expect("error JSON")["code"], "provider-candidate-invalid");
        assert_eq!(get(api, PROXY).await["proxies"][0]["name"], "after");
        let accepted = "127.0.0.1/32\n203.0.113.0/24\n";
        assert_eq!(http_update(api, &origin, accepted, 1).await, (204, String::new()));
        assert_eq!(fs::read_to_string(&cache).expect("committed cache"), accepted);
        let metadata = fs::metadata(&cache).expect("cache metadata");
        assert_eq!(http_update(api, &origin, accepted, 2).await, (204, String::new()));
        use std::os::unix::fs::MetadataExt;
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&cache).expect("unchanged cache").ino(), metadata.ino());
        let (status, error) = http_update(api, &origin, "private-invalid-payload\n", 2).await;
        assert_eq!(status, 422);
        assert_eq!(serde_json::from_str::<Value>(&error).expect("error JSON")["code"], "provider-candidate-invalid");
        assert!(!error.contains("private-invalid-payload") && !error.contains("test-origin-secret"));
        assert_eq!(get(api, RULE).await["ruleCount"], 2);
        assert_eq!(fs::read_to_string(&cache).expect("last good cache"), accepted);
        assert_eq!(fs::read_to_string(&nodes).expect("operator file"), "proxies: [\n");
        drop((daemon, origin));
        fs::write(&nodes, valid_file).expect("restore operator file for restart");
        check(&config);
        let _restarted = Daemon::start(&config, api).await;
        assert_eq!(get(api, RULE).await["ruleCount"], 2);
        assert_eq!(get(api, "/proxies/exit").await["all"], serde_json::json!(["after"]));
    }).await.expect("controller and restart completed");
}

async fn serve(origin: &TcpListener, header: &str, body: &str) {
    let mut stream = download_request(origin).await;
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{header}Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(reply.as_bytes())
        .await
        .expect("response header");
    stream
        .write_all(body.as_bytes())
        .await
        .expect("response body");
}

async fn proxy_update(
    api: SocketAddr,
    origin: &TcpListener,
    header: &str,
    body: &str,
) -> (u16, String) {
    let put =
        tokio::spawn(async move { request(api, "PUT", "/providers/proxies/sub", AUTH).await });
    serve(origin, header, body).await;
    put.await.expect("PUT finished")
}

#[tokio::test]
async fn subscription_metadata_tracks_direct_and_routed_http_providers() {
    timeout(Duration::from_secs(30), async {
        let first = "proxies: [{name: node, type: direct}]\n";
        let second = "proxies: [{name: node, type: direct}, {name: extra, type: direct}]\n";
        let responses = [
            ("Subscription-Userinfo: upload=11; download=22; total=1000; expire=1700000000\r\n", first),
            ("Subscription-Userinfo: upload=111; download=222; total=2000; expire=1700000500\r\n", first),
            ("Subscription-Userinfo: upload=111; download=222; total=2000; expire=1700000500\r\n", second),
            ("Subscription-Userinfo: upload=999; download=999; total=999; expire=1700000999\r\n", "proxies: [\n"),
            ("", first),
        ];
        let initial = serde_json::json!({"Upload": 11, "Download": 22, "Total": 1000, "Expire": 1_700_000_000u64});
        let updated = serde_json::json!({"Upload": 111, "Download": 222, "Total": 2000, "Expire": 1_700_000_500u64});
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
        let address = origin.local_addr().expect("origin address");
        for selector in ["", "proxy: DIRECT"] {
            let directory = tempfile::tempdir().expect("data directory");
            let config = directory.path().join("config.yaml");
            let controller = TcpListener::bind("127.0.0.1:0").await.expect("reserve controller");
            let api = controller.local_addr().expect("controller address");
            let inbound = TcpListener::bind("127.0.0.1:0").await.expect("reserve inbound");
            let port = inbound.local_addr().expect("inbound address").port();
            drop((controller, inbound));
            fs::write(&config, format!(r#"
port: {port}
external-controller: '{api}'
secret: dashboard-test
proxy-providers:
  sub:
    type: http
    path: sub.yaml
    url: 'http://{address}/rule?token=test-origin-secret'
    header: {{Authorization: 'Bearer header-secret'}}
    {selector}
proxy-groups:
  - {{name: exit, type: select, use: [sub]}}
rules: ['MATCH,exit']
"#)).expect("write configuration");
            let (daemon, ()) = tokio::join!(
                Daemon::start(&config, api),
                serve(&origin, responses[0].0, responses[0].1)
            );
            let list = get(api, "/providers/proxies").await;
            let detail = get(api, "/providers/proxies/sub").await;
            assert_eq!(list["providers"]["sub"]["subscriptionInfo"], initial);
            assert_eq!(detail["subscriptionInfo"], initial);
            assert_eq!(detail["proxies"][0]["name"], "node");
            assert!(!format!("{list}{detail}").contains("test-origin-secret"));
            assert!(!format!("{list}{detail}").contains("header-secret"));

            assert_eq!(proxy_update(api, &origin, responses[1].0, responses[1].1).await.0, 204);
            assert_eq!(get(api, "/providers/proxies/sub").await["subscriptionInfo"], updated);

            assert_eq!(proxy_update(api, &origin, responses[2].0, responses[2].1).await.0, 204);
            let detail = get(api, "/providers/proxies/sub").await;
            assert_eq!(detail["subscriptionInfo"], updated);
            assert_eq!(detail["proxies"].as_array().expect("proxies").len(), 2);
            assert_eq!(detail["proxies"][1]["name"], "extra");

            assert_eq!(proxy_update(api, &origin, responses[3].0, responses[3].1).await.0, 422);
            let detail = get(api, "/providers/proxies/sub").await;
            assert_eq!(detail["subscriptionInfo"], updated);
            assert_eq!(detail["proxies"].as_array().expect("proxies").len(), 2);

            assert_eq!(proxy_update(api, &origin, responses[4].0, responses[4].1).await.0, 204);
            let detail = get(api, "/providers/proxies/sub").await;
            assert!(detail.get("subscriptionInfo").is_none());
            assert!(get(api, "/providers/proxies").await["providers"]["sub"]
                .get("subscriptionInfo")
                .is_none());
            drop(daemon);
        }
    }).await.expect("subscription metadata regression completed");
}
