#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

const CLI: &str = env!("CARGO_BIN_EXE_xudao");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(config: &Path, directory: &Path, api: SocketAddr) -> Daemon {
    let log = fs::File::create(directory.join("daemon.log")).expect("create daemon log");
    let mut daemon = Daemon(
        Command::new(CLI)
            .env("RUST_LOG", "error")
            .stdout(log.try_clone().expect("capture stdout"))
            .stderr(log)
            .arg("run")
            .arg("-f")
            .arg(config)
            .arg("-d")
            .arg(directory)
            .spawn()
            .expect("start CLI"),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(api).is_err() {
        assert!(daemon.0.try_wait().expect("child status").is_none());
        assert!(Instant::now() < deadline, "controller startup timed out");
        thread::sleep(Duration::from_millis(10));
    }
    daemon
}

fn signal(daemon: &Daemon, name: &str) {
    assert!(
        Command::new("kill")
            .args([name, &daemon.0.id().to_string()])
            .status()
            .expect("signal daemon")
            .success()
    );
}

fn stop(mut daemon: Daemon) {
    signal(&daemon, "-TERM");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = daemon.0.try_wait().expect("wait for checkpoint") {
            assert!(status.success(), "daemon exit {status}");
            break;
        }
        assert!(Instant::now() < deadline, "daemon shutdown timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

fn controller(api: SocketAddr, method: &str, body: &str) -> serde_json::Value {
    let mut stream = TcpStream::connect(api).expect("controller");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("deadline");
    write!(stream, "{method} /proxies/Manual HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).expect("request");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).expect("response");
    let (headers, body) = reply.split_once("\r\n\r\n").expect("HTTP response");
    assert!(headers.starts_with("HTTP/1.1 200"), "{headers}");
    serde_json::from_str(body).expect("controller JSON")
}

#[test]
fn cli_check_restart_and_sighup_use_explicit_data_directory() {
    let source = tempfile::tempdir().expect("config directory");
    let data = tempfile::tempdir().expect("state directory");
    let config = source.path().join("profile.yaml");
    let api = TcpListener::bind("127.0.0.1:0").expect("reserve controller");
    let address = api.local_addr().expect("controller port");
    let inbound = TcpListener::bind("127.0.0.1:0").expect("reserve inbound");
    let port = inbound.local_addr().expect("inbound port").port();
    let yaml = format!(
        "port: {port}\nexternal-controller: '{address}'\nprofile: {{store-selected: true}}\nproxy-groups: [{{name: Manual, type: select, proxies: [DIRECT, REJECT]}}]\nrules: ['MATCH,Manual']\n"
    );
    fs::write(&config, &yaml).expect("write fixture");
    assert!(
        Command::new(CLI)
            .arg("check")
            .arg("-d")
            .arg(data.path())
            .arg("-f")
            .arg(&config)
            .status()
            .expect("check")
            .success()
    );
    assert!(!data.path().join("profile").exists());
    drop((api, inbound));
    let daemon = start(&config, data.path(), address);
    controller(address, "PUT", r#"{"name":"reject"}"#);
    stop(daemon);
    let selected = data.path().join("profile/selected.json");
    let saved = fs::read(&selected).expect("saved choice");
    assert!(!data.path().join("profile/fake-ip.json").exists());
    assert!(!source.path().join("profile").exists());

    // A failed candidate without the saved member must leave it available for rollback.
    let occupied = TcpListener::bind(address).expect("occupy controller");
    fs::write(&config, yaml.replace("[DIRECT, REJECT]", "[DIRECT]")).expect("write candidate");
    let failed = Command::new(CLI)
        .args(["run", "-f"])
        .arg(&config)
        .arg("-d")
        .arg(data.path())
        .output()
        .expect("run candidate");
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("failed to start API server"));
    assert_eq!(fs::read(&selected).expect("retained choice"), saved);
    drop(occupied);
    fs::write(&config, &yaml).expect("restore original config");
    let daemon = start(&config, data.path(), address);
    assert_eq!(controller(address, "GET", "")["now"], "REJECT");

    fs::write(
        &config,
        format!("{yaml}rule-providers:\n  ads: {{type: http, header: sensitive-header}}\n"),
    )
    .expect("write malformed reload");
    signal(&daemon, "-HUP");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = fs::read_to_string(data.path().join("daemon.log")).expect("read daemon log");
        if log.contains("configuration reload failed") && log.ends_with('\n') {
            assert!(!log.contains("sensitive-header"));
            assert!(log.contains("at line ") && log.contains("[config-parse]"));
            break;
        }
        assert!(Instant::now() < deadline, "missing reload diagnostic");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(controller(address, "GET", "")["now"], "REJECT");

    fs::write(
        &config,
        yaml.replace(
            "[DIRECT, REJECT]",
            "[REJECT, DIRECT], default-selected: DIRECT",
        ),
    )
    .expect("write reload fixture");
    signal(&daemon, "-HUP");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let group = controller(address, "GET", "");
        if group["all"][0] == "REJECT" {
            assert_eq!(group["now"], "REJECT");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SIGHUP did not publish the changed group"
        );
        thread::sleep(Duration::from_millis(10));
    }
    stop(daemon);
}
