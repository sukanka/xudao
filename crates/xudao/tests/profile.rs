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
    let mut daemon = Daemon(
        Command::new(CLI)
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

fn stop(mut daemon: Daemon) {
    assert!(
        Command::new("kill")
            .args(["-TERM", &daemon.0.id().to_string()])
            .status()
            .expect("signal daemon")
            .success()
    );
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
fn cli_check_and_sigterm_restart_use_explicit_data_directory() {
    let source = tempfile::tempdir().expect("config directory");
    let data = tempfile::tempdir().expect("state directory");
    let config = source.path().join("profile.yaml");
    let api = TcpListener::bind("127.0.0.1:0").expect("reserve controller");
    let address = api.local_addr().expect("controller port");
    let inbound = TcpListener::bind("127.0.0.1:0").expect("reserve inbound");
    let port = inbound.local_addr().expect("inbound port").port();
    fs::write(&config, format!("port: {port}\nexternal-controller: '{address}'\nprofile: {{store-selected: true}}\nproxy-groups: [{{name: Manual, type: select, proxies: [DIRECT, REJECT]}}]\nrules: ['MATCH,Manual']\n")).expect("write fixture");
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
    assert!(data.path().join("profile/selected.json").is_file());
    assert!(!data.path().join("profile/fake-ip.json").exists());
    assert!(!source.path().join("profile").exists());
    let daemon = start(&config, data.path(), address);
    assert_eq!(controller(address, "GET", "")["now"], "REJECT");
    stop(daemon);
}
