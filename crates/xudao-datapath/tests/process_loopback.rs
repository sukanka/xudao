//! Loopback integration test for the Linux SOCK_DIAG/`/proc` resolver.
//!
//! These tests run unprivileged: exact SOCK_DIAG lookups of the test's own
//! sockets need no capability and `/proc` readability is the normal same-UID
//! case.

#![cfg(target_os = "linux")]

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::thread;

use xudao_datapath::process::{
    LinuxProcessResolver, ProcessProtocol, ProcessQuery, ProcessResolver,
};

fn current_uid() -> u32 {
    std::fs::metadata("/proc/self")
        .expect("read /proc/self metadata")
        .uid()
}

fn current_comm() -> Option<String> {
    std::fs::read_to_string("/proc/self/comm")
        .ok()
        .map(|name| name.trim_end().to_string())
}

#[test]
fn resolves_a_loopback_tcp_client_to_uid_and_process() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
    let listener_addr = listener.local_addr().expect("listener address");
    let accept = thread::spawn(move || {
        let (stream, _peer) = listener.accept().expect("accept client");
        stream
    });
    let client = TcpStream::connect(listener_addr).expect("connect client");
    let client_local = client.local_addr().expect("client local address");
    let client_remote = client.peer_addr().expect("client remote address");
    assert_eq!(client_remote, listener_addr);
    let accepted = accept.join().expect("accept thread");
    assert!(accepted.peer_addr().is_ok(), "accepted socket is connected");

    let resolver = LinuxProcessResolver::new();
    let metadata = resolver
        .resolve(ProcessQuery {
            protocol: ProcessProtocol::Tcp,
            client_local,
            client_remote,
            need_process: true,
        })
        .expect("client socket metadata");
    assert_eq!(metadata.uid, current_uid());
    if let Some(pid) = metadata.pid {
        assert_eq!(pid, std::process::id());
    }
    if let Some(name) = metadata.name.as_deref() {
        assert_eq!(Some(name), current_comm().as_deref());
    }
    drop(accepted);
    drop(client);
}

#[test]
fn resolves_a_connected_loopback_udp_client() {
    let server = UdpSocket::bind(("127.0.0.1", 0)).expect("bind server");
    let server_addr = server.local_addr().expect("server address");
    let client = UdpSocket::bind(("127.0.0.1", 0)).expect("bind client");
    client.connect(server_addr).expect("connect udp client");
    let client_local = client.local_addr().expect("client local address");
    client.send(b"xudao").expect("send datagram");

    let resolver = LinuxProcessResolver::new();
    let metadata = resolver
        .resolve(ProcessQuery {
            protocol: ProcessProtocol::Udp,
            client_local,
            client_remote: server_addr,
            need_process: false,
        })
        .expect("udp client socket metadata");
    assert_eq!(metadata.uid, current_uid());
    assert_eq!(metadata.pid, None);
    // UID-only lookups must not touch /proc.
    assert!(metadata.name.is_none());
    assert!(metadata.path.is_none());
    drop(client);
    drop(server);
}
