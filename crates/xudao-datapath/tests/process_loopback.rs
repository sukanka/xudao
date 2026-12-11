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
    assert!(
        client_remote == listener_addr,
        "client connects to the listener"
    );
    let accepted = accept.join().expect("accept thread");
    assert!(accepted.peer_addr().is_ok(), "accepted socket is connected");

    let resolver = LinuxProcessResolver::new();
    let query = ProcessQuery {
        protocol: ProcessProtocol::Tcp,
        client_local,
        client_remote,
        need_process: true,
    };
    let metadata = resolver.resolve(query).expect("client socket metadata");
    assert!(metadata.uid == current_uid(), "client UID");
    let exe = std::env::current_exe().expect("test executable");
    assert!(
        metadata.pid == Some(std::process::id()),
        "verified client PID"
    );
    assert!(
        metadata.path.as_deref() == exe.to_str(),
        "verified executable path"
    );
    assert!(
        metadata.name.as_deref() == exe.file_name().and_then(|n| n.to_str()),
        "executable basename"
    );
    // A second visible holder makes the same live socket ambiguous even after a successful lookup.
    let input = std::os::fd::OwnedFd::from(client.try_clone().expect("clone client"));
    let mut child = std::process::Command::new("cat")
        .stdin(std::process::Stdio::from(input))
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("start second holder");
    let shared = resolver.resolve(query);
    child.kill().expect("stop second holder");
    child.wait().expect("reap second holder");
    let shared = shared.expect("shared socket UID");
    assert!(
        shared.uid == current_uid()
            && shared.pid.is_none()
            && shared.name.is_none()
            && shared.path.is_none(),
        "shared holder must be UID-only"
    );
    drop(accepted);
    drop(client);
}

#[test]
fn wildcard_udp_cannot_identify_a_forwarded_or_shared_source() {
    use socket2::{Domain, Socket, Type};
    let bind = |port| {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("socket");
        sock.set_reuse_port(true).expect("reuseport");
        sock.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], port)).into())
            .expect("bind");
        UdpSocket::from(sock)
    };
    let first = bind(0);
    let port = first.local_addr().expect("local port").port();
    let resolver = LinuxProcessResolver::new();
    let mut query = ProcessQuery {
        protocol: ProcessProtocol::Udp,
        client_local: ([192, 0, 2, 123], port).into(),
        client_remote: ([127, 0, 0, 1], 9).into(),
        need_process: false,
    };
    assert!(
        resolver.resolve(query).is_none(),
        "nonlocal source colliding with wildcard port"
    );
    query.client_local = ([127, 0, 0, 1], port).into();
    assert!(
        resolver.resolve(query).is_some(),
        "unique local unconnected socket"
    );
    let second = bind(port);
    assert!(
        resolver.resolve(query).is_none(),
        "multiple plausible local senders"
    );
    drop(second);
    let dual_stack = Socket::new(Domain::IPV6, Type::DGRAM, None).expect("IPv6 socket");
    dual_stack.set_only_v6(false).expect("dual stack");
    dual_stack.set_reuse_port(true).expect("reuseport");
    dual_stack
        .bind(&std::net::SocketAddr::from(([0u16; 8], port)).into())
        .expect("bind shared port");
    assert!(
        resolver.resolve(query).is_none(),
        "plausible wildcard sender in each UDP table"
    );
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
    // UID-only lookups do not inspect process descriptors.
    assert!(metadata.name.is_none());
    assert!(metadata.path.is_none());
    drop(client);
    assert!(
        resolver
            .resolve(ProcessQuery {
                protocol: ProcessProtocol::Udp,
                client_local,
                client_remote: server_addr,
                need_process: false
            })
            .is_none(),
        "closed tuple must not return cached identity"
    );
    drop(server);
}
