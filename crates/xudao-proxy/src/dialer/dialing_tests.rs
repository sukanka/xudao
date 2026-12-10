use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::net::TcpListener;

use super::*;

fn tcp_socket() -> Socket {
    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket")
}

#[test]
fn keep_alive_stays_disabled_without_a_policy() {
    let socket = tcp_socket();
    apply_tcp_options(&socket, TcpOptions::default()).expect("socket options");
    assert!(!socket.keepalive().expect("keepalive"));
    assert!(socket.tcp_nodelay().expect("nodelay"));
}

#[test]
fn keep_alive_uses_configured_idle_and_interval() {
    let socket = tcp_socket();
    let tcp = TcpOptions::new(
        false,
        Some(KeepAliveOptions::new(
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(15)),
        )),
    );
    apply_tcp_options(&socket, tcp).expect("socket options");
    assert!(socket.keepalive().expect("keepalive"));
}

#[test]
fn keep_alive_uses_os_defaults_when_values_are_unset() {
    let socket = tcp_socket();
    let tcp = TcpOptions::new(false, Some(KeepAliveOptions::new(None, None)));
    apply_tcp_options(&socket, tcp).expect("socket options");
    assert!(socket.keepalive().expect("keepalive"));
}

#[tokio::test]
async fn sequential_and_parallel_modes_skip_a_refused_address() {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe");
    let port = probe.local_addr().expect("probe address").port();
    // Release the IPv4 address so the first attempt is refused, then serve the
    // same port from a different loopback address.
    drop(probe);
    let listener = TcpListener::bind(("127.0.0.2", port))
        .await
        .expect("listener");
    let addresses = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
    ];
    let sockets = OutboundSockets::default();

    for concurrent in [false, true] {
        let tcp = TcpOptions::new(concurrent, None);
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = if concurrent {
            dial_parallel(&addresses, port, None, &sockets, tcp, deadline).await
        } else {
            dial_dual_stack(&addresses, port, None, &sockets, tcp, deadline).await
        }
        .expect("a reachable address should connect");
        assert_eq!(
            stream.peer_addr().expect("peer address").ip(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
        );
        listener.accept().await.expect("accept");
    }
}

#[tokio::test]
async fn dual_stack_races_both_address_families() {
    let Ok(probe) = TcpListener::bind("[::1]:0").await else {
        // IPv6 is unavailable in this environment; the IPv4-only paths above
        // already cover the fallback behavior.
        return;
    };
    let port = probe.local_addr().expect("probe address").port();
    drop(probe);
    let listener = TcpListener::bind(("::1", port)).await.expect("listener");
    let addresses = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let sockets = OutboundSockets::default();
    let tcp = TcpOptions::new(false, None);
    let deadline = Instant::now() + Duration::from_secs(5);

    let stream = dial_dual_stack(&addresses, port, None, &sockets, tcp, deadline)
        .await
        .expect("the reachable IPv6 address should connect");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    listener.accept().await.expect("accept");
}

#[tokio::test]
async fn an_empty_address_list_is_rejected() {
    let addresses: [IpAddr; 0] = [];
    let sockets = OutboundSockets::default();
    let result = dial_dual_stack(
        &addresses,
        443,
        None,
        &sockets,
        TcpOptions::default(),
        Instant::now(),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Connect(_))));
}
