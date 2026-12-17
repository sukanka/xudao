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

#[tokio::test(start_paused = true)]
async fn resolution_timeout_is_a_temporary_dns_error() {
    struct StalledResolver;

    #[async_trait]
    impl HostResolver for StalledResolver {
        async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
            std::future::pending().await
        }

        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            unreachable!()
        }
    }

    let dialer = Dialer::new(None, Some(Arc::new(StalledResolver)));
    let error = dialer
        .resolve_proxy_addresses("node.test", 443)
        .await
        .unwrap_err();
    assert!(error.is_transient_transport());
    assert!(matches!(
        error,
        ProxyError::Dns { context, source, temporary: true }
            if context.contains("node.test") && source.is::<tokio::time::error::Elapsed>()
    ));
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
            dial_dual_stack(&addresses, port, None, &sockets, tcp, deadline, false).await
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

    let stream = dial_dual_stack(&addresses, port, None, &sockets, tcp, deadline, false)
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
        false,
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Connect(_))));
}

#[test]
fn proxy_attempt_budget_is_fair_and_bounded() {
    assert_eq!(
        sequential_attempt_budget(Duration::from_secs(10), 2),
        Duration::from_secs(2)
    );
    assert_eq!(
        sequential_attempt_budget(Duration::from_secs(10), 8),
        Duration::from_millis(1250)
    );
    assert_eq!(
        sequential_attempt_budget(Duration::from_secs(10), 20),
        Duration::from_secs(1)
    );
    assert_eq!(
        sequential_attempt_budget(Duration::from_millis(1500), 4),
        Duration::from_secs(1)
    );
    assert_eq!(
        sequential_attempt_budget(Duration::from_millis(500), 4),
        Duration::from_millis(500)
    );
    assert_eq!(
        sequential_attempt_budget(Duration::from_secs(10), 1),
        Duration::from_secs(10)
    );
    assert!(sequential_attempt_budget(Duration::ZERO, 3).is_zero());
}

#[test]
fn duplicate_proxy_addresses_are_removed_in_order() {
    let mut addresses = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    dedupe_addresses(&mut addresses);
    assert_eq!(
        addresses,
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ]
    );

    let mut pair = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    dedupe_addresses(&mut pair);
    assert_eq!(pair, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
}

#[tokio::test]
async fn sequential_proxy_dial_stops_when_the_deadline_is_gone() {
    let addresses = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let result = dial_sequential(
        &addresses,
        1,
        None,
        &OutboundSockets::default(),
        TcpOptions::new(false, None),
        Instant::now(),
        true,
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Connect(_))));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_server_sequential_dial_retries_a_stalled_same_family_address() {
    use tokio::net::{TcpSocket, TcpStream};

    struct FixedResolver(Vec<IpAddr>);

    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }

        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            unreachable!()
        }
    }

    // A zero-backlog listener queues one completed connection. Keeping that
    // slot filled makes Linux drop further SYNs, so the first loopback address
    // stalls without any external network or a real black hole route.
    let stalled = TcpSocket::new_v4().expect("stalled socket");
    stalled
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind stalled");
    let stalled = stalled.listen(0).expect("listen stalled");
    let port = stalled.local_addr().expect("port").port();
    let good = TcpListener::bind(("127.0.0.2", port))
        .await
        .expect("listener");
    let filler = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("filler connection fills the accept queue");

    let dialer = Dialer::new(
        None,
        Some(Arc::new(FixedResolver(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ]))),
    )
    .with_tcp_options(TcpOptions::new(false, None));
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_proxy_server("proxy.test", port),
    )
    .await
    .expect("dial should finish")
    .expect("the second address should be tried after the first stalls");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );
    good.accept().await.expect("accept");
    drop(filler);
    drop(stalled);
}
