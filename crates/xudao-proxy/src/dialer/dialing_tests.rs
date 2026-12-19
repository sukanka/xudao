use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::net::TcpListener;

use super::*;

struct FixedResolver(Vec<IpAddr>);

#[async_trait]
impl HostResolver for FixedResolver {
    async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
        Ok(self.0.clone())
    }

    async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
        Ok(self.0.clone())
    }
}

fn test_dialer(addresses: Vec<IpAddr>, sockets: OutboundSockets) -> Dialer {
    Dialer::new(None, Some(Arc::new(FixedResolver(addresses))))
        .with_socket_policy(sockets)
        .with_tcp_options(TcpOptions::new(false, None))
}

#[cfg(target_os = "linux")]
fn counting_sockets() -> (OutboundSockets, Arc<AtomicUsize>) {
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    let sockets = OutboundSockets::default().with_egress_selector(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    });
    (sockets, attempts)
}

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
    // A bound socket without listen reserves the port and refuses connections.
    let refused = tokio::net::TcpSocket::new_v4().expect("refused socket");
    refused
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind refused");
    let port = refused.local_addr().expect("port").port();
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
            dial_dual_stack(
                &addresses,
                port,
                None,
                &sockets,
                tcp,
                deadline,
                SequentialPolicy {
                    fair_budget: false,
                    direct_recovery: false,
                },
            )
            .await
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
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        // IPv6 is unavailable in this environment; the IPv4-only paths above
        // already cover the fallback behavior.
        return;
    };
    let port = listener.local_addr().expect("listener address").port();
    let addresses = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let sockets = OutboundSockets::default();
    let tcp = TcpOptions::new(false, None);
    let deadline = Instant::now() + Duration::from_secs(5);

    let stream = dial_dual_stack(
        &addresses,
        port,
        None,
        &sockets,
        tcp,
        deadline,
        SequentialPolicy {
            fair_budget: false,
            direct_recovery: false,
        },
    )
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
        SequentialPolicy {
            fair_budget: false,
            direct_recovery: false,
        },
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

#[test]
fn sequential_budget_covers_proxy_and_ordinary_direct_only() {
    assert!(ResolveKind::ProxyServer.shares_sequential_budget());
    assert!(ResolveKind::Direct.shares_sequential_budget());
    assert!(!ResolveKind::ProxyTarget.shares_sequential_budget());
    assert!(!ResolveKind::DirectFamily(IpFamily::V4).shares_sequential_budget());
    assert!(!ResolveKind::DirectFamily(IpFamily::V6).shares_sequential_budget());
}

#[cfg(target_os = "linux")]
fn marked_local_egress(message: &'static str) -> ProxyError {
    ProxyError::Io(xudao_common::net::local_egress_error(
        io::ErrorKind::NetworkUnreachable,
        message,
    ))
}

#[cfg(target_os = "linux")]
fn is_marked_local_egress(error: &ProxyError) -> bool {
    matches!(
        error,
        ProxyError::Io(error) if xudao_common::net::is_local_egress_error(error)
    )
}

#[cfg(target_os = "linux")]
#[test]
fn dial_errors_prefer_permanent_then_transient_then_local() {
    let permanent = || ProxyError::Io(io::ErrorKind::PermissionDenied.into());
    let transient = || ProxyError::Io(io::ErrorKind::NetworkUnreachable.into());

    // A non-transient failure wins in either order.
    for errors in [
        [marked_local_egress("E_TUN_EGRESS: first"), permanent()],
        [permanent(), marked_local_egress("E_TUN_EGRESS: second")],
    ] {
        let mut last = None;
        for error in errors {
            remember_dial_error(&mut last, error);
        }
        let ProxyError::Io(error) = last.expect("error") else {
            panic!("expected an I/O error");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    // A genuine transient failure wins over a marked local one in either order.
    for errors in [
        [marked_local_egress("E_TUN_EGRESS: first"), transient()],
        [transient(), marked_local_egress("E_TUN_EGRESS: second")],
    ] {
        let mut last = None;
        for error in errors {
            remember_dial_error(&mut last, error);
        }
        assert!(!is_marked_local_egress(&last.expect("error")));
    }

    // With only local failures, the last one is returned.
    let mut last = None;
    remember_dial_error(&mut last, marked_local_egress("E_TUN_EGRESS: first"));
    remember_dial_error(&mut last, marked_local_egress("E_TUN_EGRESS: second"));
    let last = last.expect("error");
    assert!(is_marked_local_egress(&last));
    assert!(last.to_string().contains("second"));
}

#[cfg(target_os = "linux")]
#[test]
fn unmarked_network_unreachable_remains_a_genuine_transient() {
    let mut last = None;
    remember_dial_error(
        &mut last,
        ProxyError::Io(io::ErrorKind::NetworkUnreachable.into()),
    );
    let error = last.expect("error");
    assert!(error.is_transient_transport());
    assert!(!is_marked_local_egress(&error));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sequential_dial_keeps_a_genuine_failure_over_a_local_egress_marker() {
    let sockets = OutboundSockets::default().with_egress_selector(|remote| {
        if remote.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
            Err(xudao_common::net::local_egress_error(
                io::ErrorKind::NetworkUnreachable,
                "E_TUN_EGRESS: no usable default uplink",
            ))
        } else {
            Err(io::Error::from(io::ErrorKind::NetworkUnreachable))
        }
    });
    let addresses = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
    ];
    let error = dial_sequential(
        &addresses,
        1,
        None,
        &sockets,
        TcpOptions::new(false, None),
        Instant::now() + Duration::from_secs(5),
        SequentialPolicy {
            fair_budget: false,
            direct_recovery: false,
        },
    )
    .await
    .expect_err("both marked and genuine failures reject the dial");
    assert!(!is_marked_local_egress(&error));
    assert!(error.is_transient_transport());
}

#[tokio::test]
async fn sequential_dial_stops_when_the_deadline_is_gone() {
    let addresses = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let result = dial_sequential(
        &addresses,
        1,
        None,
        &OutboundSockets::default(),
        TcpOptions::new(false, None),
        Instant::now(),
        SequentialPolicy {
            fair_budget: true,
            direct_recovery: false,
        },
    )
    .await;
    let error = result.expect_err("zero budget must fail");
    assert!(matches!(
        error,
        ProxyError::Io(ref error) if error.kind() == io::ErrorKind::TimedOut
    ));
    assert!(error.is_transient_transport());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sequential_dial_skips_zero_budget_before_creating_a_socket() {
    let (sockets, attempts) = counting_sockets();
    let addresses = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let result = dial_sequential(
        &addresses,
        1,
        None,
        &sockets,
        TcpOptions::new(false, None),
        Instant::now(),
        SequentialPolicy {
            fair_budget: false,
            direct_recovery: false,
        },
    )
    .await;
    let error = result.expect_err("zero budget must fail");
    assert!(matches!(
        error,
        ProxyError::Io(ref error) if error.kind() == io::ErrorKind::TimedOut
    ));
    assert!(error.is_transient_transport());
    assert_eq!(attempts.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn parallel_dial_skips_zero_budget_before_creating_a_socket() {
    let (sockets, attempts) = counting_sockets();
    let addresses = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let result = dial_parallel(
        &addresses,
        1,
        None,
        &sockets,
        TcpOptions::new(true, None),
        Instant::now(),
    )
    .await;
    let error = result.expect_err("zero budget must fail");
    assert!(matches!(
        error,
        ProxyError::Io(ref error) if error.kind() == io::ErrorKind::TimedOut
    ));
    assert!(error.is_transient_transport());
    assert_eq!(attempts.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "linux")]
async fn stalled_listener() -> (TcpListener, tokio::net::TcpStream, u16) {
    use tokio::net::{TcpSocket, TcpStream};

    // A zero-backlog listener queues one completed connection. Keeping that
    // slot filled makes Linux drop further SYNs, so the first loopback address
    // stalls without any external network or a real black hole route.
    let stalled = TcpSocket::new_v4().expect("stalled socket");
    stalled
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind stalled");
    let stalled = stalled.listen(0).expect("listen stalled");
    let port = stalled.local_addr().expect("port").port();
    let filler = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("filler connection fills the accept queue");
    (stalled, filler, port)
}

#[cfg(target_os = "linux")]
async fn stalled_and_healthy_listeners() -> (TcpListener, TcpListener, u16, tokio::net::TcpStream) {
    let (stalled, filler, port) = stalled_listener().await;
    let good = TcpListener::bind(("127.0.0.2", port))
        .await
        .expect("listener");
    (stalled, good, port, filler)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_server_sequential_dial_retries_a_stalled_same_family_address() {
    let (stalled, good, port, filler) = stalled_and_healthy_listeners().await;
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        OutboundSockets::default(),
    );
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_sequential_dial_deduplicates_and_retries_after_a_stall() {
    let (stalled, good, port, filler) = stalled_and_healthy_listeners().await;
    let (sockets, attempts) = counting_sockets();
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        sockets,
    );
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_direct("direct.test", port),
    )
    .await
    .expect("dial should finish")
    .expect("the healthy address should connect after the first stalls");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );
    // The duplicated first address is dialed once, then the healthy one.
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    good.accept().await.expect("accept");
    drop(filler);
    drop(stalled);
}

#[tokio::test]
async fn direct_sequential_dial_skips_a_refused_address() {
    // A bound socket without listen reserves the port and refuses connections.
    let refused = tokio::net::TcpSocket::new_v4().expect("refused socket");
    refused
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind refused");
    let port = refused.local_addr().expect("port").port();
    let listener = TcpListener::bind(("127.0.0.2", port))
        .await
        .expect("listener");
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        OutboundSockets::default(),
    );
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_direct("direct.test", port),
    )
    .await
    .expect("dial should finish")
    .expect("the reachable address should connect");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );
    listener.accept().await.expect("accept");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_sequential_dial_ignores_an_egress_refusal() {
    let (stalled, filler, port) = stalled_listener().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let sockets = OutboundSockets::default().with_egress_selector(move |remote| {
        count.fetch_add(1, Ordering::SeqCst);
        if remote.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
            Ok(None)
        } else {
            // A policy failure with the refusal kind must not count as a TCP
            // refusal that would authorize a recovery attempt.
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "egress refusal",
            ))
        }
    });
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        sockets,
    );
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_direct("direct.test", port),
    )
    .await
    .expect("dial should finish")
    .expect_err("the egress refusal ends the dial");
    assert!(matches!(
        error,
        ProxyError::Io(ref error) if error.kind() == io::ErrorKind::ConnectionRefused
    ));
    // One stalled attempt, one egress refusal, and no third attempt.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(filler);
    drop(stalled);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_sequential_dial_recovers_a_slow_first_address() {
    let (stalled, filler, port) = stalled_listener().await;
    // Convert the zero-backlog listener so the egress hook can release its
    // queue right before the final attempt, with no wall-clock race.
    let stalled = stalled.into_std().expect("std stalled listener");
    stalled.set_nonblocking(true).expect("nonblocking");
    let stalled = Arc::new(stalled);
    let seen_first = Arc::new(AtomicBool::new(false));
    let recovered = Arc::new(AtomicUsize::new(0));
    let select_stalled = Arc::clone(&stalled);
    let seen = Arc::clone(&seen_first);
    let count = Arc::clone(&recovered);
    let sockets = OutboundSockets::default().with_egress_selector(move |remote| {
        if remote.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && seen.swap(true, Ordering::SeqCst) {
            // The second attempt to the first address is the late recovery.
            // Accepting the queued filler frees the zero-backlog slot first.
            select_stalled.accept().expect("release stalled queue");
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(None)
    });

    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        sockets,
    );
    let stream = tokio::time::timeout(
        Duration::from_secs(8),
        dialer.connect_direct("direct.test", port),
    )
    .await
    .expect("dial should finish")
    .expect("the slow first address should be retried within the deadline");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(recovered.load(Ordering::SeqCst), 1);
    drop(filler);
    drop(stalled);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_sequential_dial_does_not_retry_refusals() {
    // A bound socket without listen reserves the port and refuses connections.
    let refused = tokio::net::TcpSocket::new_v4().expect("refused socket");
    refused
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind refused");
    let port = refused.local_addr().expect("port").port();
    let (sockets, attempts) = counting_sockets();
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        sockets,
    );
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_direct("direct.test", port),
    )
    .await
    .expect("dial should finish")
    .expect_err("both addresses refuse the connection");
    // Only actual refusals, so no attempt stalled and no retry is made.
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(error.is_transient_transport());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_server_sequential_dial_does_not_recover_a_stalled_first_address() {
    let (stalled, filler, port) = stalled_listener().await;
    let (sockets, attempts) = counting_sockets();
    let dialer = test_dialer(
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        sockets,
    );
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_proxy_server("proxy.test", port),
    )
    .await
    .expect("dial should finish")
    .expect_err("proxy dials keep the shared sequential policy");
    // One stalled and one refused attempt, with no final DIRECT retry.
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(error.is_transient_transport());
    drop(filler);
    drop(stalled);
}
