#[path = "../../tests/support/mod.rs"]
mod support;

use std::os::fd::BorrowedFd;
use std::sync::atomic::AtomicUsize;

use socket2::SockRef;
use xudao_common::net::{ProtectError, ProtectorSlot};

use super::*;

fn unbound_type(fd: BorrowedFd<'_>) -> Type {
    let socket = SockRef::from(&fd);
    assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
    assert!(socket.peer_addr().is_err());
    socket.r#type().unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn linux_upstream_socket_preserves_the_mark_or_kernel_error() {
    let mark = 0x1234;
    let reference = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    let bound = bind_udp_socket(
        ([127, 0, 0, 1], 53).into(),
        Some(mark),
        &OutboundSockets::default(),
    );
    match reference.set_mark(mark) {
        Ok(()) => assert_eq!(bound.unwrap().mark().unwrap(), mark),
        Err(expected) => assert!(
            matches!(bound, Err(DnsError::SocketMark(error)) if error.raw_os_error() == expected.raw_os_error())
        ),
    }
}

#[tokio::test]
async fn refused_udp_never_sends_or_falls_back() {
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let addr = upstream.local_addr().unwrap();
    let fallback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let mut opts = ResolverOptions::new([addr.to_string()]);
    opts.fallback = vec![format!("tcp://{}", fallback.local_addr().unwrap())];
    let mut resolver = Resolver::new(opts).unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    resolver.sockets = OutboundSockets::protected(slot.clone());
    slot.install(|fd: BorrowedFd<'_>| {
        assert_eq!(unbound_type(fd), Type::DGRAM);
        Err(ProtectError)
    })
    .unwrap();
    for result in [
        resolver.resolve("query.test", RecordType::A).await,
        resolver.resolve_proxy_server("server.test").await,
        resolver.resolve_direct("direct.test").await,
    ] {
        assert!(matches!(result, Err(DnsError::Protect(_))));
    }
    assert_eq!(slot.failures(), 3);
    assert_eq!(
        upstream.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        fallback.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn truncated_udp_requires_fresh_tcp_approval() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let peer = tokio::spawn(async move {
        let mut query = [0; 512];
        let (n, from) = udp.recv_from(&mut query).await.unwrap();
        query[2] |= 0x82; // QR and TC
        udp.send_to(&query[..n], from).await.unwrap();
    });
    let count = Arc::new(AtomicUsize::new(0));
    let slot = Arc::new(ProtectorSlot::default());
    slot.install({
        let count = count.clone();
        move |fd: BorrowedFd<'_>| match count.fetch_add(1, Ordering::Relaxed) {
            0 => {
                assert_eq!(unbound_type(fd), Type::DGRAM);
                Ok(())
            }
            1 => {
                assert_eq!(unbound_type(fd), Type::STREAM);
                Err(ProtectError)
            }
            _ => panic!("retried a refused socket"),
        }
    })
    .unwrap();
    let mut resolver = Resolver::new(ResolverOptions::new([addr.to_string()])).unwrap();
    resolver.sockets = OutboundSockets::protected(slot);
    assert_eq!(
        resolver
            .resolve("truncated.test", RecordType::A)
            .await
            .unwrap_err()
            .code(),
        "E_PROTECT"
    );
    peer.await.unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 2);
    assert_eq!(tcp.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

struct RouteDialer(AtomicUsize);

#[async_trait]
impl DnsDialer for RouteDialer {
    fn supports_socket_protection(&self, proxy: &str) -> bool {
        proxy == "audited"
    }

    async fn dial(&self, proxy: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
        assert_eq!(proxy, Some("audited"));
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(DnsError::Protect(ProtectError))
    }
}

#[tokio::test]
async fn delegated_dns_requires_an_active_service_and_an_opted_in_route() {
    let dialer = Arc::new(RouteDialer(AtomicUsize::new(0)));
    let slot = Arc::new(ProtectorSlot::default());
    slot.install(|_: BorrowedFd<'_>| panic!("unexpected direct fallback"))
        .unwrap();
    for (upstream, expected_calls) in [
        ("tcp://127.0.0.1#opaque", 0),
        ("quic://name.test#opaque", 0),
        ("tcp://127.0.0.1#audited", 1),
    ] {
        let mut options = ResolverOptions::new([upstream]);
        options.dialer = Some(dialer.clone());
        options.fallback = vec!["127.0.0.1:53".into()];
        let mut resolver = Resolver::new(options).unwrap();
        resolver.sockets = OutboundSockets::protected(slot.clone());
        assert!(matches!(
            resolver.resolve("q.test", RecordType::A).await,
            Err(DnsError::Protect(_))
        ));
        assert_eq!(dialer.0.load(Ordering::Relaxed), expected_calls);
        if expected_calls == 1 {
            slot.revoke();
            assert!(matches!(
                resolver.resolve("q.test", RecordType::A).await,
                Err(DnsError::Protect(_))
            ));
            assert_eq!(dialer.0.load(Ordering::Relaxed), 1);
        }
    }
}

fn doq_peer(cert_name: &str) -> (quinn::Endpoint, Arc<rustls::ClientConfig>) {
    let (tls, client) = support::tls_pair(&[cert_name], b"doq");
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server, ([127, 0, 0, 1], 0).into()).unwrap();
    (endpoint, client)
}

#[tokio::test]
async fn direct_doq_protects_bootstrap_and_quic_sockets() {
    let (endpoint, client) = doq_peer("resolver.test");
    let address = endpoint.local_addr().unwrap();
    let first = [192, 0, 2, 46];
    let second = [192, 0, 2, 47];
    let server_task = tokio::spawn(async move {
        for answer in [first, second] {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut query = vec![0; usize::from(recv.read_u16().await.unwrap())];
            recv.read_exact(&mut query).await.unwrap();
            assert_eq!(query[..2], [0, 0]);
            assert_eq!(recv.read(&mut [0]).await.unwrap(), None);
            let response = support::response_bytes(&query, answer);
            send.write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            assert!(matches!(
                conn.closed().await,
                quinn::ConnectionError::ApplicationClosed(close) if close.error_code == doq::NO_ERROR
            ));
        }
    });

    let (bootstrap, bootstrap_task) = support::udp_upstream([127, 0, 0, 1], 1).await;
    let mut opts =
        ResolverOptions::new([format!("quic://resolver.test:{}#DIRECT", address.port())]);
    opts.default_nameservers = vec![bootstrap.to_string()];
    opts.tls_config = Some(client);
    let mut resolver = Resolver::new(opts).unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    slot.install({
        let approvals = Arc::clone(&approvals);
        move |fd: BorrowedFd<'_>| {
            assert_eq!(unbound_type(fd), Type::DGRAM);
            approvals.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    })
    .unwrap();
    resolver.sockets = OutboundSockets::protected(slot);
    assert_eq!(
        resolver.resolve("query.test", RecordType::A).await.unwrap(),
        [IpAddr::from(first)]
    );
    assert_eq!(approvals.load(Ordering::Relaxed), 2);
    let name = Name::from_ascii("query.test.").unwrap();
    let cached = resolver
        .exchange(name.clone(), RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        extract_addresses(&cached, RecordType::A),
        [IpAddr::from(first)]
    );
    assert_eq!(approvals.load(Ordering::Relaxed), 2);

    resolver.flush_cache().unwrap();
    let fresh = resolver.exchange(name, RecordType::A).await.unwrap();
    assert_eq!(
        extract_addresses(&fresh, RecordType::A),
        [IpAddr::from(second)]
    );
    // One new QUIC socket. The bootstrap address outlives the ordinary answer.
    assert_eq!(approvals.load(Ordering::Relaxed), 3);
    timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), bootstrap_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn protected_doq_rejects_a_trusted_certificate_for_only_the_bootstrap_ip() {
    let (endpoint, client) = doq_peer("127.0.0.1");
    let address = endpoint.local_addr().unwrap();
    let mut opts =
        ResolverOptions::new([format!("quic://resolver.test:{}#DIRECT", address.port())]);
    opts.use_hosts = true;
    opts.hosts = vec![("resolver.test".into(), vec![address.ip()])];
    opts.tls_config = Some(client);
    let mut resolver = Resolver::new(opts).unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    slot.install(|fd: BorrowedFd<'_>| {
        assert_eq!(unbound_type(fd), Type::DGRAM);
        Ok(())
    })
    .unwrap();
    resolver.sockets = OutboundSockets::protected(slot);

    let (reply, handshake) = tokio::join!(
        resolver.exchange(Name::from_ascii("query.test.").unwrap(), RecordType::A),
        timeout(Duration::from_secs(5), async {
            endpoint.accept().await.unwrap().await
        }),
    );
    assert!(matches!(
        reply,
        Err(DnsError::Upstream {
            context,
            temporary: false,
            ..
        }) if context.contains("QUIC handshake")
    ));
    assert!(handshake.unwrap().is_err());
}

#[tokio::test]
async fn direct_doq_protection_failures_send_nothing_and_stop_fallback() {
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let bootstrap = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    bootstrap.set_nonblocking(true).unwrap();
    let fallback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let address = upstream.local_addr().unwrap();
    for server in [
        format!("quic://{address}"),
        format!("quic://resolver.test:{}#DIRECT", address.port()),
    ] {
        let mut opts = ResolverOptions::new([server]);
        opts.default_nameservers = vec![bootstrap.local_addr().unwrap().to_string()];
        opts.fallback = vec![format!("tcp://{}", fallback.local_addr().unwrap())];
        let mut resolver = Resolver::new(opts).unwrap();
        let slot = Arc::new(ProtectorSlot::default());
        resolver.sockets = OutboundSockets::protected(Arc::clone(&slot));
        assert_doq_protect_error(&resolver).await;

        slot.install(|fd: BorrowedFd<'_>| {
            assert_eq!(unbound_type(fd), Type::DGRAM);
            Err(ProtectError)
        })
        .unwrap();
        assert_doq_protect_error(&resolver).await;
        slot.revoke();

        let pending_slot = Arc::downgrade(&slot);
        slot.install(move |fd: BorrowedFd<'_>| {
            assert_eq!(unbound_type(fd), Type::DGRAM);
            pending_slot.upgrade().unwrap().revoke();
            Ok(())
        })
        .unwrap();
        assert_doq_protect_error(&resolver).await;
        assert!(!slot.can_protect(xudao_common::net::SocketPath::DirectDoq));
        assert_doq_protect_error(&resolver).await;

        slot.install(|_: BorrowedFd<'_>| Ok(())).unwrap();
        resolver.mark = Some(0);
        assert_doq_protect_error(&resolver).await;
        assert_eq!(slot.failures(), 5);
    }

    for peer in [upstream, bootstrap] {
        assert_eq!(
            peer.recv(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(
        fallback.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

async fn assert_doq_protect_error(resolver: &Resolver) {
    assert!(matches!(
        resolver.resolve("query.test", RecordType::A).await,
        Err(DnsError::Protect(_))
    ));
}
