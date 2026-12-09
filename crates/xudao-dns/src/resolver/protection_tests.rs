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
            matches!(bound, Err(DnsError::Io(error)) if error.raw_os_error() == expected.raw_os_error())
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

#[tokio::test]
async fn direct_doq_is_rejected_before_any_bootstrap_or_endpoint() {
    for server in ["quic://resolver.test", "quic://resolver.test#DIRECT"] {
        let slot = Arc::new(ProtectorSlot::default());
        slot.install(|_: BorrowedFd<'_>| panic!("direct DoQ attempted a dial"))
            .unwrap();
        let mut resolver = Resolver::new(ResolverOptions::new([server])).unwrap();
        resolver.sockets = OutboundSockets::protected(slot);
        assert!(
            matches!(resolver.resolve("query.test", RecordType::A).await,
            Err(DnsError::Unsupported(message)) if message.contains("direct DoQ"))
        );
    }
}
