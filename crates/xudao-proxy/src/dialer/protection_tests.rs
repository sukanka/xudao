use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use socket2::SockRef;
use xudao_common::net::{ProtectError, ProtectorSlot};
use xudao_common::vless::{ClientFingerprint, VlessTlsProfile, VlessUdpMode};

use super::*;
use crate::{Hysteria2Outbound, Outbound, Target, TuicOutbound};

#[tokio::test]
async fn tcp_and_udp_need_approval_before_bind_or_connect() {
    let slot = Arc::new(ProtectorSlot::default());
    let allow = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let dialer = Dialer {
        sockets: OutboundSockets::protected(slot.clone()),
        ..Dialer::default()
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let tcp = listener.local_addr().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let udp = peer.local_addr().unwrap();
    assert!(matches!(
        dialer.connect_addr(tcp).await,
        Err(ProxyError::Protect(_))
    ));

    slot.install({
        let allow = allow.clone();
        let calls = calls.clone();
        move |fd: BorrowedFd<'_>| {
            let socket = SockRef::from(&fd);
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            calls.fetch_add(1, Ordering::Relaxed);
            allow
                .load(Ordering::Relaxed)
                .then_some(())
                .ok_or(ProtectError)
        }
    })
    .unwrap();
    assert!(matches!(
        dialer.connect_proxy_server("127.0.0.1", tcp.port()).await,
        Err(ProxyError::Protect(_))
    ));
    assert!(matches!(
        dialer.connect_udp_direct("127.0.0.1", udp.port()).await,
        Err(ProxyError::Protect(_))
    ));
    assert!(matches!(
        dialer.bind_udp(udp).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        peer.recv_from(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let peer = UdpSocket::from_std(peer).unwrap();
    allow.store(true, Ordering::Relaxed);
    let _stream = dialer
        .connect_direct("127.0.0.1", tcp.port())
        .await
        .unwrap();
    listener.accept().unwrap();
    let connected = dialer
        .connect_udp_proxy_server("127.0.0.1", udp.port())
        .await
        .unwrap();
    connected.send(b"a").await.unwrap();
    let unconnected = dialer.bind_udp(udp).await.unwrap();
    unconnected.send_to(b"b", udp).await.unwrap();
    for expected in *b"ab" {
        let mut data = [0];
        assert_eq!(peer.recv(&mut data).await.unwrap(), 1);
        assert_eq!(data[0], expected);
    }
    slot.revoke();
    assert!(matches!(
        dialer.connect_addr(tcp).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(calls.load(Ordering::Relaxed), 6);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_proxy_socket_preserves_the_mark_or_kernel_error() {
    let mark = 0x1234;
    let reference = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    let dialer = Dialer::new(Some(mark), None);
    let socket = dialer.bind_udp(([127, 0, 0, 1], 53).into()).await;
    match reference.set_mark(mark) {
        Ok(()) => assert_eq!(SockRef::from(&socket.unwrap()).mark().unwrap(), mark),
        Err(expected) => assert!(
            matches!(socket, Err(ProxyError::SocketMark(error)) if error.raw_os_error() == expected.raw_os_error())
        ),
    }
}

struct StaticResolver {
    protected: bool,
}

#[async_trait]
impl HostResolver for StaticResolver {
    fn supports_socket_protection(&self) -> bool {
        self.protected
    }

    async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
        assert!(self.protected);
        Ok(vec![IpAddr::from([127, 0, 0, 1])])
    }

    async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
        assert!(self.protected);
        Ok(vec![IpAddr::from([127, 0, 0, 2])])
    }
}

#[tokio::test]
async fn protected_hostname_resolution_keeps_proxy_server_and_direct_roles() {
    let slot = Arc::new(ProtectorSlot::default());
    slot.install(|_: BorrowedFd<'_>| Ok(())).unwrap();
    let mut dialer = Dialer {
        sockets: OutboundSockets::protected(slot.clone()),
        resolver: Some(Arc::new(StaticResolver { protected: false })),
        ..Dialer::default()
    };
    assert!(matches!(
        dialer.resolve_direct_addresses("node.test", 443).await,
        Err(ProxyError::Protect(_))
    ));
    dialer.resolver = Some(Arc::new(StaticResolver { protected: true }));
    assert_eq!(
        dialer
            .resolve_proxy_addresses("node.test", 443)
            .await
            .unwrap(),
        [SocketAddr::from(([127, 0, 0, 1], 443))]
    );
    assert_eq!(
        dialer
            .resolve_direct_addresses("node.test", 443)
            .await
            .unwrap(),
        [SocketAddr::from(([127, 0, 0, 2], 443))]
    );
    slot.revoke();
    assert!(matches!(
        dialer.resolve_proxy_addresses("node.test", 443).await,
        Err(ProxyError::Protect(_))
    ));
}

#[tokio::test]
async fn library_owned_sockets_are_blocked_even_with_an_active_service() {
    let slot = Arc::new(ProtectorSlot::default());
    slot.install(|_: BorrowedFd<'_>| panic!("library path attempted a dial"))
        .unwrap();
    let dialer = Dialer {
        sockets: OutboundSockets::protected(slot),
        ..Dialer::default()
    };
    assert!(matches!(
        dialer.resolve_proxy_addresses("localhost", 53).await,
        Err(ProxyError::Unsupported(_))
    ));
    assert!(matches!(
        dialer.resolve_direct_addresses("localhost", 53).await,
        Err(ProxyError::Unsupported(_))
    ));
    let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let url = format!("http://{}/providers", origin.local_addr().unwrap());
    let failure = crate::http_download::get(
        &Outbound::Direct,
        &dialer,
        url.parse().unwrap(),
        &http::HeaderMap::new(),
        1024,
    )
    .await
    .unwrap_err();
    assert_eq!(failure.code(), "E_PROTECT");
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn hysteria2_does_not_send_quic_when_protection_is_refused() {
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let hy2 = Outbound::Hysteria2(Hysteria2Outbound::new(
        "127.0.0.1",
        peer.local_addr().unwrap().port(),
        "test",
        None,
        false,
        None,
    ));
    let target = Target::parse_authority("127.0.0.1:53").unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    let dialer = Dialer::default().with_socket_policy(OutboundSockets::protected(slot.clone()));
    assert!(matches!(
        hy2.connect(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));

    let calls = Arc::new(AtomicUsize::new(0));
    slot.install({
        let calls = calls.clone();
        move |fd: BorrowedFd<'_>| {
            let socket = SockRef::from(&fd);
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            calls.fetch_add(1, Ordering::Relaxed);
            Err(ProtectError)
        }
    })
    .unwrap();
    assert!(matches!(
        hy2.connect_udp(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        peer.recv_from(&mut [0u8; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn tuic_rejects_conflicting_marks_and_revocation_before_dns_or_bind() {
    struct UnusedResolver;

    #[async_trait]
    impl HostResolver for UnusedResolver {
        fn supports_socket_protection(&self) -> bool {
            true
        }

        async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("TUIC attempted proxy-server resolution")
        }

        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("TUIC attempted direct resolution")
        }
    }

    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    slot.install({
        let approvals = approvals.clone();
        move |_: BorrowedFd<'_>| {
            approvals.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    })
    .unwrap();
    let mut dialer = Dialer {
        sockets: OutboundSockets::protected(slot.clone()),
        resolver: Some(Arc::new(UnusedResolver)),
        ..Dialer::default()
    };
    let target = Target::parse_authority("target.test:53").unwrap();
    let tuic = Outbound::Tuic(TuicOutbound::new("node.test", 443, [1; 16], "test", None));
    for mark in [Some(0), Some(0x1234), None] {
        dialer.mark = mark;
        if mark.is_none() {
            slot.revoke();
        }
        assert!(matches!(
            tuic.connect(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
        assert!(matches!(
            tuic.connect_udp(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
    }
    assert_eq!(approvals.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn yamux_uses_the_protected_proxy_dial_and_rejects_a_conflicting_mark() {
    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    slot.install({
        let approvals = approvals.clone();
        move |fd: BorrowedFd<'_>| {
            let socket = SockRef::from(&fd);
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            approvals.fetch_add(1, Ordering::Relaxed);
            Err(ProtectError)
        }
    })
    .unwrap();
    let mut dialer = Dialer {
        sockets: OutboundSockets::protected(slot),
        resolver: Some(Arc::new(StaticResolver { protected: true })),
        ..Dialer::default()
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let outbound = Outbound::Vless {
        server: "node.test".into(),
        port: listener.local_addr().unwrap().port(),
        uuid: "00000000-0000-0000-0000-000000000001".into(),
        tls: true,
        sni: Some("node.test".into()),
        skip_cert_verify: false,
        udp: VlessUdpMode::Plain,
        tls_profile: VlessTlsProfile::Default,
        transport: crate::StreamTransport::Tcp,
        smux: Some(Arc::new(crate::SmuxPool::with_protocol(
            crate::SmuxProtocol::Yamux,
            1,
            1,
            2,
            true,
        ))),
    };
    let target = Target::parse_authority("target.test:443").unwrap();
    assert!(matches!(
        outbound.connect(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    dialer.mark = Some(0x1234);
    assert!(matches!(
        outbound.connect(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(approvals.load(Ordering::Relaxed), 1);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn vless_profiles_require_protection_before_the_proxy_connection() {
    use crate::StreamTransport::{Tcp, WebSocket};

    let slot = Arc::new(ProtectorSlot::default());
    let calls = Arc::new(AtomicUsize::new(0));
    slot.install({
        let calls = calls.clone();
        move |fd: BorrowedFd<'_>| {
            let socket = SockRef::from(&fd);
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            calls.fetch_add(1, Ordering::Relaxed);
            Err(ProtectError)
        }
    })
    .unwrap();
    let dialer = Dialer {
        sockets: OutboundSockets::protected(slot),
        ..Dialer::default()
    };
    let browser = VlessTlsProfile::Browser(ClientFingerprint::Safari);
    let reality = VlessTlsProfile::RealityVision {
        fingerprint: ClientFingerprint::Safari,
        public_key: [1; 32],
        short_id: [2; 8],
    };
    let outbound = |transport, tls_profile| Outbound::Vless {
        server: "127.0.0.1".into(),
        port: 443,
        uuid: "00000000-0000-0000-0000-000000000001".into(),
        tls: true,
        sni: Some("node.test".into()),
        skip_cert_verify: false,
        tls_profile,
        udp: VlessUdpMode::Xudp,
        transport,
        smux: None,
    };
    let target = Target::parse_authority("127.0.0.1:443").unwrap();
    for transport in [Tcp, WebSocket(crate::WsOptions::new("/vless"))] {
        let outbound = outbound(transport, browser);
        assert!(matches!(
            outbound.connect(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
        assert!(matches!(
            outbound.connect_udp(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
    }
    let vision = outbound(Tcp, reality);
    assert!(matches!(
        vision.connect(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert!(matches!(
        vision.connect_udp(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert!(matches!(
        outbound(WebSocket(crate::WsOptions::new("/vless")), reality)
            .connect(&target, &dialer)
            .await,
        Err(ProxyError::Unsupported(_))
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 6);
}
