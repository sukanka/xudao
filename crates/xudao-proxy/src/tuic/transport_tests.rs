use std::io::IoSliceMut;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use quinn::AsyncUdpSocket;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::udp::{RecvMeta, Transmit};
use rustls::pki_types::PrivatePkcs8KeyDer;
use socket2::{SockRef, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use xudao_common::net::{OutboundSockets, ProtectorSlot};

use super::*;
use crate::{HostResolver, Outbound};

const UUID: [u8; 16] = 0x11111111_1111_4111_8111_111111111111_u128.to_be_bytes();
const SECRET: &str = "  local fixture secret  ";

fn peer(datagrams: bool) -> (Endpoint, TuicOutbound) {
    peer_with(datagrams, |server| {
        Endpoint::server(server, (Ipv4Addr::LOCALHOST, 0).into()).unwrap()
    })
}

fn peer_with(
    datagrams: bool,
    bind: impl FnOnce(quinn::ServerConfig) -> Endpoint,
) -> (Endpoint, TuicOutbound) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let root = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![root.clone()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(datagrams.then_some(128 * 1024));
    server.transport_config(Arc::new(transport));
    let endpoint = bind(server);
    let node = TuicOutbound::new(
        "127.0.0.1",
        endpoint.local_addr().unwrap().port(),
        UUID,
        SECRET,
        None,
    )
    .with_test_root(root)
    .unwrap();
    (endpoint, node)
}

async fn accept_user(endpoint: &Endpoint) -> Connection {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let mut stream = connection.accept_uni().await.unwrap();
    let auth = stream.read_to_end(50).await.unwrap();
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, &UUID, SECRET.as_bytes())
        .unwrap();
    assert_eq!(auth.len(), 50);
    assert_eq!(auth[..2], [5, 0]);
    assert!(
        auth[2..18] == UUID && auth[18..] == token,
        "invalid TUIC user or TLS exporter"
    );
    connection
}

#[tokio::test]
async fn udp_receive_survives_cancellation_and_dissociates_on_drop() {
    let (peer, node) = peer(true);
    let target = Target::parse_authority("dns.test:53").unwrap();
    let outbound = Outbound::Tuic(node);
    let dialer = Dialer::default();
    timeout(SETUP_TIMEOUT, async {
        let (client, conn) =
            tokio::join!(outbound.connect_udp(&target, &dialer), accept_user(&peer));
        let mut session = client.unwrap();
        session.send(b"q").await.unwrap();
        let packet = conn.read_datagram().await.unwrap();
        assert_eq!(
            packet.as_ref(),
            b"\x05\x02\0\x01\0\0\x01\0\0\x01\0\x08dns.test\0\x35q"
        );
        // The non-initial fragment arrives first. Cancel a pending receive, as
        // the engine does when its select loop receives an outgoing packet.
        conn.send_datagram(Bytes::from_static(
            b"\x05\x02\0\x01\0\x09\x02\x01\0\x01\xffb",
        ))
        .unwrap();
        assert!(
            timeout(Duration::from_millis(50), session.recv())
                .await
                .is_err()
        );
        conn.send_datagram(Bytes::from_static(
            b"\x05\x02\0\x01\0\x09\x02\0\0\x01\x01\x7f\0\0\x01\0\x35a",
        ))
        .unwrap();
        assert_eq!(session.recv().await.unwrap().as_slice(), b"ab");
        drop(session);
        let mut close = conn.accept_uni().await.unwrap();
        assert_eq!(close.read_to_end(4).await.unwrap(), [5, 3, 0, 1]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_requires_peer_datagrams() {
    let (endpoint, node) = peer(false);
    let target = Target::parse_authority("127.0.0.1:53").unwrap();
    let dialer = Dialer::default();
    let (result, _connection) = timeout(SETUP_TIMEOUT, async {
        tokio::join!(node.connect_udp(&target, &dialer), async {
            endpoint.accept().await.unwrap().await
        })
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(ProxyError::Unsupported(_))));
}

struct OrderedDns(Vec<IpAddr>);

#[async_trait::async_trait]
impl HostResolver for OrderedDns {
    fn supports_socket_protection(&self) -> bool {
        true
    }

    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        assert_eq!(host, "node.example.invalid");
        Ok(self.0.clone())
    }

    async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
        panic!("TUIC used direct DNS")
    }
}

#[tokio::test]
async fn protected_tcp_and_udp_preserve_targets_and_approve_each_socket_before_bind() {
    let peer_socket = Arc::new(socket::ProtectedSocket {
        io: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
    });
    let (peer, node) = peer_with(true, |server| {
        let mut config = EndpointConfig::default();
        config.max_udp_payload_size(MAX_QUIC_PAYLOAD).unwrap();
        Endpoint::new_with_abstract_socket(
            config,
            Some(server),
            peer_socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    });
    let outbound = Outbound::Tuic(node);
    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    slot.install({
        let approvals = approvals.clone();
        move |fd: BorrowedFd<'_>| {
            let socket = SockRef::from(&fd);
            assert_eq!(socket.r#type().unwrap(), Type::DGRAM);
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            approvals.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    })
    .unwrap();
    let dialer = Dialer::default().with_socket_policy(OutboundSockets::protected(slot.clone()));
    timeout(SETUP_TIMEOUT, async {
        let target = Target::parse_authority("echo.test:443").unwrap();
        let (client, tcp) = tokio::join!(outbound.connect(&target, &dialer), accept_user(&peer));
        let mut stream = client.unwrap();
        assert_eq!(approvals.load(Ordering::Relaxed), 1);
        stream.write_all(b"ping").await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut send, mut recv) = tcp.accept_bi().await.unwrap();
        assert_eq!(
            recv.read_to_end(64).await.unwrap(),
            b"\x05\x01\0\x09echo.test\x01\xbbping"
        );
        send.write_all(b"pong").await.unwrap();
        send.finish().unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"pong");

        let target = Target::parse_authority("127.0.0.2:53").unwrap();
        let (client, udp) =
            tokio::join!(outbound.connect_udp(&target, &dialer), accept_user(&peer));
        let mut session = client.unwrap();
        assert_eq!(approvals.load(Ordering::Relaxed), 2);
        assert_ne!(tcp.remote_address(), udp.remote_address());
        assert!(matches!(
            session.send(&vec![0; wire::MAX_PAYLOAD + 1]).await,
            Err(ProxyError::Protocol(_))
        ));
        // Inject raw datagrams from the actual peer before the next valid QUIC exchange.
        for payload in [&[42; MAX_QUIC_PAYLOAD as usize + 1][..], &[]] {
            let sent = peer_socket
                .io
                .send_to(payload, udp.remote_address())
                .await
                .unwrap();
            assert_eq!(sent, payload.len());
        }
        session.send(b"ping").await.unwrap();
        let packet = udp.read_datagram().await.unwrap();
        assert_eq!(
            packet.as_ref(),
            b"\x05\x02\0\x01\0\0\x01\0\0\x04\x01\x7f\0\0\x02\0\x35ping"
        );
        udp.send_datagram(packet).unwrap();
        assert_eq!(session.recv().await.unwrap(), b"ping");
        slot.revoke();
        assert!(matches!(
            outbound.connect(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
        assert!(matches!(
            outbound.connect_udp(&target, &dialer).await,
            Err(ProxyError::Protect(_))
        ));
        assert_eq!(approvals.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn protected_retry_stops_on_refusal_or_revocation_during_approval() {
    let primary = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = primary.local_addr().unwrap().port();
    let second = Ipv4Addr::new(127, 0, 0, 2);
    let fallback = UdpSocket::bind((second, port)).await.unwrap();
    let last = Ipv4Addr::new(127, 0, 0, 3);
    let trap = UdpSocket::bind((last, port)).await.unwrap();
    let resolver = OrderedDns(vec![Ipv4Addr::LOCALHOST.into(), second.into(), last.into()]);
    let node = TuicOutbound::new("node.example.invalid", port, UUID, SECRET, None);
    let target = Target::parse_authority("echo.test:443").unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    let dialer = Dialer::new(None, Some(Arc::new(resolver)))
        .with_socket_policy(OutboundSockets::protected(slot.clone()));
    let attempts = Arc::new(AtomicUsize::new(0));
    slot.install({
        let attempts = attempts.clone();
        let slot = Arc::downgrade(&slot);
        move |_: BorrowedFd<'_>| match attempts.fetch_add(1, Ordering::Relaxed) {
            0 => Err(ProtectError),
            1 => Ok(()),
            _ => {
                slot.upgrade().unwrap().revoke();
                Ok(())
            }
        }
    })
    .unwrap();
    assert!(matches!(
        node.connect(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    let mut buf = [0; 1500];
    assert!(
        timeout(Duration::from_millis(50), primary.recv(&mut buf))
            .await
            .is_err()
    );

    // Only the first address of the second dial gets approval. Let it time out.
    assert!(matches!(
        node.connect_udp(&target, &dialer).await,
        Err(ProxyError::Protect(_))
    ));
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    assert_eq!(slot.failures(), 2);
    assert!(
        timeout(Duration::from_secs(1), primary.recv(&mut buf))
            .await
            .unwrap()
            .unwrap()
            >= 1200
    );
    for peer in [fallback, trap] {
        assert!(
            timeout(Duration::from_millis(50), peer.recv(&mut buf))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn protected_socket_discards_oversized_and_empty_datagrams() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = peer.local_addr().unwrap();
    let slot = Arc::new(ProtectorSlot::default());
    slot.install(|_: BorrowedFd<'_>| Ok(())).unwrap();
    let dialer = Dialer::default().with_socket_policy(OutboundSockets::protected(slot));
    let socket = socket::ProtectedSocket {
        io: dialer.bind_udp(remote).await.unwrap(),
    };
    let local = (Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port());
    let mut buf = [0; MAX_QUIC_PAYLOAD as usize];
    let mut meta = [RecvMeta::default()];
    for size in [buf.len() + 1, 4096, 0, buf.len()] {
        peer.send_to(&vec![42; size], local).await.unwrap();
        let receive = std::future::poll_fn(|cx| {
            socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)
        });
        assert_eq!(
            timeout(Duration::from_secs(1), receive)
                .await
                .unwrap()
                .unwrap(),
            1
        );
        assert_eq!(meta[0].addr, remote);
        if size == 0 || size > buf.len() {
            assert_eq!(meta[0].len, 0);
            assert!(buf.iter().all(|&byte| byte == 0));
        } else {
            assert_eq!(meta[0].len, size);
            assert_eq!(meta[0].stride, size);
            assert!(buf.iter().all(|&byte| byte == 42));
        }
    }
    let oversized = Transmit {
        destination: remote,
        contents: &[0; MAX_QUIC_PAYLOAD as usize + 1],
        ecn: None,
        segment_size: None,
        src_ip: None,
    };
    assert_eq!(
        socket.try_send(&oversized).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(
        timeout(Duration::from_millis(50), peer.recv(&mut buf))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn retries_transport_timeout_but_stops_at_invalid_tls_identity() {
    let (peer, mut node) = peer(true);
    let secondary = Ipv4Addr::new(127, 0, 0, 2);
    let sink = UdpSocket::bind((secondary, node.port)).await.unwrap();
    node.server = "node.example.invalid".into();
    node.sni = Some("127.0.0.1".into());
    let dialer = Dialer::new(
        None,
        Some(Arc::new(OrderedDns(vec![
            secondary.into(),
            Ipv4Addr::LOCALHOST.into(),
        ]))),
    );
    let slots = Arc::new(Semaphore::new(2));
    let (client, remote) = timeout(SETUP_TIMEOUT, async {
        tokio::join!(node.open_flow(&dialer, &slots, true), async {
            peer.accept().await.unwrap().await
        })
    })
    .await
    .unwrap();
    let flow = client.unwrap();
    let _remote = remote.unwrap();
    assert_eq!(flow.connection.remote_address(), peer.local_addr().unwrap());
    drop(flow);
    let mut packet = [0; 1500];
    assert!(
        timeout(Duration::from_secs(1), sink.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap()
            .0
            >= 1200
    );
    let fallback = Ipv4Addr::new(127, 0, 0, 3);
    let trap = UdpSocket::bind((fallback, node.port)).await.unwrap();
    node.sni = Some("wrong.example.invalid".into());
    let dialer = Dialer::new(
        None,
        Some(Arc::new(OrderedDns(vec![
            Ipv4Addr::LOCALHOST.into(),
            fallback.into(),
        ]))),
    );
    let slots = Arc::new(Semaphore::new(2));
    let (client, _) = timeout(SETUP_TIMEOUT, async {
        tokio::join!(node.open_flow(&dialer, &slots, true), async {
            peer.accept().await.unwrap().await
        })
    })
    .await
    .unwrap();
    assert!(matches!(client, Err(ProxyError::Connect(_))));
    assert!(
        timeout(Duration::from_millis(50), trap.recv_from(&mut packet))
            .await
            .is_err(),
        "continued to another address after TLS refusal"
    );
}

#[derive(Default)]
struct StalledDns {
    entered: Notify,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl HostResolver for StalledDns {
    async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.entered.notify_one();
        std::future::pending().await
    }

    async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
        panic!("TUIC used direct DNS")
    }
}

#[tokio::test(start_paused = true)]
async fn admission_precedes_dns_and_setup_has_one_deadline() {
    let slots = Arc::new(Semaphore::new(1));
    let resolver = Arc::new(StalledDns::default());
    let dialer = Dialer::new(None, Some(resolver.clone()));
    let node = TuicOutbound::new("node.test", 443, UUID, SECRET, None);
    let mut pending = Box::pin(setup(&dialer, node.open_flow(&dialer, &slots, true)));
    tokio::select! {
        _ = &mut pending => panic!("unexpected DNS completion"),
        _ = resolver.entered.notified() => {}
    }
    assert!(
        matches!(node.open_flow(&dialer, &slots, false).await, Err(ProxyError::Connect(message)) if message.contains("endpoint limit"))
    );
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    tokio::time::advance(SETUP_TIMEOUT).await;
    assert!(pending.await.is_err());
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test]
async fn cancelled_dial_holds_admission_until_quinn_drains() {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = sink.local_addr().unwrap().port();
    let slots = Arc::new(Semaphore::new(1));
    let node = TuicOutbound::new("127.0.0.1", port, UUID, SECRET, None);
    let dialer = Dialer::default();
    let mut opening = Box::pin(node.open_flow(&dialer, &slots, true));
    let mut buf = [0; 1500];
    tokio::select! {
        result = sink.recv_from(&mut buf) => assert!(result.unwrap().0 >= 1200),
        _ = &mut opening => panic!("unexpected handshake completion"),
    }
    drop(opening);
    assert_eq!(slots.available_permits(), 0);
    let permit = timeout(SETUP_TIMEOUT, slots.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(permit);
}
