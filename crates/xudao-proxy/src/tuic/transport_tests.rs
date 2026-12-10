use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use super::*;
use crate::{HostResolver, Outbound};

const UUID: [u8; 16] = 0x11111111_1111_4111_8111_111111111111_u128.to_be_bytes();
const SECRET: &str = "  local fixture secret  ";

fn peer(datagrams: bool) -> (Endpoint, TuicOutbound) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let root = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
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
    let endpoint = Endpoint::server(server, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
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
    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        assert_eq!(host, "node.example.invalid");
        Ok(self.0.clone())
    }

    async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
        panic!("TUIC used direct DNS")
    }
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
