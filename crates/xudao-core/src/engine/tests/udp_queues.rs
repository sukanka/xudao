use std::task::{Context, Waker};

use hickory_proto::op::{MessageType, Query};
use hickory_proto::rr::Name;
use xudao_proxy::udp::{InboundPackets, OutboundReplies, Queued, QueuedUdpHandler, UdpQueues};

use super::*;

fn tiny_daemon(mut config: Config) -> Arc<Engine> {
    add_test_inbound(&mut config);
    let mut engine = Engine::new(config).expect("daemon");
    engine.udp_queues = Arc::new(UdpQueues::new(128, 128));
    Arc::new(engine)
}

async fn relay(
    handler: &dyn QueuedUdpHandler,
    remote: SocketAddr,
    packets: mpsc::Receiver<Queued<Box<[u8]>>>,
    replies: mpsc::Sender<Queued<Vec<u8>>>,
) -> xudao_proxy::Result<()> {
    let client = SocketAddr::from(([192, 0, 2, 1], 12345));
    let flow = UdpFlow {
        target: Target::new(TargetHost::Ip(remote.ip()), remote.port())?,
        client,
        meta: ConnectionMeta {
            inbound: "tun".into(),
            inbound_port: 7893,
            source: client,
            client_remote: Some(remote),
            process: None,
        },
    };
    handler
        .handle_queued_udp(
            flow,
            InboundPackets::Charged(packets),
            OutboundReplies::Charged(replies, handler.queues()),
            InboundType::Tun,
        )
        .await
}

#[test]
fn daemon_queues_are_shared_per_engine_and_embedded_handlers_stay_plain() {
    let mut config = Config::default();
    assert!(
        Arc::new(Engine::new(config.clone()).unwrap())
            .queued_udp()
            .is_none()
    );
    add_test_inbound(&mut config);
    let engine = Arc::new(Engine::new(config.clone()).unwrap());
    let handler: Arc<dyn TrafficHandler> = engine.clone();
    let queues = handler.queued_udp().expect("daemon queues").queues();
    assert_eq!(engine.udp_queue_snapshot(), UdpQueues::default().snapshot());
    queues.record_flow_drop();
    assert_eq!(engine.udp_queue_snapshot().flow_drops, 1);
    assert_eq!(
        Engine::new(config).unwrap().udp_queue_snapshot().flow_drops,
        0
    );
}

#[tokio::test]
async fn reload_shares_reservations_but_pins_the_route_before_sniffing() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = peer.local_addr().unwrap();
    let mut config = Config::default();
    config.sniffer.enable = true;
    config.sniffer.parse_pure_ip = true;
    config.sniffer.protocols.insert(
        SnifferProtocol::Dns,
        vec![PortRange::new(remote.port(), remote.port()).unwrap()],
    );
    config.rules = ["DOMAIN,probe.test,DIRECT", "MATCH,REJECT"]
        .map(|rule| Rule::parse_mihomo(rule).unwrap())
        .to_vec();
    let engine = tiny_daemon(config);
    let mut server = server_without_listeners(&engine);
    let handler = server.engine().queued_udp().unwrap();
    let queues = handler.queues();
    let (tx, packets) = mpsc::channel(2);
    let (replies, mut rx) = mpsc::channel(1);
    let mut active = std::pin::pin!(relay(&*handler, remote, packets, replies));
    // Stop at the sniffer's first receive so route selection happens after reload.
    assert!(
        active
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii("probe.test.").unwrap(),
        RecordType::A,
    ));
    let first = query.to_vec().unwrap();
    let payloads = [first.as_slice(), b"second"];
    for payload in payloads {
        tx.try_send(queues.try_ingress(payload).unwrap()).unwrap();
    }
    assert!(queues.try_ingress(b"over budget").is_none());
    let held = queues.try_reply(vec![0; 128]).unwrap();
    let before = engine.udp_queue_snapshot();
    assert_eq!(before.ingress.charged_bytes, 128);
    assert_eq!(before.replies.charged_bytes, 128);
    let mut next = (*engine.config()).clone();
    next.rules = vec![Rule::parse_mihomo("MATCH,REJECT").unwrap()];
    server.reload(next).expect("rules reload");
    let current = server.engine().queued_udp().unwrap().queues();
    assert!(Arc::ptr_eq(&queues, &current));
    assert_eq!(engine.udp_queue_snapshot(), before);
    assert!(current.try_reply(vec![1]).is_none());
    drop(held);

    let roundtrip = async {
        let mut buf = [0; 128];
        for payload in payloads {
            let (len, source) = peer.recv_from(&mut buf).await?;
            assert_eq!(&buf[..len], payload);
            peer.send_to(payload, source).await?;
            let reply = rx.recv().await.expect("charged reply");
            assert_eq!(engine.udp_queue_snapshot().replies.charged_bytes, 64);
            assert_eq!(reply.into_inner(), payload);
        }
        let tracked = engine.tracker().snapshot();
        let connection = &tracked.connections[0];
        assert_eq!(connection.inbound_type, InboundType::Tun);
        assert_eq!(connection.host.as_deref(), Some("probe.test"));
        assert_eq!(connection.destination, remote.to_string());
        drop(tx);
        Ok::<(), ProxyError>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(active, roundtrip)
    })
    .await
    .expect("UDP round trip")
    .unwrap();
    let bytes = payloads.iter().map(|packet| packet.len() as u64).sum();
    assert_eq!(engine.tracker().totals(), (bytes, bytes));

    // The datapath keeps its original handler for new flows, too.
    let (tx, packets) = mpsc::channel(2);
    let (replies, _rx) = mpsc::channel(1);
    for payload in payloads {
        tx.try_send(queues.try_ingress(payload).unwrap()).unwrap();
    }
    drop(tx);
    assert!(matches!(
        relay(&*handler, remote, packets, replies).await,
        Err(ProxyError::Rejected)
    ));
    let after = engine.udp_queue_snapshot();
    assert_eq!(
        (after.ingress.charged_bytes, after.replies.charged_bytes),
        (0, 0)
    );
    assert_eq!((after.ingress.byte_drops, after.replies.byte_drops), (1, 1));
}

#[tokio::test]
async fn api_close_releases_buffered_ingress_during_udp_setup() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut config = Config::default();
    config.outbounds.insert(
        "stalled".into(),
        ConfigOutbound::Socks5(xudao_config::Socks5Outbound {
            server: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: None,
            password: None,
        }),
    );
    config.rules = vec![Rule::parse_mihomo("MATCH,stalled").unwrap()];
    let engine = tiny_daemon(config);
    let handler = Arc::clone(&engine).queued_udp().unwrap();
    let queues = handler.queues();
    let (tx, packets) = mpsc::channel(1);
    let (replies, rx) = mpsc::channel(1);
    tx.try_send(queues.try_ingress(&[0; 128]).unwrap()).unwrap();
    let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let cancel = async {
        let (mut peer, _) = listener.accept().await?;
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        assert_eq!(engine.udp_queue_snapshot().ingress.charged_bytes, 128);
        let id = engine.tracker().snapshot().connections[0].id;
        assert!(engine.tracker().close(id));
        assert_eq!(peer.read(&mut [0]).await?, 0);
        Ok::<(), ProxyError>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(relay(&*handler, remote, packets, replies), cancel)
    })
    .await
    .expect("cancel stalled UDP setup")
    .unwrap();
    assert!(tx.is_closed());
    assert!(rx.is_closed() && rx.is_empty());
    assert!(engine.tracker().snapshot().connections.is_empty());
    assert_eq!(engine.udp_queue_snapshot().ingress.charged_bytes, 0);
    assert!(queues.try_ingress(&[1; 128]).is_some());
}

#[tokio::test]
async fn api_close_cancels_a_blocked_reply_but_keeps_the_buffered_reply_charged() {
    let engine = tiny_daemon(Config {
        mode: Mode::Direct,
        ..Config::default()
    });
    let handler = Arc::clone(&engine).queued_udp().unwrap();
    let queues = handler.queues();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = peer.local_addr().unwrap();
    let (tx, packets) = mpsc::channel(1);
    let (replies, mut rx) = mpsc::channel(1);
    tx.try_send(queues.try_ingress(b"ping").unwrap()).unwrap();
    let cancel = async {
        let (_, source) = peer.recv_from(&mut [0; 4]).await?;
        peer.send_to(b"first", source).await?;
        peer.send_to(b"second", source).await?;
        // One reply occupies the only slot. The second waits with its reservation.
        while engine.udp_queue_snapshot().replies.charged_bytes != 128 {
            tokio::task::yield_now().await;
        }
        tx.try_send(queues.try_ingress(b"waiting").unwrap())
            .unwrap();
        engine.tracker().close_all();
        Ok::<(), ProxyError>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(relay(&*handler, remote, packets, replies), cancel)
    })
    .await
    .expect("cancel blocked UDP reply")
    .unwrap();
    assert!(tx.is_closed());
    let snapshot = engine.udp_queue_snapshot();
    assert_eq!(snapshot.ingress.charged_bytes, 0);
    assert_eq!(snapshot.replies.charged_bytes, 64);
    assert_eq!(rx.try_recv().unwrap().into_inner(), b"first");
    assert_eq!(engine.udp_queue_snapshot().replies.charged_bytes, 0);
    assert_eq!(engine.tracker().totals(), (4, 11));
}
