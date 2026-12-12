use super::*;
use tokio::time::timeout;

struct EchoPair(Arc<UdpQueues>);

#[async_trait]
impl TrafficHandler for EchoPair {
    fn queued_udp(self: Arc<Self>) -> Option<Arc<dyn QueuedUdpHandler>> {
        Some(self)
    }

    async fn handle_tcp(
        &self,
        _: Target,
        _: xudao_proxy::BoxedPeekableStream,
        _: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        unreachable!("UDP test")
    }
}

#[async_trait]
impl QueuedUdpHandler for EchoPair {
    fn queues(&self) -> Arc<UdpQueues> {
        Arc::clone(&self.0)
    }

    async fn handle_queued_udp(
        &self,
        flow: UdpFlow,
        mut packets: InboundPackets,
        replies: OutboundReplies,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        assert_eq!(inbound_type, InboundType::Tun);
        assert_eq!(flow.meta.source, flow.client);
        assert_eq!(flow.meta.client_remote, Some(packet(443, &[]).dst));
        assert!(matches!(packets, InboundPackets::Charged(_)));
        let OutboundReplies::Charged(sender, queues) = replies else {
            panic!("expected charged replies")
        };
        assert!(Arc::ptr_eq(&queues, &self.0));
        // Stay live after the first echo. Complete in the same poll as the
        // second send so the last reply must go through the final drain.
        for _ in 0..2 {
            let payload = packets.recv().await.expect("packet");
            let reply = queues.try_reply(payload).expect("reply budget");
            sender.send(reply).await.expect("reply channel");
        }
        Ok(())
    }
}

fn relay(ingress: usize, replies: usize) -> (UdpRelay, WriterReplies) {
    UdpRelay::new(
        "transparent".into(),
        7893,
        nft::DnsTargets::default(),
        Arc::new(EchoPair(Arc::new(UdpQueues::new(ingress, replies)))),
    )
}

fn packet(port: u16, payload: &[u8]) -> UdpPacket<'_> {
    UdpPacket {
        src: v4_client(),
        dst: SocketAddr::from(([203, 0, 113, 5], port)),
        payload,
    }
}

fn assert_released(relay: &UdpRelay) {
    assert!(lock_table(&relay.table).entries.is_empty());
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.ingress.charged_bytes, 0);
    assert_eq!(snapshot.replies.charged_bytes, 0);
}

async fn wait_for_reply(replies: &WriterReplies) {
    timeout(Duration::from_secs(1), async {
        while replies.0.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("live flow forwarded its reply");
}

#[test]
fn byte_refusals_leave_no_flow_and_one_receive_restores_capacity() {
    let (relay, _writer) = relay(129, 0);
    relay.dispatch(packet(443, &[0; 130]));
    assert_released(&relay);
    let (flow, input) = relay.admit(packet(443, &[1; 65])).expect("first packet");
    let FlowInput::Charged(_, mut packets) = input else {
        panic!("expected charged ingress")
    };
    relay.dispatch(packet(443, &[]));
    relay.dispatch(packet(443, b"over"));
    relay.dispatch(packet(80, b"new flow"));
    assert_eq!(lock_table(&relay.table).entries.len(), 1);
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.ingress.charged_bytes, 129);
    assert_eq!(snapshot.ingress.byte_drops, 3);
    assert_eq!(snapshot.ingress_slot_drops, 0);
    assert_eq!(&*packets.try_recv().expect("first").into_inner(), &[1; 65]);
    assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 64);
    let second = relay.admit(packet(80, &[2; 65])).expect("reused bytes");
    assert!(
        packets
            .try_recv()
            .expect("empty datagram")
            .into_inner()
            .is_empty()
    );
    assert!(packets.try_recv().is_err());
    drop((packets, flow, second));
    assert_released(&relay);
}

#[test]
fn slot_refusals_precede_byte_admission_and_exclude_closed_channels() {
    let queues = UdpQueues::new(64, 0);
    let (sender, receiver) = mpsc::channel(1);
    let entry = FlowEntry::Charged(sender);
    assert!(entry.enqueue(&queues, &[0; 65]).is_none());
    assert!(entry.enqueue(&queues, b"fits").is_some());
    assert!(entry.enqueue(&queues, b"full").is_none());
    drop(receiver);
    assert!(entry.enqueue(&queues, b"closed").is_none());
    let snapshot = queues.snapshot();
    assert_eq!(snapshot.ingress.byte_drops, 1);
    assert_eq!(snapshot.ingress_slot_drops, 1);
    assert_eq!(snapshot.ingress.charged_bytes, 0);
}

#[test]
fn hijacked_dns_uses_the_shared_budget_even_for_plain_handlers() {
    let (record, _flows) = mpsc::channel(1);
    let dns = SocketAddr::from((Ipv4Addr::LOCALHOST, 1053));
    let targets = nft::DnsTargets {
        ipv4: Some(dns),
        ipv6: None,
    };
    let (mut plain, _plain_writer) =
        UdpRelay::new("plain".into(), 7893, targets, Arc::new(RecordFlow(record)));
    plain.queues = Arc::new(UdpQueues::new(64, 64));
    let (mut charged, _charged_writer) = relay(64, 64);
    charged.dns_targets = targets;
    for relay in [&plain, &charged] {
        let (flow, input) = relay.admit(packet(53, b"query")).expect("DNS flow");
        assert_eq!(flow.key.target, packet(53, &[]).dst);
        assert!(
            matches!(input, FlowInput::Charged(ChargedTarget::Dns(target), _) if target == dns)
        );
        assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 64);
        relay.dispatch(packet(53, b"over"));
        let other = relay.admit(UdpPacket {
            src: v6_client(),
            dst: SocketAddr::from((Ipv6Addr::LOCALHOST, 53)),
            payload: b"uncaptured family",
        });
        if relay.queued.is_some() {
            assert!(other.is_none());
            assert_eq!(relay.queues.snapshot().ingress.byte_drops, 2);
        } else {
            assert!(matches!(other, Some((_, FlowInput::Plain(..)))));
            assert_eq!(relay.queues.snapshot().ingress.byte_drops, 1);
        }
        drop((other, flow, input));
        assert_released(relay);
    }
}

#[tokio::test]
async fn plain_handler_keeps_running_after_a_writer_byte_refusal() {
    let (record, _flows) = mpsc::channel(1);
    let (mut relay, mut replies) = UdpRelay::new(
        "plain".into(),
        7893,
        nft::DnsTargets::default(),
        Arc::new(RecordFlow(record)),
    );
    relay.queues = Arc::new(UdpQueues::new(0, 64));
    let (flow, input) = relay.admit(packet(443, &[1; 65])).expect("plain ingress");
    relay.dispatch(packet(443, b"fits"));
    let task = tokio::spawn(flow.run(input));
    wait_for_reply(&replies).await;
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.ingress.byte_drops, 0);
    assert_eq!(snapshot.replies.byte_drops, 1);
    assert_eq!(snapshot.replies.charged_bytes, 64);
    assert_eq!(
        replies.recv().await.expect("accepted echo").payload,
        b"fits"
    );
    drop(replies);
    timeout(Duration::from_secs(1), task)
        .await
        .expect("writer shutdown")
        .expect("handler completed");
    assert_released(&relay);
}

#[tokio::test]
async fn live_and_final_drains_keep_one_charge_until_writer_dequeue() {
    let (relay, mut replies) = relay(64, 64);
    let (flow, input) = relay.admit(packet(443, b"first")).expect("admitted");
    let key = flow.key;
    let task = tokio::spawn(flow.run(input));
    wait_for_reply(&replies).await;
    assert!(!task.is_finished());
    assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 0);
    assert_eq!(relay.queues.snapshot().replies.charged_bytes, 64);
    let reply = replies.recv().await.expect("live reply");
    assert_eq!(reply.key, key);
    assert_eq!(reply.payload, b"first");
    assert_eq!(relay.queues.snapshot().replies.charged_bytes, 0);

    relay.dispatch(packet(443, b"last"));
    timeout(Duration::from_secs(1), task)
        .await
        .expect("last packet")
        .expect("handler completed");
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.replies.byte_drops, 0);
    assert_eq!(snapshot.replies.charged_bytes, 64);
    let reply = replies.recv().await.expect("final reply");
    assert_eq!(reply.key, key);
    assert_eq!(reply.payload, b"last");
    assert_released(&relay);
}

#[tokio::test]
async fn full_writer_drops_only_the_arriving_reply() {
    let (mut relay, _) = relay(128, 128);
    let (writer, receiver) = mpsc::channel(1);
    relay.writer = writer;
    let mut replies = WriterReplies(receiver);
    let (flow, input) = relay.admit(packet(443, b"keep")).expect("admitted");
    relay.dispatch(packet(443, b"drop"));
    flow.run(input).await;
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.writer_slot_drops, 1);
    assert_eq!(snapshot.replies.byte_drops, 0);
    assert_eq!(snapshot.replies.charged_bytes, 64);
    assert_eq!(replies.recv().await.expect("first reply").payload, b"keep");
    assert_released(&relay);
}

#[tokio::test]
async fn failed_setup_and_abort_before_first_poll_remove_the_registration() {
    let (relay, _writer) = relay(128, 64);
    let (flow, input) = relay.admit(packet(0, b"invalid target")).expect("admitted");
    flow.run(input).await;
    assert_released(&relay);
    let (flow, input) = relay.admit(packet(443, b"unpolled")).expect("admitted");
    relay.dispatch(packet(443, b"buffered"));
    let task = tokio::spawn(flow.run(input));
    task.abort();
    assert!(task.await.expect_err("aborted").is_cancelled());
    assert_eq!(relay.queues.snapshot().replies.peak_bytes, 0);
    assert_released(&relay);
}

#[tokio::test]
async fn abort_releases_ingress_but_queued_reply_belongs_to_writer() {
    let (relay, replies) = relay(64, 64);
    let (flow, input) = relay.admit(packet(443, b"first")).expect("admitted");
    let task = tokio::spawn(flow.run(input));
    wait_for_reply(&replies).await;
    relay.dispatch(packet(443, b"buffered"));
    task.abort();
    assert!(task.await.expect_err("aborted").is_cancelled());
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.ingress.charged_bytes, 0);
    assert_eq!(snapshot.replies.charged_bytes, 64);
    drop(replies);
    assert_released(&relay);
}

#[tokio::test]
async fn losing_either_endpoint_stops_the_peer_and_releases_a_racing_send() {
    for abort_reader in [true, false] {
        let (relay, replies) = relay(64, 128);
        let queues = Arc::clone(&relay.queues);
        let table = Arc::clone(&relay.table);
        let (flow, input) = relay.admit(packet(443, b"live")).expect("admitted");
        let key = flow.key;
        let task = tokio::spawn(flow.run(input));
        wait_for_reply(&replies).await;
        let late = queues.try_reply(vec![1]).expect("racing reply");
        let permit = relay
            .writer
            .clone()
            .try_reserve_owned()
            .expect("writer slot");
        let (reader, writer) = spawn_udp(
            async move {
                let _relay = relay;
                std::future::pending().await
            },
            async move {
                let _replies = replies;
                std::future::pending().await
            },
        );
        if abort_reader {
            reader.abort()
        } else {
            writer.abort()
        }
        timeout(Duration::from_secs(1), async {
            assert_eq!(reader.await.is_err(), abort_reader);
            assert_eq!(writer.await.is_err(), !abort_reader);
            task.await.expect("writer closure interrupted handler");
        })
        .await
        .expect("endpoint shutdown");
        drop(permit.send((key, late)));
        assert!(lock_table(&table).entries.is_empty());
        let snapshot = queues.snapshot();
        assert_eq!(snapshot.ingress.charged_bytes, 0);
        assert_eq!(snapshot.replies.charged_bytes, 0);
        assert_eq!(snapshot.writer_slot_drops, 0);
    }
}
