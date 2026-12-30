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
        None,
        Arc::new(EchoPair(Arc::new(UdpQueues::new(ingress, replies)))),
    )
}

fn packet(port: u16, payload: &[u8]) -> UdpPacket<'_> {
    UdpPacket {
        src: v4_client(),
        dst: SocketAddr::from(([203, 0, 113, 5], port)),
        dscp: None,
        payload,
    }
}

fn assert_released(relay: &UdpRelay) {
    assert!(lock_table(&relay.table).entries.is_empty());
    assert!(lock_table(&relay.table).pending.is_empty());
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

fn readmit_closed_flow(relay: &UdpRelay) -> (ActiveFlow, FlowInput) {
    let (old, input) = relay.admit(packet(443, b"old")).expect("first flow");
    drop(input);
    // The handler has closed ingress but ActiveFlow can still be draining replies.
    let (fresh, input) = relay
        .admit(packet(443, b"initial"))
        .expect("closed receiver must not lose the next Initial");
    assert_eq!(fresh.generation.key, old.generation.key);
    drop(old);
    assert!(relay.admit(packet(443, b"next")).is_none());
    assert_eq!(lock_table(&relay.table).entries.len(), 1);
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.flow_drops, 0);
    assert_eq!(snapshot.ingress_slot_drops, 0);
    assert_eq!(snapshot.ingress.byte_drops, 0);
    (fresh, input)
}

#[test]
fn closed_charged_receiver_readmits_initial_before_old_guard_drops() {
    let (relay, _writer) = relay(128, 0);
    let (flow, input) = readmit_closed_flow(&relay);
    let FlowInput::Charged(_, mut packets) = input else {
        panic!("expected charged ingress")
    };
    assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 128);
    assert_eq!(
        &*packets.try_recv().expect("initial").into_inner(),
        b"initial"
    );
    assert_eq!(&*packets.try_recv().expect("next").into_inner(), b"next");
    assert!(packets.try_recv().is_err());
    drop(flow);
    assert_released(&relay);
}

#[test]
fn closed_plain_receiver_readmits_initial_before_old_guard_drops() {
    let (record, _flows) = mpsc::channel(1);
    let (relay, _writer) = UdpRelay::new("plain".into(), 7893, None, Arc::new(RecordFlow(record)));
    let (flow, input) = readmit_closed_flow(&relay);
    let FlowInput::Plain(_, mut packets) = input else {
        panic!("expected plain ingress")
    };
    assert_eq!(relay.queues.snapshot().ingress.peak_bytes, 0);
    assert_eq!(packets.try_recv().expect("initial"), b"initial");
    assert_eq!(packets.try_recv().expect("next"), b"next");
    assert!(packets.try_recv().is_err());
    drop(flow);
    assert_released(&relay);
}

#[test]
fn concurrent_arrivals_replace_one_closed_flow_at_capacity() {
    let (relay, _writer) = relay(128, 0);
    let (old, input) = relay.admit(packet(443, b"old")).expect("first flow");
    drop(input);
    let _rx = fill_flow_table(&relay);
    assert!(relay.admit(packet(80, b"other key")).is_none());

    let start = std::sync::Barrier::new(2);
    let send = |payload: &[u8]| {
        start.wait();
        relay.admit(packet(443, payload))
    };
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| send(b"a"));
        let b = send(b"b");
        (a.join().expect("first admission"), b)
    });
    assert_ne!(a.is_some(), b.is_some());
    let (flow, FlowInput::Charged(_, mut packets)) = a.or(b).expect("one replacement") else {
        panic!("expected charged ingress")
    };
    drop(old);
    assert_eq!(lock_table(&relay.table).entries.len(), FLOW_CAPACITY);
    assert!(lock_table(&relay.table).full_warned);
    assert_eq!(relay.queues.snapshot().flow_drops, 1);
    let first = packets.try_recv().expect("first arrival").into_inner();
    let second = packets.try_recv().expect("second arrival").into_inner();
    assert!(matches!((&*first, &*second), (b"a", b"b") | (b"b", b"a")));
    assert!(packets.try_recv().is_err());
    assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 0);
    drop(flow);
    assert_eq!(lock_table(&relay.table).entries.len(), FLOW_CAPACITY - 1);
    assert!(!lock_table(&relay.table).full_warned);
}

#[tokio::test]
async fn supersession_wakes_pending_handler_after_ingress_closes() {
    let (relay, _writer) = relay(64, 64);
    let (mut old, input) = relay.admit(packet(443, b"old")).expect("first flow");
    let (ready, started) = oneshot::channel();
    let task = tokio::spawn(async move {
        old.drive(
            async |replies| {
                drop(input);
                ready.send(replies).expect("handler started");
                std::future::pending().await
            },
            |_, payload| Some(payload),
        )
        .await
        .expect("old drive");
    });
    let replies = started.await.expect("ingress closed");
    assert!(relay.admit(packet(443, &[0; 65])).is_none());
    tokio::task::yield_now().await;
    assert!(
        !replies.is_closed(),
        "byte refusal must leave the handler live"
    );

    let fresh = relay.admit(packet(443, b"fresh")).expect("replacement");
    timeout(Duration::from_secs(1), task)
        .await
        .expect("replacement must wake the pending drive")
        .expect("old task exited");
    assert!(replies.is_closed());
    assert_eq!(lock_table(&relay.table).entries.len(), 1);
    drop(fresh);
    assert_released(&relay);
}

#[tokio::test]
async fn supersession_before_first_poll_skips_handler() {
    let (relay, _writer) = relay(64, 64);
    let (mut old, input) = relay.admit(packet(443, b"old")).expect("first flow");
    drop(input);
    let drive = old.drive(
        async |_| panic!("superseded handler was polled"),
        UdpQueues::try_reply,
    );
    let fresh = relay.admit(packet(443, b"fresh")).expect("replacement");
    drive.await.expect("old drive");
    drop(old);
    drop(fresh);
    assert_released(&relay);
}

#[tokio::test]
async fn completed_flow_reuse_discards_only_prior_queued_replies() {
    let (relay, mut replies) = relay(128, 384);
    for (first, last) in [
        (b"old-1", b"old-2"),
        (b"mid-1", b"mid-2"),
        (b"new-1", b"new-2"),
    ] {
        let (flow, input) = relay.admit(packet(443, first)).expect("admitted");
        relay.dispatch(packet(443, last));
        flow.run(input).await;
        assert!(lock_table(&relay.table).entries.is_empty());
        assert_eq!(lock_table(&relay.table).pending.len(), 1);
    }
    assert_eq!(relay.queues.snapshot().replies.charged_bytes, 384);
    assert_eq!(replies.recv().await.unwrap().payload, b"new-1");
    assert_eq!(relay.queues.snapshot().replies.charged_bytes, 64);
    assert_eq!(replies.recv().await.unwrap().payload, b"new-2");
    assert_released(&relay);
}

#[tokio::test]
async fn completed_flow_replies_survive_refused_reuse() {
    let (relay, mut replies) = relay(128, 128);
    let (flow, input) = relay.admit(packet(443, b"first")).unwrap();
    relay.dispatch(packet(443, b"last"));
    flow.run(input).await;
    assert!(relay.admit(packet(443, &[0; 129])).is_none());
    assert_eq!(relay.queues.snapshot().ingress.byte_drops, 1);
    assert_eq!(replies.recv().await.unwrap().payload, b"first");
    let _rx = fill_flow_table(&relay);
    assert!(relay.admit(packet(443, b"no room")).is_none());
    assert_eq!(relay.queues.snapshot().flow_drops, 1);
    assert_eq!(replies.recv().await.unwrap().payload, b"last");
    lock_table(&relay.table).entries.clear();
    assert_released(&relay);
}

#[tokio::test]
async fn pending_generations_are_bounded_by_writer_slots_and_released_on_close() {
    let (mut relay, _) = relay(128, 256);
    let (writer, replies) = mpsc::channel(2);
    relay.writer = writer;
    for port in 10000..10032 {
        let request = UdpPacket {
            src: SocketAddr::from(([192, 0, 2, 10], port)),
            ..packet(443, b"reply")
        };
        let (mut flow, input) = relay.admit(request).unwrap();
        drop(input);
        flow.drive(
            async |sender| {
                sender.send(vec![1]).await.unwrap();
                Ok(())
            },
            UdpQueues::try_reply,
        )
        .await
        .unwrap();
    }
    assert_eq!(replies.len(), 2);
    assert_eq!(lock_table(&relay.table).pending.len(), 2);
    assert_eq!(relay.queues.snapshot().writer_slot_drops, 30);
    drop(replies);
    assert_released(&relay);
}

#[tokio::test]
async fn replacement_discards_queued_and_late_replies_only_after_admission() {
    let (relay, mut replies) = relay(128, 192);
    let (mut old, input) = relay.admit(packet(443, b"old")).expect("first flow");
    let generation = Arc::clone(&old.generation);
    let mut replacement = None;
    old.drive(
        async |sender| {
            let queued = relay.queues.try_reply(b"queued".to_vec()).expect("budget");
            sender.send(queued).await.expect("queued reply");
            wait_for_reply(&replies).await;
            drop(input);
            assert!(relay.admit(packet(443, &[0; 129])).is_none());
            assert_eq!(relay.queues.snapshot().ingress.byte_drops, 1);
            assert!(!generation.superseded.load(Ordering::Relaxed));
            replacement = relay.admit(packet(443, b"fresh"));
            let late = relay.queues.try_reply(b"late".to_vec()).expect("budget");
            sender.send(late).await.expect("late reply");
            Ok(())
        },
        |_, payload| Some(payload),
    )
    .await
    .expect("old handler");
    drop(old);
    assert_eq!(relay.queues.snapshot().replies.charged_bytes, 64);
    let (fresh, input) = replacement.expect("replacement");
    relay.dispatch(packet(443, b"last"));
    fresh.run(input).await;
    assert_eq!(replies.recv().await.expect("first echo").payload, b"fresh");
    assert_eq!(replies.recv().await.expect("final echo").payload, b"last");
    assert_released(&relay);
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
    let (relay, _writer) = relay(64 * UDP_CHANNEL_CAPACITY, 0);
    let (flow, FlowInput::Charged(_, mut packets)) =
        relay.admit(packet(443, b"first")).expect("first flow")
    else {
        panic!("expected charged ingress")
    };
    for _ in 1..UDP_CHANNEL_CAPACITY - 1 {
        assert!(relay.admit(packet(443, b"fits")).is_none());
    }
    // A byte refusal must release the last slot for a smaller packet.
    assert!(relay.admit(packet(443, &[0; 65])).is_none());
    assert!(relay.admit(packet(443, b"fits")).is_none());
    assert!(relay.admit(packet(443, b"full")).is_none());
    assert_eq!(&*packets.try_recv().expect("first").into_inner(), b"first");
    assert!(relay.admit(packet(443, b"next")).is_none());
    assert_eq!(packets.len(), UDP_CHANNEL_CAPACITY);
    drop(packets);
    let replacement = relay.admit(packet(443, b"closed")).expect("replacement");
    let snapshot = relay.queues.snapshot();
    assert_eq!(snapshot.ingress.byte_drops, 1);
    assert_eq!(snapshot.ingress_slot_drops, 1);
    drop((flow, replacement));
    assert_released(&relay);
}

#[test]
fn hijacked_dns_uses_the_shared_budget_even_for_plain_handlers() {
    let (record, _flows) = mpsc::channel(1);
    let dns = SocketAddr::from((Ipv4Addr::LOCALHOST, 1053));
    let targets = Some(nft::DnsTargets {
        ipv4: Some(dns),
        ipv6: None,
    });
    let (mut plain, _plain_writer) =
        UdpRelay::new("plain".into(), 7893, targets, Arc::new(RecordFlow(record)));
    plain.queues = Arc::new(UdpQueues::new(64, 64));
    let (mut charged, _charged_writer) = relay(64, 64);
    charged.dns_targets = targets;
    for relay in [&plain, &charged] {
        let (flow, input) = relay.admit(packet(53, b"query")).expect("DNS flow");
        assert_eq!(flow.generation.key.target, packet(53, &[]).dst);
        assert!(
            matches!(input, FlowInput::Charged(ChargedTarget::Dns(target), _) if target == dns)
        );
        assert_eq!(relay.queues.snapshot().ingress.charged_bytes, 64);
        relay.dispatch(packet(53, b"over"));
        let other = relay.admit(UdpPacket {
            src: v6_client(),
            dst: SocketAddr::from((Ipv6Addr::LOCALHOST, 53)),
            dscp: None,
            payload: b"uncaptured family",
        });
        assert!(
            other.is_none(),
            "missing DNS family must not reach a handler"
        );
        assert_eq!(relay.queues.snapshot().ingress.byte_drops, 1);
        drop((flow, input));
        assert_released(relay);
    }
}

#[tokio::test]
async fn plain_handler_keeps_running_after_a_writer_byte_refusal() {
    let (record, _flows) = mpsc::channel(1);
    let (mut relay, mut replies) =
        UdpRelay::new("plain".into(), 7893, None, Arc::new(RecordFlow(record)));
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
    let key = flow.generation.key;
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
        let generation = Arc::clone(&flow.generation);
        let task = tokio::spawn(flow.run(input));
        wait_for_reply(&replies).await;
        let late = QueuedReply {
            generation,
            payload: queues.try_reply(vec![1]).expect("racing reply"),
        };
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
        drop(permit.send(late));
        assert!(lock_table(&table).entries.is_empty());
        assert!(lock_table(&table).pending.is_empty());
        let snapshot = queues.snapshot();
        assert_eq!(snapshot.ingress.charged_bytes, 0);
        assert_eq!(snapshot.replies.charged_bytes, 0);
        assert_eq!(snapshot.writer_slot_drops, 0);
    }
}
