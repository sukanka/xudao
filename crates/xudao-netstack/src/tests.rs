use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Waker};

use smoltcp::wire::{IpRepr, TcpSeqNumber};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot::error::TryRecvError;

use super::*;

const MTU: usize = 1500;

#[test]
fn validates_tcp_limits_against_stack_bounds() {
    let mut limits = TcpLimits::default();
    assert!(limits.validate().is_ok());

    limits.max_flows = MAX_TCP_FLOWS + 1;
    assert!(matches!(limits.validate(), Err(TcpConfigError::Limits)));
    limits.max_flows = 1;
    limits.new_flows_per_second = MAX_TCP_NEW_FLOWS_PER_SECOND + 1;
    assert!(matches!(limits.validate(), Err(TcpConfigError::Limits)));
}

fn wire(
    tuple: Tuple,
    control: TcpControl,
    seq_number: TcpSeqNumber,
    ack_number: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    let src = tuple.client.ip().into();
    let dst = tuple.original_dst.ip().into();
    let repr = TcpRepr {
        src_port: tuple.client.port(),
        dst_port: tuple.original_dst.port(),
        control,
        seq_number,
        ack_number,
        window_len: u16::MAX,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let ip = IpRepr::new(src, dst, IpProtocol::Tcp, repr.buffer_len(), 64);
    let checksum = ChecksumCapabilities::default();
    let mut packet = vec![0; ip.header_len() + repr.buffer_len()];
    let (header, body) = packet.split_at_mut(ip.header_len());
    ip.emit(header, &checksum);
    repr.emit(&mut TcpPacket::new_unchecked(body), &src, &dst, &checksum);
    packet
}

fn endpoints(v6: bool) -> Tuple {
    let (client, original_dst) = if v6 {
        ("[2001:db8:1::11]:47832", "[2001:db8:2::28]:443")
    } else {
        ("192.0.2.11:47832", "198.51.100.28:443")
    };
    Tuple {
        client: client.parse().unwrap(),
        original_dst: original_dst.parse().unwrap(),
    }
}

fn pop(stack: &mut SmoltcpNetStack) -> Vec<u8> {
    let packet = stack.packet().expect("expected TCP packet").to_vec();
    stack.consume_packet();
    packet
}

fn no_accept(_: TcpFlow) -> bool {
    panic!("unexpected dispatcher admission")
}

fn handshake(
    stack: &mut SmoltcpNetStack,
    now: Instant,
    tuple: Tuple,
    initial_payload: &[u8],
) -> (TcpFlow, TcpSeqNumber, TcpSeqNumber) {
    let seq = TcpSeqNumber(100);
    let syn = wire(tuple, TcpControl::Syn, seq, None, &[]);
    assert_eq!(stack.receive(now, &syn), PacketDisposition::Processed);
    stack.poll(now, no_accept);
    let syn_ack = pop(stack);
    let (reply, syn_ack) = parse(&syn_ack).expect("valid SYN-ACK checksums");
    assert_eq!(
        (reply.client, reply.original_dst),
        (tuple.original_dst, tuple.client)
    );
    assert_eq!(syn_ack.control, TcpControl::Syn);
    assert_eq!(syn_ack.ack_number, Some(seq + 1));
    assert_eq!(
        syn_ack.max_seg_size,
        Some(if tuple.client.is_ipv6() { 1440 } else { 1460 })
    );
    let ack = syn_ack.seq_number + 1;
    let invalid_ack = wire(
        tuple,
        TcpControl::None,
        seq + 1,
        Some(syn_ack.seq_number - 1),
        &[],
    );
    stack.receive(now, &invalid_ack);
    stack.poll(now, no_accept);
    while stack.packet().is_some() {
        stack.consume_packet();
    }
    let data = wire(tuple, TcpControl::None, seq + 1, Some(ack), initial_payload);
    assert_eq!(stack.receive(now, &data), PacketDisposition::Processed);
    let mut accepted = None;
    stack.poll(now, |flow| {
        assert!(accepted.replace(flow).is_none());
        true
    });
    let flow = accepted.expect("valid ACK establishes one flow");
    assert_eq!(
        (flow.client, flow.original_dst),
        (tuple.client, tuple.original_dst)
    );
    (flow, seq + 1 + initial_payload.len(), ack)
}

#[tokio::test]
async fn transfers_and_peeks_bytes_and_preserves_half_close_in_both_families() {
    for v6 in [false, true] {
        let now = Instant::now();
        let mut stack = SmoltcpNetStack::new(MTU, TcpLimits::default(), now).unwrap();
        let tuple = endpoints(v6);
        let (mut flow, client_seq, server_seq) = handshake(&mut stack, now, tuple, b"request");
        let mut request = [0; 7];
        assert_eq!(
            poll_fn(|cx| flow.stream.poll_peek(cx, &mut request))
                .await
                .unwrap(),
            7
        );
        assert_eq!(&request, b"request");
        request.fill(0);
        flow.stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");

        // The client half-closes first; the handler must still be able to reply.
        let fin = wire(tuple, TcpControl::Fin, client_seq, Some(server_seq), &[]);
        assert_eq!(stack.receive(now, &fin), PacketDisposition::Processed);
        stack.poll(now, no_accept);
        assert_eq!(flow.stream.read(&mut request).await.unwrap(), 0);
        flow.stream.write_all(b"reply").await.unwrap();
        stack.poll(now, no_accept);
        flow.stream.shutdown().await.unwrap();
        stack.poll(now, no_accept);
        let mut reply = Vec::new();
        let mut fin_ack = None;
        while stack.packet().is_some() {
            let packet = pop(&mut stack);
            let (reversed, repr) = parse(&packet).unwrap();
            assert_eq!(
                (reversed.client, reversed.original_dst),
                (tuple.original_dst, tuple.client)
            );
            reply.extend_from_slice(repr.payload);
            if repr.control == TcpControl::Fin {
                fin_ack = Some(repr.seq_number + repr.payload.len() + 1);
            }
        }
        assert_eq!(reply, b"reply");
        let ack = wire(
            tuple,
            TcpControl::None,
            client_seq + 1,
            Some(fin_ack.expect("server FIN")),
            &[],
        );
        stack.receive(now, &ack);
        assert_eq!(flow.cancelled.try_recv(), Err(TryRecvError::Empty));
        stack.finish(flow.id, true);
        stack.poll(now, no_accept);
        assert_eq!(stack.stats().live_flows, 0);
    }
}

#[test]
fn rejects_bad_packets_and_resets_unknown_and_over_capacity_tuples() {
    let now = Instant::now();
    let limits = TcpLimits {
        max_flows: 1,
        new_flows_per_second: 1,
        handshake_timeout: Duration::from_millis(50),
        ..TcpLimits::default()
    };
    let mut stack = SmoltcpNetStack::new(MTU, limits, now).unwrap();
    let first = endpoints(false);
    let second = endpoints(true);
    let syn = wire(first, TcpControl::Syn, TcpSeqNumber(1), None, &[]);
    let mut bad = syn.clone();
    bad[8] ^= 1;
    assert_eq!(stack.receive(now, &bad), PacketDisposition::Malformed);
    let mut bad = syn.clone();
    bad[36] ^= 1;
    assert_eq!(stack.receive(now, &bad), PacketDisposition::Malformed);
    assert_eq!(stack.receive(now, &syn[..37]), PacketDisposition::Malformed);
    let mut fragment = syn.clone();
    fragment[6] |= 0x20;
    assert_eq!(
        stack.receive(now, &fragment),
        PacketDisposition::Unsupported
    );
    assert_eq!(
        stack.receive(now, &[0; MTU + 1]),
        PacketDisposition::Oversized
    );
    let mut ext = wire(second, TcpControl::Syn, TcpSeqNumber(2), None, &[]);
    ext[6] = 44;
    assert_eq!(stack.receive(now, &ext), PacketDisposition::Unsupported);
    assert_eq!(stack.stats().live_flows, 0);

    let unknown = wire(
        second,
        TcpControl::None,
        TcpSeqNumber(7),
        Some(TcpSeqNumber(22)),
        &[],
    );
    stack.receive(now, &unknown);
    let rst = pop(&mut stack);
    let (_, rst) = parse(&rst).unwrap();
    assert_eq!(
        (rst.control, rst.seq_number),
        (TcpControl::Rst, TcpSeqNumber(22))
    );
    let other_syn = wire(second, TcpControl::Syn, TcpSeqNumber(13), None, &[]);
    stack.receive(now, &syn);
    stack.poll(now, no_accept);
    pop(&mut stack);
    stack.receive(now, &other_syn);
    let rst = pop(&mut stack);
    let (reversed, rst) = parse(&rst).unwrap();
    assert_eq!(reversed.client, second.original_dst);
    assert_eq!(
        (rst.control, rst.ack_number),
        (TcpControl::Rst, Some(TcpSeqNumber(14)))
    );
    assert_eq!(stack.stats().flow_limit, 1);

    let expired = now + limits.handshake_timeout;
    stack.poll(expired, no_accept);
    let rst = pop(&mut stack);
    assert_eq!(parse(&rst).unwrap().1.control, TcpControl::Rst);
    assert_eq!(stack.stats().live_flows, 0);
    assert_eq!(stack.stats().handshake_expired, 1);
    stack.receive(expired, &other_syn);
    assert_eq!(stack.stats().admission_limit, 1);
    pop(&mut stack);
    stack.receive(now + ADMISSION_WINDOW, &other_syn);
    assert_eq!(stack.stats().live_flows, 1);
}

#[tokio::test]
async fn bounds_stream_writes_and_cancels_on_reset_or_idle_expiry() {
    for reset in [false, true] {
        let now = Instant::now();
        let limits = TcpLimits {
            idle_timeout: Duration::from_secs(2),
            ..TcpLimits::default()
        };
        let mut stack = SmoltcpNetStack::new(MTU, limits, now).unwrap();
        let tuple = endpoints(false);
        let (mut flow, client_seq, server_seq) = handshake(&mut stack, now, tuple, &[]);
        let oversized = [42; BUFFER_BYTES + 1];
        assert_eq!(flow.stream.write(&oversized).await.unwrap(), BUFFER_BYTES);
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut flow.stream).poll_write(cx, b"x").is_pending());
        stack.poll(now, no_accept);
        assert_eq!(flow.stream.write(b"x").await.unwrap(), 1);
        if reset {
            let reset = wire(tuple, TcpControl::Rst, client_seq, Some(server_seq), &[]);
            stack.receive(now, &reset);
            stack.poll(now, no_accept);
        } else {
            stack.poll(
                now + limits.idle_timeout + Duration::from_millis(1),
                no_accept,
            );
        }
        assert_eq!(stack.stats().live_flows, 0);
        assert!(flow.cancelled.await.is_err());
        let error = flow.stream.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
}

#[test]
fn full_packet_queue_defers_ingress_without_losing_its_reset() {
    let now = Instant::now();
    let mut stack = SmoltcpNetStack::new(MTU, TcpLimits::default(), now).unwrap();
    let packet = wire(
        endpoints(false),
        TcpControl::None,
        TcpSeqNumber(1),
        Some(TcpSeqNumber(2)),
        &[],
    );
    for _ in 0..32 {
        assert_eq!(stack.receive(now, &packet), PacketDisposition::Processed);
    }
    assert_eq!(
        stack.receive(now, &packet),
        PacketDisposition::Backpressured
    );
    assert_eq!(stack.stats().unknown_tuple, 32);
    pop(&mut stack);
    assert_eq!(stack.receive(now, &packet), PacketDisposition::Processed);
    assert_eq!(stack.stats().unknown_tuple, 33);
}
