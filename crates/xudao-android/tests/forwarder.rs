#![cfg(target_os = "linux")]

mod support;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, read, write};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr, Ipv6Packet, TcpControl, TcpPacket,
    TcpRepr, TcpSeqNumber,
};
use socket2::{SockRef, Type};
use xudao_android::protect::ProtectorSlot;
use xudao_android::{
    AndroidForwarder, ForwarderError, ForwarderOptions, OwnerProtocol, OwnerUidRegistry,
    TerminalReason, build_udp_packet, parse_udp,
};
use xudao_common::net::{OutboundSockets, ProtectError};

const MTU: usize = 1500;
const WAIT: Duration = Duration::from_secs(5);
const DIRECT: &str = "dns: {enable: false}\nrules: ['MATCH,DIRECT']\n";
const CLIENT4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const CLIENT6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
const REMOTE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2);
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 17);

fn profile(root: &Path, text: &str) -> PathBuf {
    let path = root.join("vpn.yaml");
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    path
}

fn options() -> (ForwarderOptions, Arc<ProtectorSlot>, Arc<AtomicUsize>) {
    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    let count = approvals.clone();
    slot.install(move |fd: BorrowedFd<'_>| {
        let socket = SockRef::from(&fd);
        assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
        assert!(socket.peer_addr().is_err());
        count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    (
        ForwarderOptions {
            sockets: OutboundSockets::protected(slot.clone()),
            ..Default::default()
        },
        slot,
        approvals,
    )
}

fn pair(nonblocking: bool) -> (OwnedFd, OwnedFd) {
    let mut flags = SocketFlags::CLOEXEC;
    if nonblocking {
        flags |= SocketFlags::NONBLOCK;
    }
    socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap()
}

fn send(fd: &OwnedFd, bytes: &[u8]) {
    assert_eq!(write(fd, bytes).unwrap(), bytes.len());
}

fn wait_readable(fd: &impl AsFd) {
    let mut polls = [PollFd::new(fd, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut polls,
            Some(&Timespec {
                tv_sec: 5,
                tv_nsec: 0
            })
        )
        .unwrap(),
        1,
        "peer read deadline"
    );
}

fn recv(fd: &OwnedFd) -> Vec<u8> {
    wait_readable(fd);
    let mut bytes = vec![0; MTU + 1];
    let n = read(fd, &mut bytes[..]).unwrap();
    bytes.truncate(n);
    bytes
}

fn wait_for_stats(
    engine: &AndroidForwarder,
    ready: impl Fn(xudao_android::ForwarderStats) -> bool,
) {
    let deadline = Instant::now() + WAIT;
    loop {
        let stats = engine.stats().unwrap();
        if ready(stats) {
            return;
        }
        assert!(Instant::now() < deadline, "forwarder deadline: {stats:?}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn released(original: OwnedFd, peer: OwnedFd) {
    send(&original, b"owner");
    assert_eq!(recv(&peer).as_slice(), b"owner");
    drop(original);
    assert!(
        recv(&peer).is_empty(),
        "all worker duplicates must be closed"
    );
}

fn dns_profile(answer: Ipv4Addr) -> String {
    format!(
        "dns: {{enable: true, listen: '0.0.0.0:5353', enhanced-mode: redir-host, use-hosts: true, use-system-hosts: false}}\nhosts: {{vpn.test: {answer}}}\nrules: ['MATCH,REJECT']\n"
    )
}

fn query(id: u16) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(
        Name::from_ascii("vpn.test.").unwrap(),
        RecordType::A,
    ));
    msg.to_vec().unwrap()
}

fn framed(id: u16) -> Vec<u8> {
    let body = query(id);
    let mut frame = (body.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

fn answer(bytes: &[u8], id: u16, expected: Ipv4Addr) {
    let msg = Message::from_vec(bytes).unwrap();
    assert_eq!(msg.metadata.id, id);
    assert!(
        msg.answers
            .iter()
            .any(|record| matches!(&record.data, RData::A(a) if a.0 == expected))
    );
}

fn segment(
    client: SocketAddr,
    remote: SocketAddr,
    control: TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    let src = client.ip().into();
    let dst = remote.ip().into();
    let tcp = TcpRepr {
        src_port: client.port(),
        dst_port: remote.port(),
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: u16::MAX,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let ip = IpRepr::new(src, dst, IpProtocol::Tcp, tcp.buffer_len(), 64);
    let checksum = ChecksumCapabilities::default();
    let mut bytes = vec![0; ip.header_len() + tcp.buffer_len()];
    let (header, body) = bytes.split_at_mut(ip.header_len());
    ip.emit(header, &checksum);
    tcp.emit(&mut TcpPacket::new_unchecked(body), &src, &dst, &checksum);
    bytes
}

fn tcp_reply(bytes: &[u8], client: SocketAddr, remote: SocketAddr) -> TcpRepr<'_> {
    let checks = ChecksumCapabilities::default();
    let (src, dst, body) = match bytes[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(bytes).unwrap();
            let hdr = Ipv4Repr::parse(&ip, &checks).unwrap();
            (
                IpAddress::Ipv4(hdr.src_addr),
                IpAddress::Ipv4(hdr.dst_addr),
                ip.payload(),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(bytes).unwrap();
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                ip.payload(),
            )
        }
        version => panic!("unexpected IP version {version}"),
    };
    let tcp = TcpRepr::parse(&TcpPacket::new_checked(body).unwrap(), &src, &dst, &checks).unwrap();
    assert_eq!(SocketAddr::new(src.into(), tcp.src_port), remote);
    assert_eq!(SocketAddr::new(dst.into(), tcp.dst_port), client);
    tcp
}

fn open_tcp(peer: &OwnedFd, client: SocketAddr, remote: SocketAddr, payload: &[u8]) {
    let seq = TcpSeqNumber(120);
    send(
        peer,
        &segment(client, remote, TcpControl::Syn, seq, None, &[]),
    );
    let bytes = recv(peer);
    let reply = tcp_reply(&bytes, client, remote);
    assert_eq!(
        (reply.control, reply.ack_number),
        (TcpControl::Syn, Some(seq + 1))
    );
    send(
        peer,
        &segment(
            client,
            remote,
            TcpControl::None,
            seq + 1,
            Some(reply.seq_number + 1),
            payload,
        ),
    );
}

#[test]
fn mixed_packets_reach_embedded_dns_and_reload_keeps_the_listener() {
    let storage = tempfile::tempdir().unwrap();
    let root = storage.path().join("profiles");
    std::fs::create_dir(&root).unwrap();
    let path = profile(&root, &dns_profile(ANSWER));
    let (original, peer) = pair(true);
    let (options, _, approvals) = options();
    let mut engine =
        AndroidForwarder::start(&root, &path, original.as_fd(), MTU as i32, options).unwrap();
    let listener = engine.dns_listener().unwrap();
    assert!(listener.ip().is_loopback() && listener.port() != 0);
    let udp = (
        SocketAddr::from((CLIENT4, 41000)),
        SocketAddr::from((REMOTE4, 53)),
    );
    let tcp = (
        SocketAddr::from((CLIENT6, 41000)),
        SocketAddr::from((REMOTE6, 53)),
    );
    let seq = TcpSeqNumber(120);
    send(
        &peer,
        &segment(tcp.0, tcp.1, TcpControl::Syn, seq, None, &[]),
    );
    send(
        &peer,
        &build_udp_packet(udp.0, udp.1, &query(17), MTU).unwrap(),
    );
    let frame = framed(23);
    let mut got_udp = false;
    let mut response = Vec::new();
    let mut next_server = None;
    let deadline = Instant::now() + WAIT;
    while !got_udp
        || response.len() < 2
        || response.len() < 2 + u16::from_be_bytes([response[0], response[1]]) as usize
    {
        assert!(Instant::now() < deadline);
        let bytes = recv(&peer);
        if let Ok(datagram) = parse_udp(&bytes, MTU) {
            assert_eq!((datagram.source, datagram.destination), (udp.1, udp.0));
            answer(datagram.payload, 17, ANSWER);
            got_udp = true;
            continue;
        }
        let reply = tcp_reply(&bytes, tcp.0, tcp.1);
        if reply.control == TcpControl::Syn {
            assert_eq!(reply.ack_number, Some(seq + 1));
            next_server = Some(reply.seq_number + 1);
            send(
                &peer,
                &segment(tcp.0, tcp.1, TcpControl::None, seq + 1, next_server, &frame),
            );
        } else if !reply.payload.is_empty() {
            assert_eq!(Some(reply.seq_number), next_server);
            response.extend_from_slice(reply.payload);
            next_server = Some(reply.seq_number + reply.payload.len());
            send(
                &peer,
                &segment(
                    tcp.0,
                    tcp.1,
                    TcpControl::None,
                    seq + 1 + frame.len(),
                    next_server,
                    &[],
                ),
            );
        }
    }
    answer(&response[2..], 23, ANSWER);
    assert_eq!(approvals.load(Ordering::Relaxed), 2);

    profile(&root, "dns: [");
    assert_eq!(engine.reload(&path), Err(ForwarderError::Config));
    profile(&root, DIRECT);
    assert_eq!(engine.reload(&path), Err(ForwarderError::RestartRequired));
    let exchange = |id, expected| {
        send(
            &peer,
            &build_udp_packet(udp.0, udp.1, &query(id), MTU).unwrap(),
        );
        let deadline = Instant::now() + WAIT;
        loop {
            assert!(Instant::now() < deadline);
            let bytes = recv(&peer);
            if let Ok(datagram) = parse_udp(&bytes, MTU) {
                answer(datagram.payload, id, expected);
                break;
            }
        }
    };
    exchange(29, ANSWER);
    let replacement = Ipv4Addr::new(192, 0, 2, 99);
    let moved = storage.path().join("moved");
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    profile(&root, &dns_profile(ANSWER));
    profile(&moved, &dns_profile(replacement));
    engine.reload(&path).unwrap();
    assert_eq!(engine.dns_listener(), Some(listener));
    exchange(31, replacement);
    std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(engine.reload(&path), Err(ForwarderError::Config));
    exchange(32, replacement);
    let report = engine.stop().unwrap();
    assert_eq!(report.stats.tcp.established, 1);
    assert_eq!(report.stats.tcp.live_flows, 0);
    assert_eq!(report.stats.udp.egress_packets, 4);
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert!(TcpStream::connect(listener).is_err());
}

#[test]
fn private_tcp_limit_caps_flows_and_requires_restart_on_change() {
    let storage = tempfile::tempdir().unwrap();
    let root = storage.path().join("profiles");
    std::fs::create_dir(&root).unwrap();
    let path = profile(&root, "max-tcp-connections: 1\nrules: ['MATCH,DIRECT']\n");
    let (original, peer) = pair(true);
    let (options, _, _) = options();
    let mut engine =
        AndroidForwarder::start(&root, &path, original.as_fd(), MTU as i32, options).unwrap();

    send(
        &peer,
        &segment(
            SocketAddr::from((CLIENT4, 41000)),
            SocketAddr::from((REMOTE4, 443)),
            TcpControl::Syn,
            TcpSeqNumber(120),
            None,
            &[],
        ),
    );
    send(
        &peer,
        &segment(
            SocketAddr::from((CLIENT6, 41000)),
            SocketAddr::from((REMOTE6, 443)),
            TcpControl::Syn,
            TcpSeqNumber(220),
            None,
            &[],
        ),
    );
    wait_for_stats(&engine, |stats| stats.tcp.flow_limit >= 1);
    let stats = engine.stats().unwrap();
    assert_eq!(stats.tcp.live_flows, 1);
    assert_eq!(stats.tcp.flow_limit, 1);

    profile(&root, "max-tcp-connections: 2\nrules: ['MATCH,DIRECT']\n");
    assert_eq!(engine.reload(&path), Err(ForwarderError::RestartRequired));
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::Stopped);
}

#[test]
fn omitting_private_tcp_limit_requires_restart_after_explicit_cap() {
    let storage = tempfile::tempdir().unwrap();
    let root = storage.path().join("profiles");
    std::fs::create_dir(&root).unwrap();
    let path = profile(&root, "max-tcp-connections: 32\nrules: ['MATCH,DIRECT']\n");
    let (original, _peer) = pair(true);
    let (options, _, _) = options();
    let mut engine =
        AndroidForwarder::start(&root, &path, original.as_fd(), MTU as i32, options).unwrap();

    profile(&root, "rules: ['MATCH,DIRECT']\n");
    assert_eq!(engine.reload(&path), Err(ForwarderError::RestartRequired));
    assert_eq!(engine.stats().unwrap().tcp.live_flows, 0);
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::Stopped);
}

#[test]
fn invalid_profile_fails_before_a_tcp_cap_change_reports_a_restart() {
    let storage = tempfile::tempdir().unwrap();
    let root = storage.path().join("profiles");
    std::fs::create_dir(&root).unwrap();
    let path = profile(&root, "max-tcp-connections: 32\nrules: ['MATCH,DIRECT']\n");
    let (original, _peer) = pair(true);
    let (options, _, _) = options();
    let mut engine =
        AndroidForwarder::start(&root, &path, original.as_fd(), MTU as i32, options).unwrap();

    // The upstream is only rejected when the engine is built. This reload also
    // changes the cap, but an unvalidated profile must fail as a config error
    // instead of requesting a restart.
    profile(
        &root,
        "max-tcp-connections: 33\ndns: {enable: true, nameserver: ['udp://127.0.0.1:0']}\nrules: ['MATCH,DIRECT']\n",
    );
    assert_eq!(engine.reload(&path), Err(ForwarderError::Config));
    assert_eq!(engine.stats().unwrap().tcp.live_flows, 0);
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::Stopped);
}

#[test]
fn failed_start_preserves_caller_descriptor_and_status_flags() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), "dns: [");
    let (original, peer) = pair(false);
    let flags = rustix::fs::fcntl_getfl(&original).unwrap();
    let start = |options| {
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).err()
    };
    assert_eq!(start(options().0), Some(ForwarderError::Config));
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    origin.set_nonblocking(true).unwrap();
    profile(
        root.path(),
        &format!(
            "rule-providers:\n  remote: {{type: http, behavior: domain, format: text, path: rules.txt, url: 'http://{}/rules'}}\nrules: ['MATCH,DIRECT']\n",
            origin.local_addr().unwrap()
        ),
    );
    assert_eq!(start(options().0), Some(ForwarderError::Unsupported));
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!root.path().join("rules.txt").exists());
    profile(root.path(), DIRECT);
    assert_eq!(
        start(ForwarderOptions::default()),
        Some(ForwarderError::Protect)
    );
    assert_eq!(start(options().0), Some(ForwarderError::InvalidArgument));
    assert_eq!(rustix::fs::fcntl_getfl(&original).unwrap(), flags);
    released(original, peer);

    // A regular file passes the flag check and fails epoll registration after
    // the worker has bound its DNS service. The caller still owns this file.
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK)
        .open(root.path().join("non-pollable"))
        .unwrap();
    profile(root.path(), &dns_profile(ANSWER));
    assert_eq!(
        AndroidForwarder::start(root.path(), &path, file.as_fd(), MTU as i32, options().0).err(),
        Some(ForwarderError::Tun)
    );
    assert_eq!(write(&file, b"owned").unwrap(), 5);
}

#[test]
fn stop_wakes_an_idle_reader_and_eof_notifies_management() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), DIRECT);
    let (original, peer) = pair(true);
    let mut engine = AndroidForwarder::start(
        root.path(),
        &path,
        original.as_fd(),
        MTU as i32,
        options().0,
    )
    .unwrap();
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::Stopped);
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::Stopped);
    released(original, peer);

    let (original, peer) = pair(true);
    let mut engine = AndroidForwarder::start(
        root.path(),
        &path,
        original.as_fd(),
        MTU as i32,
        options().0,
    )
    .unwrap();
    let mut exit = engine.termination();
    drop(peer);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(WAIT, exit.changed())
            .await
            .unwrap()
            .unwrap()
    });
    assert_eq!(
        exit.borrow().unwrap().unwrap().terminal,
        TerminalReason::EndOfStream
    );
    assert_eq!(engine.stop().unwrap().terminal, TerminalReason::EndOfStream);
}

#[test]
fn stop_releases_the_fd_while_an_owner_call_is_blocked() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), DIRECT);
    let (original, peer) = pair(true);
    let owners = OwnerUidRegistry::default();
    let (entered, started) = mpsc::sync_channel(1);
    let (release, wait) = mpsc::sync_channel(1);
    let wait = std::sync::Mutex::new(wait);
    assert!(owners.install(CLIENT4, CLIENT6, move |_, _, _| {
        entered.send(()).unwrap();
        let _ = wait.lock().unwrap().recv();
        1234
    }));
    let (mut options, _, _) = options();
    options.owner_uid = owners.current();
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    send(
        &peer,
        &build_udp_packet(
            (CLIENT4, 1111).into(),
            (Ipv4Addr::LOCALHOST, 5555).into(),
            b"held",
            MTU,
        )
        .unwrap(),
    );
    started.recv_timeout(WAIT).unwrap();
    let report = engine.stop().unwrap();
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert_eq!(report.stats.udp.flows_closed, 1);
    released(original, peer);
    owners.revoke();
    release.send(()).unwrap();
}

#[test]
fn blocked_egress_retries_the_held_tcp_packet_or_joins_on_stop() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), DIRECT);
    for drain in [false, true] {
        let (original, peer) = pair(true);
        let mut filler = 0;
        loop {
            match write(&original, &[0x11; MTU]) {
                Ok(MTU) => filler += 1,
                Err(Errno::AGAIN) => break,
                result => panic!("prefill: {result:?}"),
            }
        }
        let (options, _, _) = options();
        let mut engine =
            AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options)
                .unwrap();
        let client = SocketAddr::from((CLIENT4, 40123));
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        upstream.set_read_timeout(Some(WAIT)).unwrap();
        let target = upstream.local_addr().unwrap();
        send(
            &peer,
            &build_udp_packet(client, target, b"held", MTU).unwrap(),
        );
        let mut body = [0; 32];
        let (n, from) = upstream.recv_from(&mut body).unwrap();
        assert_eq!(&body[..n], b"held");
        upstream.send_to(b"ack", from).unwrap();
        let remote = SocketAddr::from((REMOTE4, 443));
        for i in 1..=40 {
            send(
                &peer,
                &segment(
                    client,
                    remote,
                    TcpControl::None,
                    TcpSeqNumber(9),
                    Some(TcpSeqNumber(i)),
                    &[],
                ),
            );
        }
        wait_for_stats(&engine, |stats| stats.tcp_ingress >= 33);
        assert_eq!(engine.stats().unwrap().tcp_egress, 0);
        if drain {
            for _ in 0..filler {
                assert_eq!(recv(&peer).as_slice(), &[0x11; MTU]);
            }
            let mut next_rst = 1;
            let mut got_udp = false;
            for _ in 0..41 {
                let bytes = recv(&peer);
                if let Ok(datagram) = parse_udp(&bytes, MTU) {
                    assert_eq!(
                        (datagram.source, datagram.destination, datagram.payload),
                        (target, client, &b"ack"[..])
                    );
                    got_udp = true;
                } else {
                    let rst = tcp_reply(&bytes, client, remote);
                    assert_eq!(
                        (rst.control, rst.seq_number),
                        (TcpControl::Rst, TcpSeqNumber(next_rst))
                    );
                    next_rst += 1;
                }
            }
            assert!(got_udp);
            assert_eq!(next_rst, 41);
        }
        let report = engine.stop().unwrap();
        assert_eq!(report.terminal, TerminalReason::Stopped);
        assert_eq!(report.stats.udp.flows_closed, 1);
        if !drain {
            for _ in 0..filler {
                assert_eq!(recv(&peer).as_slice(), &[0x11; MTU]);
            }
            while read(&original, &mut [0; MTU]).is_ok() {}
        }
        // The peer sent more input than the stack could accept. The original fd
        // can still write independently of unread client packets after stop.
        released(original, peer);
    }
}

#[test]
fn udp_uid_and_first_question_select_the_original_peer_once_per_flow() {
    let root = tempfile::tempdir().unwrap();
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    let target = upstream.local_addr().unwrap();
    let path = profile(
        root.path(),
        &format!(
            "dns: {{enable: false}}\nsniffer:\n  enable: true\n  parse-pure-ip: true\n  sniff: {{DNS: {{ports: [{}]}}}}\nrules: ['AND,((DOMAIN,vpn.test),(UID,1234)),DIRECT', 'MATCH,REJECT']\n",
            target.port()
        ),
    );
    let client = SocketAddr::from((CLIENT4, 40404));
    let (lookup, observed) = mpsc::sync_channel(1);
    let owners = OwnerUidRegistry::default();
    assert!(
        owners.install(CLIENT4, CLIENT6, move |proto, local, remote| {
            lookup.try_send((proto, local, remote)).unwrap();
            1234
        })
    );
    let (mut options, _, approvals) = options();
    options.owner_uid = owners.current();
    let (original, peer) = pair(true);
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    for payload in [query(4), b"later payload".to_vec()] {
        send(
            &peer,
            &build_udp_packet(client, target, &payload, MTU).unwrap(),
        );
        let mut data = [0; 512];
        let (n, src) = upstream.recv_from(&mut data).unwrap();
        assert_eq!(&data[..n], payload.as_slice());
        upstream.send_to(&data[..n], src).unwrap();
        let reply = recv(&peer);
        let reply = parse_udp(&reply, MTU).unwrap();
        assert_eq!(
            (reply.source, reply.destination, reply.payload),
            (target, client, payload.as_slice())
        );
    }
    assert_eq!(
        observed.recv_timeout(WAIT).unwrap(),
        (OwnerProtocol::Udp, client, target)
    );
    let unassigned = SocketAddr::from(([192, 0, 2, 3], client.port()));
    send(
        &peer,
        &build_udp_packet(unassigned, target, &query(6), MTU).unwrap(),
    );
    wait_for_stats(&engine, |stats| stats.udp.flows_failed > 0);
    let report = engine.stop().unwrap();
    assert_eq!(report.stats.udp.flows_opened, 2);
    assert_eq!(report.stats.udp.egress_packets, 2);
    assert!(observed.try_recv().is_err());
    assert_eq!(approvals.load(Ordering::Relaxed), 1);
}

#[test]
fn revoking_an_inflight_dns_approval_prevents_tcp_and_udp_connect() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), &dns_profile(ANSWER));
    for transport in [Type::STREAM, Type::DGRAM] {
        let slot = Arc::new(ProtectorSlot::default());
        let (entered, socket) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::sync_channel(1);
        let wait = std::sync::Mutex::new(wait);
        slot.install(move |fd: BorrowedFd<'_>| {
            entered
                .send(SockRef::from(&fd).try_clone().unwrap())
                .unwrap();
            wait.lock().unwrap().recv_timeout(WAIT).unwrap();
            Ok(())
        })
        .unwrap();
        let (original, peer) = pair(true);
        let options = ForwarderOptions {
            sockets: OutboundSockets::protected(slot.clone()),
            ..Default::default()
        };
        let mut engine =
            AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options)
                .unwrap();
        let client = (CLIENT6, 40205).into();
        let dns = (REMOTE6, 53).into();
        if transport == Type::STREAM {
            open_tcp(&peer, client, dns, &framed(13));
        } else {
            send(
                &peer,
                &build_udp_packet(client, dns, &query(13), MTU).unwrap(),
            );
        }
        let socket = socket.recv_timeout(WAIT).unwrap();
        assert_eq!(socket.r#type().unwrap(), transport);
        slot.revoke();
        release.send(()).unwrap();
        wait_for_stats(&engine, |stats| match transport {
            Type::STREAM => stats.tcp.established == 1 && stats.tcp.live_flows == 0,
            _ => stats.udp.dns_errors == 1,
        });
        assert_eq!(slot.failures(), 1);
        assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
        assert!(socket.peer_addr().is_err());
        assert_eq!(engine.stop().unwrap().stats.udp.egress_packets, 0);
    }
}

#[test]
fn hysteria2_forwarder_sends_quic_only_after_socket_approval() {
    let root = tempfile::tempdir().unwrap();
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let path = profile(
        root.path(),
        &format!(
            "dns: {{enable: false}}\nproxies: [{{name: relay, type: hysteria2, server: 127.0.0.1, port: {port}, password: fixture}}]\nrules: ['MATCH,relay']\n"
        ),
    );
    let slot = Arc::new(ProtectorSlot::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&calls);
    slot.install(move |fd: BorrowedFd<'_>| {
        let socket = SockRef::from(&fd);
        assert_eq!(socket.r#type().unwrap(), Type::DGRAM);
        assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
        assert!(socket.peer_addr().is_err());
        if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(ProtectError);
        }
        Ok(())
    })
    .unwrap();
    let options = ForwarderOptions {
        sockets: OutboundSockets::protected(Arc::clone(&slot)),
        ..Default::default()
    };
    let (original, peer) = pair(true);
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    let client = (CLIENT4, 40808).into();
    let target = (REMOTE4, 443).into();
    open_tcp(&peer, client, target, b"first");
    wait_for_stats(&engine, |stats| {
        stats.tcp.established == 1 && stats.tcp.live_flows == 0
    });
    assert_eq!(slot.failures(), 1);
    assert_eq!(
        upstream.recv_from(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    send(
        &peer,
        &build_udp_packet(client, target, b"second", MTU).unwrap(),
    );
    wait_readable(&upstream);
    let mut packet = [0; 1500];
    let (size, _) = upstream.recv_from(&mut packet).unwrap();
    assert!(size >= 1200);
    assert_eq!(packet[0] & 0xc0, 0xc0);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    engine.stop().unwrap();
}

#[test]
fn tuic_forwarder_requires_approval_before_quic_for_tcp_and_udp() {
    let root = tempfile::tempdir().unwrap();
    let client = (CLIENT4, 40808).into();
    let target = (REMOTE4, 443).into();
    for transport in [Type::STREAM, Type::DGRAM] {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        upstream.set_nonblocking(true).unwrap();
        let port = upstream.local_addr().unwrap().port();
        let path = profile(
            root.path(),
            &format!(
                "dns: {{enable: false}}\nproxies: [{{name: relay, type: tuic, server: 127.0.0.1, port: {port}, password: fixture, uuid: 11111111-1111-4111-8111-111111111111}}]\nrules: ['MATCH,relay']\n"
            ),
        );
        let assert_silent = || {
            assert_eq!(
                upstream.recv_from(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        };
        for approve in [false, true] {
            let slot = Arc::new(ProtectorSlot::default());
            let (pending, requests) = mpsc::channel();
            slot.install(move |fd: BorrowedFd<'_>| {
                let socket = SockRef::from(&fd);
                assert_eq!(socket.r#type().unwrap(), Type::DGRAM);
                assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().port(), 0);
                assert!(socket.peer_addr().is_err());
                let (reply, decision) = mpsc::sync_channel(1);
                pending.send(reply).unwrap();
                decision.recv_timeout(WAIT).unwrap()
            })
            .unwrap();
            let options = ForwarderOptions {
                sockets: OutboundSockets::protected(slot.clone()),
                ..Default::default()
            };
            let (original, peer) = pair(true);
            let mut engine =
                AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options)
                    .unwrap();
            if transport == Type::STREAM {
                open_tcp(&peer, client, target, b"first");
            } else {
                send(
                    &peer,
                    &build_udp_packet(client, target, b"first", MTU).unwrap(),
                );
            }
            let reply = requests.recv_timeout(WAIT).unwrap();
            assert_silent();
            if approve {
                reply.send(Ok(())).unwrap();
                wait_readable(&upstream);
                let mut packet = [0; MTU];
                let (size, source) = upstream.recv_from(&mut packet).unwrap();
                assert!(source.ip().is_loopback());
                assert!((1200..=1400).contains(&size));
                assert_eq!(packet[0] & 0xb0, 0x80); // QUIC v1 Initial, ignoring the fixed bit.
                assert_eq!(&packet[1..5], &[0, 0, 0, 1]);
                assert_eq!(slot.failures(), 0);
            } else {
                reply.send(Err(ProtectError)).unwrap();
                wait_for_stats(&engine, |stats| match transport {
                    Type::STREAM => stats.tcp.established == 1 && stats.tcp.live_flows == 0,
                    _ => stats.udp.flows_failed == 1,
                });
                assert_eq!(slot.failures(), 1);
                assert_silent();
            }
            assert_eq!(engine.stop().unwrap().stats.udp.egress_packets, 0);
            assert!(requests.try_recv().is_err());
        }
    }
}

#[cfg(feature = "ssh")]
#[test]
fn ssh_uses_a_protected_tcp_socket_and_refuses_udp() {
    let root = tempfile::tempdir().unwrap();
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let fixture = include_str!("../../xudao-config/tests/fixtures/ssh/mihomo.yaml")
        .replace("ssh.example", "127.0.0.1")
        .replace(
            "port: 2222",
            &format!("port: {}", upstream.local_addr().unwrap().port()),
        );
    let path = profile(root.path(), &fixture);
    let (original, peer) = pair(true);
    let (options, _, approvals) = options();
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    let client = (CLIENT6, 40809).into();
    let target = (REMOTE6, 443).into();
    open_tcp(&peer, client, target, b"first");
    wait_readable(&upstream);
    let (mut socket, _) = upstream.accept().unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let mut banner = [0; 8];
    socket.read_exact(&mut banner).unwrap();
    assert_eq!(&banner, b"SSH-2.0-");
    send(
        &peer,
        &build_udp_packet(client, target, b"first", MTU).unwrap(),
    );
    wait_for_stats(&engine, |stats| stats.udp.handler_unsupported == 1);
    assert_eq!(approvals.load(Ordering::Relaxed), 1);
    assert_eq!(engine.stop().unwrap().stats.tcp.live_flows, 0);
}

#[test]
fn embedded_dns_upstream_requires_its_own_socket_approval() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = profile(
        root.path(),
        &format!(
            "dns: {{enable: true, enhanced-mode: redir-host, use-hosts: false, use-system-hosts: false, nameserver: ['udp://{}']}}\nrules: ['MATCH,REJECT']\n",
            upstream.local_addr().unwrap()
        ),
    );
    let slot = Arc::new(ProtectorSlot::default());
    let calls = AtomicUsize::new(0);
    let (rejected, denied) = mpsc::sync_channel(1);
    slot.install(move |fd: BorrowedFd<'_>| {
        assert_eq!(
            SockRef::from(&fd)
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
                .port(),
            0
        );
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            return Ok(());
        } // allow the listener hop
        let _ = rejected.try_send(());
        Err(ProtectError)
    })
    .unwrap();
    let (original, peer) = pair(true);
    let options = ForwarderOptions {
        sockets: OutboundSockets::protected(slot.clone()),
        ..Default::default()
    };
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    send(
        &peer,
        &build_udp_packet(
            (CLIENT4, 40204).into(),
            (REMOTE4, 53).into(),
            &query(9),
            MTU,
        )
        .unwrap(),
    );
    denied
        .recv_timeout(WAIT)
        .expect("resolver attempted to protect its upstream socket");
    engine.stop().unwrap();
    assert!(slot.failures() >= 1);
    assert_eq!(
        upstream.recv_from(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn refusal_after_reload_fails_the_core_dial_before_the_local_peer_receives() {
    let root = tempfile::tempdir().unwrap();
    let path = profile(root.path(), DIRECT);
    let (original, peer) = pair(true);
    let (options, slot, _) = options();
    let mut engine =
        AndroidForwarder::start(root.path(), &path, original.as_fd(), MTU as i32, options).unwrap();
    engine.reload(&path).unwrap();
    slot.revoke();
    assert_eq!(engine.reload(&path), Err(ForwarderError::Protect));
    slot.install(|_: BorrowedFd<'_>| Err(ProtectError)).unwrap();
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    send(
        &peer,
        &build_udp_packet(
            (CLIENT4, 40000).into(),
            upstream.local_addr().unwrap(),
            b"refused",
            MTU,
        )
        .unwrap(),
    );
    wait_for_stats(&engine, |stats| stats.udp.flows_failed > 0);
    assert_eq!(slot.failures(), 1);
    assert_eq!(
        upstream.recv_from(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(engine.stop().unwrap().stats.udp.egress_packets, 0);
}

#[test]
#[ignore = "requires /dev/net/tun, unshare, iproute2, and timeout"]
fn kernel_clients_share_one_tun_for_tcp_udp_and_framed_dns() {
    if !support::enter_netns("kernel_clients_share_one_tun_for_tcp_udp_and_framed_dns") {
        return;
    }
    const DEVICE: &str = "xudao-vpn0";
    support::ip(&["link", "set", "lo", "up"]);
    let tun = support::open_tun(DEVICE).unwrap();
    support::ip(&["link", "set", "dev", DEVICE, "mtu", "1500", "up"]);
    support::ip(&["address", "add", "192.0.2.1/32", "dev", DEVICE]);
    support::ip(&[
        "-6",
        "address",
        "add",
        "2001:db8:1::1/128",
        "dev",
        DEVICE,
        "nodad",
    ]);
    support::ip(&["route", "add", "198.51.100.2/32", "dev", DEVICE]);
    support::ip(&["-6", "route", "add", "2001:db8:2::2/128", "dev", DEVICE]);
    support::disable_checksum_offload(DEVICE);
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = echo.local_addr().unwrap().port();
    let root = tempfile::tempdir().unwrap();
    let path = profile(
        root.path(),
        &format!(
            "mode: rule\ntun: {{enable: true, mtu: 1500}}\ndns: {{enable: true, enhanced-mode: redir-host, use-hosts: true, use-system-hosts: false}}\nhosts: {{vpn.test: {ANSWER}, echo.test: 127.0.0.1}}\nsniffer:\n  enable: true\n  parse-pure-ip: true\n  override-destination: true\n  sniff: {{HTTP: {{ports: [{port}]}}}}\nrules: ['AND,((DOMAIN,echo.test),(UID,1234)),DIRECT', 'MATCH,REJECT']\n"
        ),
    );
    let owners = OwnerUidRegistry::default();
    let (seen, lookups) = mpsc::sync_channel(3);
    assert!(
        owners.install(CLIENT4, CLIENT6, move |proto, local, remote| {
            seen.try_send((proto, local, remote)).unwrap();
            1234
        })
    );
    let (mut options, _, approvals) = options();
    options.owner_uid = owners.current();
    let mut engine =
        AndroidForwarder::start(root.path(), &path, tun.as_fd(), MTU as i32, options).unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n";
    for (local, dns) in [
        (
            SocketAddr::from((CLIENT4, 0)),
            SocketAddr::from((REMOTE4, 53)),
        ),
        ((CLIENT6, 0).into(), (REMOTE6, 53).into()),
    ] {
        let tcp_target = SocketAddr::new(dns.ip(), port);
        let mut tcp = TcpStream::connect_timeout(&tcp_target, WAIT).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        tcp.write_all(request).unwrap();
        let (mut upstream, _) = echo.accept().unwrap();
        assert_eq!(
            lookups.recv_timeout(WAIT).unwrap(),
            (OwnerProtocol::Tcp, tcp.local_addr().unwrap(), tcp_target)
        );
        let mut received = vec![0; request.len()];
        upstream.read_exact(&mut received).unwrap();
        assert_eq!(received.as_slice(), request);
        // Keep the routed stream established during both DNS exchanges.
        let udp = UdpSocket::bind(local).unwrap();
        udp.set_read_timeout(Some(WAIT)).unwrap();
        udp.connect(dns).unwrap();
        udp.send(&query(11)).unwrap();
        let mut stream = TcpStream::connect_timeout(&dns, WAIT).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let frame = framed(12);
        stream.write_all(&frame[..1]).unwrap();
        stream.write_all(&frame[1..]).unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let mut bytes = vec![0; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut bytes).unwrap();
        answer(&bytes, 12, ANSWER);
        let mut buffer = [0; 512];
        let (n, from) = udp.recv_from(&mut buffer).unwrap();
        assert_eq!(from, dns);
        answer(&buffer[..n], 11, ANSWER);
        upstream.write_all(b"echo").unwrap();
        tcp.read_exact(&mut buffer[..4]).unwrap();
        assert_eq!(&buffer[..4], b"echo");
        if local.is_ipv6() {
            let report = engine.stop().unwrap();
            assert_eq!(report.terminal, TerminalReason::Stopped);
            assert_eq!(report.stats.tcp.established, 4);
            assert_eq!(report.stats.tcp.live_flows, 0);
            assert_eq!(report.stats.udp.flows_opened, 2);
            upstream.set_read_timeout(Some(WAIT)).unwrap();
            assert_eq!(
                upstream.read(&mut buffer).unwrap(),
                0,
                "joined stop closes held DIRECT stream"
            );
        }
    }
    assert!(lookups.try_recv().is_err());
    assert_eq!(approvals.load(Ordering::Relaxed), 6);
}
