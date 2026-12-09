#![cfg(any(target_os = "android", target_os = "linux"))]

use std::os::fd::{AsFd, OwnedFd};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::{Errno, FdFlags, fcntl_getfd, fcntl_setfd, read, write};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use xudao_android::{FdTun, MAX_PACKET_MTU, PacketError, PacketRead, PacketWrite};

const MTU: usize = 1500;
const PREFILL: [u8; MTU] = [0x19; MTU];
const TIMEOUT: Duration = Duration::from_secs(3);

fn packet_pair(flags: SocketFlags) -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | flags,
        None,
    )
    .unwrap()
}

fn assert_packet(fd: impl AsFd, expected: &[u8]) {
    let mut buffer = [0; MTU + 1];
    let len = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..len], expected);
}

fn assert_would_block(fd: impl AsFd) {
    assert_eq!(read(fd, &mut [0; 1]), Err(Errno::AGAIN));
}

fn saturate(fd: &OwnedFd) -> usize {
    for count in 0..16_384 {
        match write(fd, &PREFILL) {
            Ok(len) => assert_eq!(len, PREFILL.len()),
            Err(Errno::AGAIN) => {
                assert!(count > 0);
                return count;
            }
            other => panic!("unexpected prefill result: {other:?}"),
        }
    }
    panic!("test socket did not apply backpressure");
}

fn start<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> (JoinHandle<()>, Receiver<T>) {
    let (started, starting) = mpsc::sync_channel(0);
    let (finished, result) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        started.send(()).unwrap();
        let _ = finished.send(operation());
    });
    starting.recv_timeout(TIMEOUT).unwrap();
    (worker, result)
}

fn assert_waiting<T>(result: &Receiver<T>) {
    assert!(matches!(
        result.recv_timeout(Duration::from_millis(25)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
}

#[test]
fn both_directions_preserve_boundaries_and_accept_the_exact_mtu() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    let exact_mtu = [0x42; MTU];
    let packets = [b"x".as_slice(), exact_mtu.as_slice(), b"last"];

    for packet in packets {
        assert_eq!(write(&peer, packet).unwrap(), packet.len());
        assert_eq!(writer.write_packet(packet).unwrap(), PacketWrite::Written);
    }
    for packet in packets {
        assert_eq!(reader.read_packet().unwrap(), PacketRead::Packet(packet));
        assert_packet(&peer, packet);
    }
    for len in [0, MTU + 1] {
        let packet = [0; MTU + 1];
        let error = writer.write_packet(&packet[..len]).unwrap_err();
        assert!(
            matches!(error, PacketError::InvalidLength { len: actual, mtu: MTU } if actual == len)
        );
        assert_eq!(error.code(), 1);
    }
    assert_would_block(&peer);
}

#[test]
fn oversized_receive_discards_one_packet_and_recovers() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, _writer) = tun.into_packet_io(MTU).unwrap();
    for payload in [&[0x63; MTU + 1][..], &[0x71; 4096], &[0x17; MTU]] {
        assert_eq!(write(&peer, payload).unwrap(), payload.len());
    }
    assert_eq!(reader.read_packet().unwrap(), PacketRead::Oversized);
    assert_eq!(reader.read_packet().unwrap(), PacketRead::Oversized);
    assert_eq!(
        reader.read_packet().unwrap(),
        PacketRead::Packet(&[0x17; MTU])
    );
}

#[test]
fn mtu_bounds_are_checked_before_opening_packet_io() {
    for mtu in [0, MAX_PACKET_MTU + 1, usize::MAX] {
        let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
        let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
        let error = tun.into_packet_io(mtu).unwrap_err();
        assert!(matches!(error, PacketError::InvalidMtu { mtu: actual } if actual == mtu));
        assert_eq!(error.code(), 1);
        drop(original);
        assert_eq!(read(&peer, &mut [0; 1]).unwrap(), 0);
    }
    for mtu in [1, MAX_PACKET_MTU] {
        let (original, _peer) = packet_pair(SocketFlags::NONBLOCK);
        let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
        assert!(tun.into_packet_io(mtu).is_ok());
    }
}

#[test]
fn blocking_descriptors_are_rejected_without_changing_shared_flags() {
    let (original, peer) = packet_pair(SocketFlags::empty());
    fcntl_setfd(&original, FdFlags::empty()).unwrap();
    let flags = fcntl_getfl(&original).unwrap();
    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    assert_eq!(fcntl_getfl(&tun).unwrap(), flags);
    let error = tun.into_packet_io(MTU).unwrap_err();
    assert!(matches!(error, PacketError::BlockingFd));
    assert_eq!(error.code(), 1);
    assert_eq!(fcntl_getfl(&original).unwrap(), flags);
    assert!(fcntl_getfd(&original).unwrap().is_empty());
    write(&original, b"owner still works").unwrap();
    assert_packet(&peer, b"owner still works");
    drop(original);
    assert_eq!(read(&peer, &mut [0; 1]).unwrap(), 0);
}

#[test]
fn packet_halves_share_the_duplicate_and_preserve_the_original() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    fcntl_setfd(&original, FdFlags::empty()).unwrap();
    let flags = fcntl_getfl(&original).unwrap();
    assert!(flags.contains(OFlags::NONBLOCK));

    let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    assert!(fcntl_getfd(&tun).unwrap().contains(FdFlags::CLOEXEC));
    let (reader, writer) = tun.into_packet_io(MTU).unwrap();
    assert_eq!(fcntl_getfl(&original).unwrap(), flags);
    assert!(fcntl_getfd(&original).unwrap().is_empty());
    drop((reader, writer, stop));
    write(&original, b"still open").unwrap();
    assert_packet(&peer, b"still open");

    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    drop(original);
    write(&peer, b"ingress").unwrap();
    assert_eq!(
        reader.read_packet().unwrap(),
        PacketRead::Packet(b"ingress")
    );
    drop(reader);
    assert_eq!(
        writer.write_packet(b"egress").unwrap(),
        PacketWrite::Written
    );
    assert_packet(&peer, b"egress");
    drop(writer);
    assert_eq!(read(&peer, &mut [0; 1]).unwrap(), 0);
}

#[test]
fn hangup_delivers_queued_input_before_eof_and_rejects_writes() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    write(&peer, b"last").unwrap();
    drop(peer);

    assert_eq!(reader.read_packet().unwrap(), PacketRead::Packet(b"last"));
    assert_eq!(reader.read_packet().unwrap(), PacketRead::EndOfStream);
    assert!(matches!(
        writer.write_packet(b"reply"),
        Err(PacketError::WriteHangup)
    ));
}

#[test]
#[cfg(target_os = "linux")]
fn write_error_preserves_the_kernel_error() {
    use std::os::unix::fs::OpenOptionsExt;

    let device = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/full")
        .unwrap();
    let (tun, _stop) = FdTun::attach(device.as_fd()).unwrap();
    let (_reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    let error = writer.write_packet(b"unsent").unwrap_err();
    assert_eq!(error.code(), 5);
    assert!(
        matches!(error, PacketError::Write(error) if error.raw_os_error() == Some(libc::ENOSPC))
    );
}

#[test]
fn egress_can_run_while_ingress_is_idle_and_cancel_wakes_ingress() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    let (reader_worker, ingress) = start(move || {
        assert_eq!(reader.read_packet().unwrap(), PacketRead::Cancelled);
    });
    assert_waiting(&ingress);

    let (writer_worker, egress) = start(move || writer.write_packet(b"independent"));
    assert_eq!(
        egress.recv_timeout(TIMEOUT).unwrap().unwrap(),
        PacketWrite::Written
    );
    assert_packet(&peer, b"independent");
    stop.cancel();
    ingress.recv_timeout(TIMEOUT).unwrap();
    reader_worker.join().unwrap();
    writer_worker.join().unwrap();
}

#[test]
fn both_directions_make_progress_after_would_block() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    assert_would_block(&original);
    let queued = saturate(&original);
    let (tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    let (reader_worker, ingress) = start(move || {
        assert_eq!(
            reader.read_packet().unwrap(),
            PacketRead::Packet(b"arrived")
        );
    });
    let (writer_worker, egress) = start(move || writer.write_packet(b"after backpressure"));
    assert_waiting(&ingress);
    assert_waiting(&egress);

    write(&peer, b"arrived").unwrap();
    ingress.recv_timeout(TIMEOUT).unwrap();
    for _ in 0..queued {
        assert_packet(&peer, &PREFILL);
    }
    assert_eq!(
        egress.recv_timeout(TIMEOUT).unwrap().unwrap(),
        PacketWrite::Written
    );
    assert_packet(&peer, b"after backpressure");
    assert_would_block(&peer);
    reader_worker.join().unwrap();
    writer_worker.join().unwrap();
}

#[test]
fn dropping_stop_wakes_both_reader_and_saturated_writer() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let queued = saturate(&original);
    let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    let (reader_worker, ingress) = start(move || {
        assert_eq!(reader.read_packet().unwrap(), PacketRead::Cancelled);
    });
    let (writer_worker, egress) = start(move || writer.write_packet(b"cancelled"));
    assert_waiting(&ingress);
    assert_waiting(&egress);

    drop(stop);
    ingress.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(
        egress.recv_timeout(TIMEOUT).unwrap().unwrap(),
        PacketWrite::Cancelled
    );
    for _ in 0..queued {
        assert_packet(&peer, &PREFILL);
    }
    assert_would_block(&peer);
    reader_worker.join().unwrap();
    writer_worker.join().unwrap();
}

#[test]
fn latched_cancellation_takes_priority_over_readable_and_writable_data() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    write(&peer, b"queued").unwrap();
    stop.cancel();
    for _ in 0..2 {
        assert_eq!(reader.read_packet().unwrap(), PacketRead::Cancelled);
        assert_eq!(
            writer.write_packet(b"unsent").unwrap(),
            PacketWrite::Cancelled
        );
    }
    drop((reader, writer));
    assert_packet(&original, b"queued");
    assert_would_block(&peer);
}
