#![cfg(any(target_os = "android", target_os = "linux"))]

use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rustix::fs::fcntl_getfl;
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd, read, write};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use xudao_android::{FdTun, Readiness};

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
    let mut buffer = [0; 64];
    let count = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..count], expected);
}

#[test]
fn duplicate_is_cloexec_and_preserves_original_flags_and_lifetime() {
    for flags in [SocketFlags::empty(), SocketFlags::NONBLOCK] {
        let (original, peer) = packet_pair(flags);
        fcntl_setfd(&original, FdFlags::empty()).unwrap();
        let status = fcntl_getfl(&original).unwrap();
        let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
        assert_ne!(tun.as_fd().as_raw_fd(), original.as_raw_fd());
        assert!(fcntl_getfd(&tun).unwrap().contains(FdFlags::CLOEXEC));
        assert!(fcntl_getfd(&original).unwrap().is_empty());
        assert_eq!(fcntl_getfl(&original).unwrap(), status);
        assert_eq!(fcntl_getfl(&tun).unwrap(), status);
        drop(tun);
        stop.cancel();
        write(&original, b"still open").unwrap();
        assert_packet(peer, b"still open");
    }
}

#[test]
fn readiness_leaves_packets_for_the_consumer_after_original_close() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (mut tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    drop(original);
    write(&peer, b"first").unwrap();
    write(&peer, b"second").unwrap();
    assert_eq!(tun.wait_readable().unwrap(), Readiness::Readable);
    assert_eq!(tun.wait_readable().unwrap(), Readiness::Readable);
    assert_packet(&tun, b"first");
    assert_packet(&tun, b"second");
    write(&tun, b"reply").unwrap();
    assert_packet(&peer, b"reply");
    drop(tun);
    assert_eq!(read(&peer, &mut [0; 1]).unwrap(), 0);
}

#[test]
fn stop_handle_wakes_an_idle_waiter() {
    let (original, _peer) = packet_pair(SocketFlags::empty());
    let (mut tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    let (started, starting) = mpsc::sync_channel(0);
    let (finished, result) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        started.send(()).unwrap();
        finished.send(tun.wait_readable()).unwrap();
    });
    starting.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(matches!(
        result.recv_timeout(Duration::from_millis(25)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop.cancel();
    let event = result.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(event.unwrap(), Readiness::Cancelled);
    worker.join().unwrap();
}

#[test]
fn cancellation_is_latched_and_precedes_queued_data() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (mut tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    write(&peer, b"queued").unwrap();
    drop(stop);
    assert_eq!(tun.wait_readable().unwrap(), Readiness::Cancelled);
    assert_eq!(tun.wait_readable().unwrap(), Readiness::Cancelled);
    drop(tun);
    assert_packet(original, b"queued");
}

#[test]
fn peer_hangup_keeps_final_packet_available() {
    let (original, peer) = packet_pair(SocketFlags::NONBLOCK);
    let (mut tun, _stop) = FdTun::attach(original.as_fd()).unwrap();
    write(&peer, b"last").unwrap();
    drop(peer);
    assert_eq!(tun.wait_readable().unwrap(), Readiness::Hangup);
    assert_packet(&tun, b"last");
    assert_eq!(read(&tun, &mut [0; 1]).unwrap(), 0);
}
