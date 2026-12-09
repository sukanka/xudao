#![cfg(target_os = "linux")]

use std::fs::{File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::time::Duration;

use xudao_android::{FdTun, PacketRead, PacketWrite};

const PARENT_NETNS: &str = "XUDAO_ANDROID_TUN_PARENT_NETNS";
const NAME: &str = "xudao-test";
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const MTU: usize = 1500;
const PAYLOAD: &[u8] = b"tun packet round trip";

#[test]
#[ignore = "requires /dev/net/tun, unshare, iproute2, and timeout"]
fn bidirectional_tun_in_netns() {
    let netns = std::fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent_netns) = std::env::var_os(PARENT_NETNS) {
        assert_ne!(
            netns.as_os_str(),
            parent_netns,
            "test needs a separate network namespace"
        );
    } else {
        let status = Command::new("timeout")
            .args([
                "--kill-after=1s",
                "10s",
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "bidirectional_tun_in_netns",
                "--ignored",
                "--nocapture",
            ])
            .env(PARENT_NETNS, netns)
            .status()
            .expect("start the test in a disposable network namespace");
        assert!(status.success(), "TUN namespace test failed: {status}");
        return;
    }

    let original = open_tun().expect("open and configure /dev/net/tun");
    ip(&["link", "set", "dev", NAME, "mtu", &MTU.to_string(), "up"]);
    ip(&["address", "add", &format!("{LOCAL}/24"), "dev", NAME]);
    let (tun, stop) = FdTun::attach(original.as_fd()).unwrap();
    let (mut reader, mut writer) = tun.into_packet_io(MTU).unwrap();
    drop(original);

    let socket = UdpSocket::bind((LOCAL, 0)).unwrap();
    let local_port = socket.local_addr().unwrap().port();
    let remote_port = 15000;
    socket.connect((REMOTE, remote_port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(socket.send(PAYLOAD).unwrap(), PAYLOAD.len());

    let mut reply = [0; 28 + PAYLOAD.len()];
    loop {
        let PacketRead::Packet(packet) = reader.read_packet().unwrap() else {
            panic!("expected a UDP packet from the real TUN fd");
        };
        // Bringing the interface up can queue IPv6 router solicitations.
        if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            continue;
        }
        assert_eq!(packet.len(), 28 + PAYLOAD.len());
        assert_eq!(packet[0], 0x45); // IPv4 with a 20-byte header
        assert_eq!(packet[9], 17); // UDP
        assert_eq!(packet[12..16], LOCAL.octets());
        assert_eq!(packet[16..20], REMOTE.octets());
        assert_eq!(packet[20..22], local_port.to_be_bytes());
        assert_eq!(packet[22..24], remote_port.to_be_bytes());
        assert_eq!(&packet[28..], PAYLOAD);
        reply.copy_from_slice(packet);
        break;
    }
    // Swapping the addresses preserves the IPv4 checksum. A zero UDP checksum
    // is valid for IPv4, including when the captured packet used offloading.
    let (source, destination) = reply[12..20].split_at_mut(4);
    source.swap_with_slice(destination);
    let (source, destination) = reply[20..24].split_at_mut(2);
    source.swap_with_slice(destination);
    reply[26..28].fill(0);
    assert_eq!(writer.write_packet(&reply).unwrap(), PacketWrite::Written);

    let mut received = [0; 128];
    let len = socket.recv(&mut received).unwrap();
    assert_eq!(&received[..len], PAYLOAD);
    stop.cancel();
    assert_eq!(reader.read_packet().unwrap(), PacketRead::Cancelled);
}

fn open_tun() -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: zero is a valid initial representation of the C ifreq fields.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(NAME.bytes()) {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    // SAFETY: file owns the TUN fd and request is a writable ifreq with a
    // NUL-terminated name and initialized flags for TUNSETIFF.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ip {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
