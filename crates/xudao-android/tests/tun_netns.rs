#![cfg(target_os = "linux")]

mod support;

use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsFd;
use std::time::Duration;

use xudao_android::{FdTun, PacketRead, PacketWrite};

const NAME: &str = "xudao-test";
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const MTU: usize = 1500;
const PAYLOAD: &[u8] = b"tun packet round trip";

#[test]
#[ignore = "requires /dev/net/tun, unshare, iproute2, and timeout"]
fn bidirectional_tun_in_netns() {
    if !support::enter_netns("bidirectional_tun_in_netns") {
        return;
    }

    let original = support::open_tun(NAME).expect("open and configure /dev/net/tun");
    support::ip(&["link", "set", "dev", NAME, "mtu", &MTU.to_string(), "up"]);
    support::ip(&["address", "add", &format!("{LOCAL}/24"), "dev", NAME]);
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
