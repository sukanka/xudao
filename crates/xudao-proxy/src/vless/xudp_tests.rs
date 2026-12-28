use super::*;

#[test]
fn mux_request_ends_at_the_command_and_uses_the_configured_flow() {
    let uuid = Uuid::from_bytes([0x77; 16]);
    for (addon, tail) in [
        (&b""[..], &b"\x00\x03"[..]),
        (VISION_ADDON, &b"\x12\x0a\x10xtls-rprx-vision\x03"[..]),
    ] {
        let request = build_request(&uuid, Command::Mux, addon).unwrap();
        assert_eq!(request[0], 0);
        assert_eq!(&request[1..17], uuid.as_bytes());
        assert_eq!(&request[17..], tail);
    }
}

#[tokio::test]
async fn new_and_keep_round_trip_through_a_fragmenting_wire_peer() {
    let address: SocketAddr = "192.0.2.9:443".parse().unwrap();
    let (stream, mut peer) = tokio::io::duplex(3);
    let mut session = start_udp_session(
        Box::new(stream),
        ResponseHeader::Deferred,
        Some(xudp::Encoder::new(address).unwrap()),
    )
    .await
    .unwrap();
    let client = async {
        assert!(session.send(&[]).await.is_err());
        assert!(session.send(&vec![0; MAX_UDP_DATAGRAM + 1]).await.is_err());
        for payload in [b"one", b"two"] {
            session.send(payload).await.unwrap();
            assert_eq!(session.recv().await.unwrap(), payload);
        }
        assert!(session.recv().await.is_err());
    };
    let server = async {
        for (index, payload) in [b"one", b"two"].iter().enumerate() {
            let mut expected = vec![
                0,
                12,
                0,
                0,
                1 + index as u8,
                1,
                2,
                1,
                187,
                1,
                192,
                0,
                2,
                9,
                0,
                3,
            ];
            expected.extend_from_slice(*payload);
            let mut frame = vec![0; expected.len()];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, expected);
            if index == 0 {
                // VLESS response with an addon, a keepalive, and an addressed reply.
                peer.write_all(&[0, 1, 42, 0, 4, 0, 0, 4, 0]).await.unwrap();
                frame[4] = 2;
                peer.write_all(&frame).await.unwrap();
            } else {
                // KEEP with no address inherits the sole session destination.
                peer.write_all(b"\0\x04\0\0\x02\x01\0\x03two")
                    .await
                    .unwrap();
            }
        }
        peer.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_metadata_is_port_first_and_ipv4_mapped_replies_match_ipv4_targets() {
    let endpoint: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
    let mut encoder = xudp::Encoder::new(endpoint).unwrap();
    let mut encoded = Vec::new();
    encoder.begin_datagram(&mut encoded, u16::MAX).unwrap();
    let mut wire = vec![0, 24, 0, 0, 1, 1, 2, 0x14, 0xe9, 3];
    wire.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(encoded, wire);
    wire[4] = 2;
    assert!(
        xudp::read_metadata(&mut wire.as_slice(), endpoint)
            .await
            .unwrap()
    );
    wire[10..].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1]);
    assert!(
        xudp::read_metadata(&mut wire.as_slice(), "192.0.2.1:5353".parse().unwrap())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn malformed_control_and_mismatched_reply_sources_fail_before_payload() {
    let peer = "192.0.2.9:53".parse().unwrap();
    for wire in [
        &b"\x00\x03"[..],
        &b"\xff\xff"[..],
        &[0, 4, 0, 1, 2, 1],
        &[0, 4, 0, 0, 1, 1],
        &[0, 4, 0, 0, 3, 0],
        &[0, 4, 0, 0, 2, 3],
        &[0, 4, 0, 0, 2, 8],
        &[0, 4, 0, 0, 4, 1],
        &[0, 5, 0, 0, 2, 1, 2],
        &[0, 12, 0, 0, 2, 1, 2],
        &[0, 12, 0, 0, 2, 1, 1, 0, 53, 1, 192, 0, 2, 9],
        &[0, 12, 0, 0, 2, 1, 2, 0, 54, 1, 192, 0, 2, 9],
        &[0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 8],
    ] {
        assert!(
            xudp::read_metadata(&mut &wire[..], peer).await.is_err(),
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn only_the_known_terminal_peer_error_is_typed() {
    let peer = "192.0.2.9:443".parse().unwrap();
    // A complete terminal refusal on session zero is the one typed peer error.
    let typed = xudp::read_metadata(&mut &b"\x00\x04\x00\x00\x03\x02"[..], peer)
        .await
        .unwrap_err();
    assert!(matches!(&typed, ProxyError::XudpPeerError));
    assert_eq!(
        typed.to_string(),
        "protocol error: XUDP peer reported an error [vless-xudp-closed]"
    );
    // Clean END, mixed flags, extra metadata and nonzero sessions keep the
    // prior neutral protocol text.
    for (wire, expected) in [
        (
            &b"\x00\x04\x00\x00\x03\x00"[..],
            "protocol error: XUDP peer ended the session [vless-xudp-closed]",
        ),
        (
            &b"\x00\x04\x00\x00\x02\x02"[..],
            "protocol error: XUDP peer reported an error [vless-xudp-closed]",
        ),
        (
            &b"\x00\x04\x00\x00\x03\x03"[..],
            "protocol error: XUDP peer reported an error [vless-xudp-closed]",
        ),
        (
            &b"\x00\x05\x00\x00\x03\x02\x00"[..],
            "protocol error: XUDP peer reported an error [vless-xudp-closed]",
        ),
        (
            &b"\x00\x04\x00\x01\x03\x02"[..],
            "protocol error: unexpected XUDP session ID [vless-xudp-frame]",
        ),
    ] {
        let error = xudp::read_metadata(&mut &wire[..], peer).await.unwrap_err();
        assert!(matches!(&error, ProxyError::Protocol(_)), "{wire:?}");
        assert_eq!(error.to_string(), expected, "{wire:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn incomplete_writes_cannot_be_retried_on_the_same_stream() {
    let (stream, _peer) = tokio::io::duplex(4);
    let mut session = start_udp_session(
        Box::new(stream),
        ResponseHeader::Deferred,
        Some(xudp::Encoder::new("127.0.0.1:443".parse().unwrap()).unwrap()),
    )
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_secs(1), session.send(b"first"))
            .await
            .is_err()
    );
    assert!(matches!(
        session.send(b"second").await,
        Err(ProxyError::Protocol(_))
    ));
}

#[tokio::test]
async fn domain_flow_resolves_once_and_uses_the_same_ip_and_port_on_every_datagram() {
    use crate::HostResolver;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct Resolver(AtomicUsize);
    #[async_trait]
    impl HostResolver for Resolver {
        async fn resolve_proxy_server(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("numeric proxy endpoint")
        }
        async fn resolve_direct(&self, _: &str) -> Result<Vec<IpAddr>> {
            panic!("DIRECT lookup")
        }
        async fn resolve_proxy_target(&self, host: &str) -> Result<Vec<IpAddr>> {
            assert_eq!(host, "service.invalid");
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(vec![Ipv4Addr::new(192, 0, 2, 7).into()])
        }
    }
    let resolver = Arc::new(Resolver::default());
    let dialer = Dialer::new(None, Some(resolver.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse_authority("service.invalid:443").unwrap();
    let outbound = |udp| crate::Outbound::Vless {
        server: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
        uuid: Uuid::nil().to_string(),
        tls: false,
        sni: None,
        skip_cert_verify: false,
        tls_profile: VlessTlsProfile::Default,
        udp,
        transport: StreamTransport::Tcp,
        smux: None,
    };
    assert!(matches!(
        outbound(VlessUdpMode::Disabled)
            .connect_udp(&target, &dialer)
            .await,
        Err(ProxyError::Unsupported(_))
    ));
    let client = async {
        let mut session = outbound(VlessUdpMode::Xudp)
            .connect_udp(&target, &dialer)
            .await
            .unwrap();
        for byte in [7, 9] {
            session.send(&[byte]).await.unwrap();
            assert_eq!(session.recv().await.unwrap(), [byte]);
        }
    };
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 19];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request[..18], [0; 18]);
        assert_eq!(request[18], 3);
        for (status, byte) in [(1, 7), (2, 9)] {
            let mut frame = [0; 17];
            stream.read_exact(&mut frame).await.unwrap();
            assert_eq!(
                frame,
                [
                    0, 12, 0, 0, status, 1, 2, 1, 187, 1, 192, 0, 2, 7, 0, 1, byte
                ]
            );
            if status == 1 {
                stream.write_all(&[0, 0]).await.unwrap();
            }
            frame[4] = 2;
            stream.write_all(&frame).await.unwrap();
        }
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
}
