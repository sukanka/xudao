//! Integration tests for the local SOCKS5 UDP inbound (`UDP ASSOCIATE`).
//!
//! Every test uses real loopback TCP and UDP sockets: a TCP control connection
//! performs the SOCKS5 handshake, and a local UDP echo stands in for the engine
//! outbound so the relay's demultiplexing and header handling are exercised
//! end to end.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xudao_proxy::{
    ConnectionMeta, InboundOptions, MAX_UDP_DATAGRAM, Protocols, ProxyError, Target, TargetHost,
    TrafficHandler, UdpFlow, serve_with_options,
};

/// A traffic handler that sends each flow's datagrams to its target and
/// forwards replies back through the engine channels.
struct EchoHandler;

#[async_trait]
impl TrafficHandler for EchoHandler {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        Ok(())
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        mut packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> xudao_proxy::Result<()> {
        let TargetHost::Ip(ip) = flow.target.host else {
            return Err(ProxyError::Unsupported(
                "the test echo handler needs an IP target".to_string(),
            ));
        };
        let bind: SocketAddr = match ip {
            IpAddr::V4(_) => "0.0.0.0:0".parse().expect("ipv4 bind"),
            IpAddr::V6(_) => "[::]:0".parse().expect("ipv6 bind"),
        };
        let socket = UdpSocket::bind(bind).await?;
        socket
            .connect(SocketAddr::new(ip, flow.target.port))
            .await?;
        let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(payload) = packet else {
                        return Ok(());
                    };
                    socket.send(&payload).await?;
                }
                result = socket.recv(&mut buffer) => {
                    let length = result?;
                    if replies.send(buffer[..length].to_vec()).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn spawn_inbound(protocols: Protocols, with_udp: bool, idle: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let address = listener.local_addr().expect("tcp address");
    let udp = if with_udp {
        Some(UdpSocket::bind(address).await.expect("bind udp"))
    } else {
        None
    };
    let handler: Arc<dyn TrafficHandler> = Arc::new(EchoHandler);
    tokio::spawn(async move {
        let _ = serve_with_options(
            listener,
            udp,
            Arc::from("test"),
            protocols,
            handler,
            InboundOptions { udp_idle: idle },
        )
        .await;
    });
    address
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("echo bind");
    let address = socket.local_addr().expect("echo address");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if socket.send_to(&buffer[..length], peer).await.is_err() {
                break;
            }
        }
    });
    address
}

async fn socks_greeting(control: &mut TcpStream) {
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("SOCKS greeting");
    let mut reply = [0u8; 2];
    control
        .read_exact(&mut reply)
        .await
        .expect("SOCKS method reply");
    assert_eq!(reply, [0x05, 0x00]);
}

async fn udp_associate(control: &mut TcpStream) -> SocketAddr {
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("UDP ASSOCIATE request");
    let mut head = [0u8; 4];
    control
        .read_exact(&mut head)
        .await
        .expect("UDP ASSOCIATE reply");
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE must succeed");
    let mut address = [0u8; 6];
    match head[3] {
        0x01 => {
            control
                .read_exact(&mut address)
                .await
                .expect("ipv4 relay address");
            let ip = Ipv4Addr::new(address[0], address[1], address[2], address[3]);
            SocketAddr::new(ip.into(), u16::from_be_bytes([address[4], address[5]]))
        }
        0x04 => {
            let mut address = [0u8; 18];
            control
                .read_exact(&mut address)
                .await
                .expect("ipv6 relay address");
            let octets: [u8; 16] = address[..16].try_into().expect("ipv6 octets");
            SocketAddr::new(
                std::net::Ipv6Addr::from(octets).into(),
                u16::from_be_bytes([address[16], address[17]]),
            )
        }
        other => panic!("unexpected BND.ATYP {other}"),
    }
}

fn datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0x00, 0x00, 0x00];
    match target.ip() {
        IpAddr::V4(ip) => {
            datagram.push(0x01);
            datagram.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            datagram.push(0x04);
            datagram.extend_from_slice(&ip.octets());
        }
    }
    datagram.extend_from_slice(&target.port().to_be_bytes());
    datagram.extend_from_slice(payload);
    datagram
}

fn parse_reply(datagram: &[u8]) -> (SocketAddr, &[u8]) {
    assert!(datagram.len() >= 4, "short SOCKS5 UDP reply");
    assert_eq!(datagram[0], 0, "reserved byte 0");
    assert_eq!(datagram[1], 0, "reserved byte 1");
    assert_eq!(datagram[2], 0, "fragment byte");
    let (target, consumed) = match datagram[3] {
        0x01 => {
            let octets: [u8; 4] = datagram[4..8].try_into().expect("ipv4 octets");
            let port = u16::from_be_bytes([datagram[8], datagram[9]]);
            (
                SocketAddr::new(Ipv4Addr::from(octets).into(), port),
                10usize,
            )
        }
        0x04 => {
            let octets: [u8; 16] = datagram[4..20].try_into().expect("ipv6 octets");
            let port = u16::from_be_bytes([datagram[20], datagram[21]]);
            (
                SocketAddr::new(std::net::Ipv6Addr::from(octets).into(), port),
                22usize,
            )
        }
        other => panic!("unexpected reply ATYP {other}"),
    };
    (target, &datagram[consumed..])
}

async fn roundtrip(
    client: &UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> Vec<u8> {
    client
        .send_to(&datagram(target, payload), relay)
        .await
        .expect("send datagram");
    let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
    let (length, source) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(source, relay, "replies must come from the relay socket");
    let (origin, body) = parse_reply(&buffer[..length]);
    assert_eq!(origin, target, "reply header must carry the destination");
    body.to_vec()
}

#[tokio::test]
async fn udp_associate_round_trips_multiple_targets() {
    timeout(Duration::from_secs(10), async {
        let inbound = spawn_inbound(
            Protocols {
                socks: true,
                http: false,
            },
            true,
            Duration::from_secs(60),
        )
        .await;
        let mut control = TcpStream::connect(inbound).await.expect("control connect");
        socks_greeting(&mut control).await;
        let relay = udp_associate(&mut control).await;
        assert_eq!(relay.ip(), inbound.ip());
        assert_eq!(relay.port(), inbound.port());

        let first = udp_echo().await;
        let second = udp_echo().await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

        let reply = roundtrip(&client, relay, first, b"first").await;
        assert_eq!(reply, b"first");
        let reply = roundtrip(&client, relay, second, b"second").await;
        assert_eq!(reply, b"second");

        drop(control);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn fragmented_and_malformed_datagrams_are_dropped() {
    timeout(Duration::from_secs(10), async {
        let inbound = spawn_inbound(
            Protocols {
                socks: true,
                http: false,
            },
            true,
            Duration::from_secs(60),
        )
        .await;
        let mut control = TcpStream::connect(inbound).await.expect("control connect");
        socks_greeting(&mut control).await;
        let relay = udp_associate(&mut control).await;
        let target = udp_echo().await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

        let mut fragmented = datagram(target, b"fragmented");
        fragmented[2] = 0x01;
        client
            .send_to(&fragmented, relay)
            .await
            .expect("send fragmented");

        let mut unsupported = vec![0x00, 0x00, 0x00, 0x7f];
        unsupported.extend_from_slice(target.to_string().as_bytes());
        client
            .send_to(&unsupported, relay)
            .await
            .expect("send unsupported");

        let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
        let unexpected = timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(
            unexpected.is_err(),
            "fragmented and malformed datagrams must not produce replies"
        );

        let reply = roundtrip(&client, relay, target, b"still alive").await;
        assert_eq!(reply, b"still alive");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn http_only_inbound_rejects_socks_requests() {
    timeout(Duration::from_secs(10), async {
        let inbound = spawn_inbound(
            Protocols {
                socks: false,
                http: true,
            },
            false,
            Duration::from_secs(60),
        )
        .await;
        let mut control = TcpStream::connect(inbound).await.expect("control connect");
        control
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("SOCKS greeting");

        let mut reply = [0u8; 2];
        let read = timeout(Duration::from_secs(2), control.read(&mut reply))
            .await
            .expect("read timeout");
        match read {
            Ok(0) => {}
            Ok(length) => panic!(
                "HTTP-only inbound answered a SOCKS greeting with {:?}",
                &reply[..length]
            ),
            Err(_) => {}
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn connect_only_inbound_rejects_udp_associate() {
    timeout(Duration::from_secs(10), async {
        // A SOCKS inbound without a relay socket models a CONNECT-only
        // deployment and must answer command 0x03 with "command not supported".
        let inbound = spawn_inbound(
            Protocols {
                socks: true,
                http: false,
            },
            false,
            Duration::from_secs(60),
        )
        .await;
        let mut control = TcpStream::connect(inbound).await.expect("control connect");
        socks_greeting(&mut control).await;
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .expect("UDP ASSOCIATE request");

        let mut reply = [0u8; 10];
        control
            .read_exact(&mut reply)
            .await
            .expect("UDP ASSOCIATE rejection");
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x07, "command not supported");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn idle_association_closes_the_control_connection() {
    timeout(Duration::from_secs(10), async {
        let inbound = spawn_inbound(
            Protocols {
                socks: true,
                http: false,
            },
            true,
            Duration::from_millis(200),
        )
        .await;
        let mut control = TcpStream::connect(inbound).await.expect("control connect");
        socks_greeting(&mut control).await;
        let _relay = udp_associate(&mut control).await;

        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(5), control.read(&mut byte))
            .await
            .expect("association did not time out");
        assert_eq!(
            read.expect("control read"),
            0,
            "the control connection must close after the idle timeout"
        );
    })
    .await
    .expect("test timed out");
}
