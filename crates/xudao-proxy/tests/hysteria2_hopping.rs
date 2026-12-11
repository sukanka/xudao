use std::error::Error;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use tokio::io::AsyncReadExt;
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::{sleep, timeout};
use xudao_common::net::{OutboundSockets, ProtectorSlot};
use xudao_proxy::probe::http_probe;
use xudao_proxy::{Dialer, Hysteria2HopConfig, Hysteria2Outbound, Outbound, Target};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SNI: &str = "hy2.example.invalid";
const AUTH: &str = "loopback-auth";
const HOP_INTERVAL: Duration = Duration::from_secs(5);

fn endpoint(ip: IpAddr) -> TestResult<quinn::Endpoint> {
    let cert = rcgen::generate_simple_self_signed(vec![SNI.to_string()])?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            cert.key_pair.serialize_der().try_into()?,
        )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    Ok(quinn::Endpoint::server(config, SocketAddr::new(ip, 0))?)
}

async fn read_varint(stream: &mut quinn::RecvStream) -> io::Result<usize> {
    let first = stream.read_u8().await?;
    let mut value = usize::from(first & 0x3f);
    for _ in 1..(1 << (first >> 6)) {
        value = (value << 8) | usize::from(stream.read_u8().await?);
    }
    Ok(value)
}

async fn serve(endpoint: &quinn::Endpoint) -> TestResult {
    let connection = endpoint
        .accept()
        .await
        .ok_or("server endpoint closed")?
        .await?;
    let handshake = connection
        .handshake_data()
        .ok_or("missing handshake data")?
        .downcast::<HandshakeData>()
        .map_err(|_| "unexpected handshake data")?;
    assert_eq!(handshake.server_name.as_deref(), Some(SNI));

    let mut h3: h3::server::Connection<_, &[u8]> = h3::server::builder()
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let (request, mut response) = h3
        .accept()
        .await?
        .ok_or("missing auth request")?
        .resolve_request()
        .await?;
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), "/auth");
    assert_eq!(request.headers()["hysteria-auth"], AUTH);
    response
        .send_response(
            http::Response::builder()
                .status(233)
                .header("Hysteria-UDP", "true")
                .body(())?,
        )
        .await?;
    response.finish().await?;

    for _ in 0..2 {
        connection.send_datagram(connection.read_datagram().await?)?;
    }
    let (mut response, mut request) = connection.accept_bi().await?;
    assert_eq!(read_varint(&mut request).await?, 0x401);
    let target = b"probe.example.invalid:80";
    assert_eq!(read_varint(&mut request).await?, target.len());
    let mut authority = [0; 24];
    request.read_exact(&mut authority).await?;
    assert_eq!(&authority, target);
    let padding_len = read_varint(&mut request).await?;
    let mut padding = [0; 512];
    request.read_exact(&mut padding[..padding_len]).await?;
    let mut get = [0; 22];
    request.read_exact(&mut get).await?;
    assert_eq!(&get, b"GET /health HTTP/1.1\r\n");
    response
        .write_all(b"\0\0\0HTTP/1.1 204 No Content\r\n\r\n")
        .await?;
    response.finish()?;
    connection.closed().await;
    Ok(())
}

async fn exercise(ip: IpAddr, base_port: u16, hop_ports: &[u16], wait_for_hop: bool) -> TestResult {
    let hopping = (!hop_ports.is_empty()).then(|| Hysteria2HopConfig {
        ports: hop_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        interval_secs: HOP_INTERVAL.as_secs()..=HOP_INTERVAL.as_secs(),
    });
    let outbound = Outbound::Hysteria2(Hysteria2Outbound::new_with_hopping(
        &ip.to_string(),
        base_port,
        AUTH,
        Some(SNI),
        true,
        None,
        hopping,
    ));
    let slot = Arc::new(ProtectorSlot::default());
    let approvals = Arc::new(AtomicUsize::new(0));
    slot.install({
        let approvals = approvals.clone();
        move |_: BorrowedFd<'_>| {
            approvals.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    })?;
    let dialer = Dialer::default().with_socket_policy(OutboundSockets::protected(slot));
    let target = Target::parse_authority("udp.example.invalid:53")?;
    let mut session = outbound.connect_udp(&target, &dialer).await?;
    session.send(b"before").await?;
    assert_eq!(session.recv().await?, b"before");
    if wait_for_hop {
        sleep(HOP_INTERVAL + Duration::from_millis(100)).await;
    }
    session.send(b"after").await?;
    assert_eq!(session.recv().await?, b"after");
    let probe = http_probe(
        &outbound,
        "http://probe.example.invalid/health",
        &dialer,
        Duration::from_secs(3),
        Some(204),
        false,
    )
    .await?;
    assert_eq!(probe.status, 204);
    assert_eq!(approvals.load(Ordering::Relaxed), 1);
    Ok(())
}

async fn localhost_ip() -> TestResult<IpAddr> {
    Ok(lookup_host(("localhost", 0))
        .await?
        .next()
        .ok_or("localhost has no address")?
        .ip())
}

#[tokio::test]
async fn base_port_and_deterministic_hop_ports() -> TestResult {
    let ip = localhost_ip().await?;
    let base = endpoint(ip)?;
    let base_port = base.local_addr()?.port();
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(serve(&base), exercise(ip, base_port, &[], false))?;
        Ok::<(), Box<dyn Error>>(())
    })
    .await??;

    // Supply one candidate per session in round-robin order. The dependency's
    // private RNG then has exactly one possible destination, excluding the base.
    let hops = [endpoint(ip)?, endpoint(ip)?];
    for index in 0..4 {
        let hop = &hops[index % hops.len()];
        let ports = [hop.local_addr()?.port()];
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(serve(hop), exercise(ip, base_port, &ports, false))?;
            Ok::<(), Box<dyn Error>>(())
        })
        .await??;
    }
    Ok(())
}

async fn relay(fronts: [&UdpSocket; 2], server: SocketAddr) -> io::Result<()> {
    let upstream = UdpSocket::bind(SocketAddr::new(server.ip(), 0)).await?;
    upstream.connect(server).await?;
    let (mut first, mut second, mut response) = ([0; 4096], [0; 4096], [0; 4096]);
    let mut client = None;
    loop {
        tokio::select! {
            received = fronts[0].recv_from(&mut first) => {
                let (size, addr) = received?;
                upstream.send(&first[..size]).await?;
                client = Some((fronts[0], addr));
            }
            received = fronts[1].recv_from(&mut second) => {
                let (size, addr) = received?;
                upstream.send(&second[..size]).await?;
                client = Some((fronts[1], addr));
            }
            received = upstream.recv(&mut response) => {
                let size = received?;
                if let Some((front, addr)) = client {
                    front.send_to(&response[..size], addr).await?;
                }
            }
        }
    }
}

#[tokio::test]
async fn shared_quic_session_survives_the_hop_timer() -> TestResult {
    let ip = localhost_ip().await?;
    let server = endpoint(ip)?;
    let bind = SocketAddr::new(ip, 0);
    let first = UdpSocket::bind(bind).await?;
    let second = UdpSocket::bind(bind).await?;
    let unused_base = UdpSocket::bind(bind).await?;
    let hop_ports = [first.local_addr()?.port(), second.local_addr()?.port()];
    let base_port = unused_base.local_addr()?.port();
    timeout(Duration::from_secs(12), async {
        tokio::select! {
            result = async { tokio::try_join!(serve(&server), exercise(ip, base_port, &hop_ports, true)) } => {
                result?;
                Ok::<(), Box<dyn Error>>(())
            }
            result = relay([&first, &second], server.local_addr()?) => {
                Err(result.expect_err("relay should keep running").into())
            }
        }
    })
    .await??;
    Ok(())
}
