use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::net::Ipv6Addr;

use tokio::net::UdpSocket;

use super::tests::request;
use super::*;

fn local_resolver(last: u8) -> Arc<Resolver> {
    Arc::new(
        Resolver::new(ResolverOptions {
            use_hosts: true,
            hosts: vec![("example.com".into(), vec![IpAddr::from([192, 0, 2, last])])],
            ..ResolverOptions::default()
        })
        .expect("hosts resolver"),
    )
}

async fn udp_query(address: SocketAddr, request: &[u8]) -> Message {
    let client = UdpSocket::bind(SocketAddr::new(address.ip(), 0))
        .await
        .expect("UDP client");
    client.connect(address).await.expect("UDP connect");
    client.send(request).await.expect("UDP request");
    let mut buffer = [0; 512];
    let n = client.recv(&mut buffer).await.expect("UDP response");
    Message::from_vec(&buffer[..n]).expect("UDP message")
}

async fn tcp_query(stream: &mut TcpStream, request: &[u8]) -> Message {
    stream
        .write_u16(request.len() as u16)
        .await
        .expect("TCP length");
    stream.write_all(request).await.expect("TCP request");
    let len = stream.read_u16().await.expect("TCP response length");
    let mut response = vec![0; usize::from(len)];
    stream
        .read_exact(&mut response)
        .await
        .expect("TCP response");
    Message::from_vec(&response).expect("TCP message")
}

fn assert_answer(response: Message, last: u8) {
    use hickory_proto::rr::{RData, rdata::A};
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data, RData::A(A::new(192, 0, 2, last)));
}

#[test]
fn servfail_preserves_question_without_reflecting_extensions() {
    let mut query = Message::from_vec(&request()).expect("query");
    query.metadata.recursion_desired = true;
    query.metadata.checking_disabled = true;
    query.set_edns(Default::default());
    let bytes = query.to_vec().expect("encode query");
    let reply = servfail(&bytes).expect("SERVFAIL");
    assert!(reply.len() < bytes.len());
    let reply = Message::from_vec(&reply).expect("parse response");
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(reply.metadata.id, query.metadata.id);
    assert!(reply.metadata.recursion_desired);
    assert!(reply.metadata.recursion_available);
    assert!(reply.metadata.checking_disabled);
    assert_eq!(reply.queries, query.queries);
    assert!(reply.answers.is_empty());
    assert!(reply.edns.is_none());
}

#[test]
fn servfail_ignores_invalid_or_non_query_packets() {
    assert!(servfail(&[]).is_none());
    assert!(servfail(&[0; 12]).is_none());
    let mut bytes = request();
    bytes.pop();
    assert!(servfail(&bytes).is_none());
    let mut query = Message::from_vec(&request()).expect("query");
    query.metadata.message_type = MessageType::Response;
    assert!(servfail(&query.to_vec().expect("response")).is_none());
    query.metadata.message_type = MessageType::Query;
    query.add_query(query.queries[0].clone());
    assert!(servfail(&query.to_vec().expect("two questions")).is_none());
}

#[tokio::test]
async fn non_strict_failure_still_drops_udp_and_closes_tcp() -> io::Result<()> {
    let service = start_with_resolver(ListenerOptions {
        listen: (Ipv4Addr::LOCALHOST, 0).into(),
        resolver: local_resolver(1),
        mark: None,
    })
    .await
    .expect("listener");
    let address = service.listen_addr();
    let request = request();
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(address).await?;
        assert_answer(tcp_query(&mut stream, &request).await, 1);
        assert_answer(udp_query(address, &request).await, 1);

        // A proxied upstream without a dialer fails before any outbound I/O.
        let options = ResolverOptions::new(["udp://127.0.0.1:53#missing"]);
        service.replace_resolver(Arc::new(Resolver::new(options).expect("resolver")));
        stream.write_u16(request.len() as u16).await?;
        stream.write_all(&request).await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        assert!(
            timeout(Duration::from_millis(100), udp_query(address, &request))
                .await
                .is_err()
        );
        Ok(())
    })
    .await?
}

fn servfail_upstream_response(request: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(request).expect("request parse");
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.add_query(request.queries[0].clone());
    response.metadata.response_code = ResponseCode::ServFail;
    response.to_vec().expect("response encode")
}

fn temporary_upstream(upstream: &str) -> Arc<Resolver> {
    let mut options = ResolverOptions::new([upstream]);
    options.connect_timeout = Duration::from_millis(100);
    options.read_timeout = Duration::from_millis(100);
    Arc::new(Resolver::new(options).expect("resolver"))
}

#[tokio::test]
async fn transient_upstream_exhaustion_answers_servfail_and_recovers() -> io::Result<()> {
    // A bound but silent socket stands in for a temporarily unavailable
    // resolver, so every allowed upstream ends in a read timeout.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("silent upstream");
    let silent_address = silent.local_addr().expect("silent address");
    let service = start_with_resolver(ListenerOptions {
        listen: (Ipv4Addr::LOCALHOST, 0).into(),
        resolver: temporary_upstream(&format!("udp://{silent_address}")),
        mark: None,
    })
    .await
    .expect("listener");
    let address = service.listen_addr();
    let request = request();
    timeout(Duration::from_secs(3), async {
        let response = udp_query(address, &request).await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);

        let mut stream = TcpStream::connect(address).await?;
        let response = tcp_query(&mut stream, &request).await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);

        // An upstream that answers SERVFAIL is exhausted as well, and the same
        // client connection stays usable across failed exchanges.
        let refusing = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("refusing upstream");
        let refusing_address = refusing.local_addr().expect("refusing address");
        let refusing_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            for _ in 0..2 {
                let (length, peer) = refusing.recv_from(&mut buffer).await.expect("recv");
                let response = servfail_upstream_response(&buffer[..length]);
                refusing.send_to(&response, peer).await.expect("send");
            }
        });
        service.replace_resolver(temporary_upstream(&format!("udp://{refusing_address}")));
        let response = udp_query(address, &request).await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        let response = tcp_query(&mut stream, &request).await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        refusing_task.await.expect("upstream task");

        // The listener and its reusable connection recover together.
        service.replace_resolver(local_resolver(2));
        assert_answer(tcp_query(&mut stream, &request).await, 2);
        assert_answer(udp_query(address, &request).await, 2);
        drop(service);
        assert_eq!(stream.read(&mut [0]).await?, 0);
        Ok(())
    })
    .await?
}

#[cfg(target_os = "linux")]
#[test]
fn local_decisions_stay_hard_while_unmarked_transient_errors_are_answered() {
    use xudao_proxy::ProxyError;

    let marked = || {
        xudao_common::net::local_egress_error(
            io::ErrorKind::NetworkUnreachable,
            "E_TUN_EGRESS: test destination has a route to the capture TUN",
        )
    };
    let unmarked = || io::Error::from(io::ErrorKind::NetworkUnreachable);
    let upstream = |source: ProxyError, temporary: bool| DnsError::Upstream {
        context: "DNS upstream dial failed".into(),
        source: Box::new(source),
        temporary,
    };
    let pending = || DnsError::StartupRoutePending("proxy".into());
    let nested = |error: DnsError| ProxyError::Dns {
        context: "DNS dial".into(),
        temporary: true,
        source: Arc::new(error),
    };
    let cases = [
        ("unavailable", DnsError::Unavailable("timeout".into()), true),
        ("direct unreachable", DnsError::Io(unmarked()), true),
        ("direct local egress", DnsError::Io(marked()), false),
        (
            "bootstrap local egress",
            DnsError::Bootstrap("resolver.example".into(), Box::new(DnsError::Io(marked()))),
            false,
        ),
        (
            "bootstrap pending route",
            DnsError::Bootstrap("resolver.example".into(), Box::new(pending())),
            false,
        ),
        (
            "proxied local egress",
            upstream(ProxyError::Io(marked()), true),
            false,
        ),
        (
            "proxied unreachable",
            upstream(ProxyError::Io(unmarked()), true),
            true,
        ),
        (
            "proxied nested local egress",
            upstream(nested(DnsError::Io(marked())), true),
            false,
        ),
        (
            "proxied nested pending route",
            upstream(nested(pending()), true),
            false,
        ),
        ("pending route", pending(), false),
        ("refused", DnsError::Refused("label".into()), false),
        (
            "socket policy",
            DnsError::Protect(xudao_common::net::ProtectError),
            false,
        ),
    ];
    for (case, error, expected) in cases {
        assert_eq!(transient_upstream_failure(&error), expected, "{case}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unmarked_listener_does_not_claim_loopback() -> io::Result<()> {
    let service = start_with_resolver(ListenerOptions {
        listen: ([127, 0, 0, 2], 0).into(),
        resolver: local_resolver(1),
        mark: None,
    })
    .await
    .expect("unmarked listener");
    assert_eq!(service.capture_addr(), service.listen_addr());
    let address = (Ipv4Addr::LOCALHOST, service.listen_addr().port());
    std::net::UdpSocket::bind(address)?;
    std::net::TcpListener::bind(address)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn primary_loopbacks_and_wildcards_only_add_missing_sockets() -> io::Result<()> {
    if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        return Ok(());
    }
    let request = request();
    timeout(Duration::from_secs(3), async {
        for ip in ["127.0.0.1", "0.0.0.0", "::1", "::"] {
            let listen = SocketAddr::new(ip.parse().expect("listen IP"), 0);
            let listeners = Listeners::bind(listen, None)?;
            let (tcp_v6_only, udp_v6_only) = listeners.ipv6_only;
            let expected = |only_v6: bool| if ip == "::" && !only_v6 { 1 } else { 2 };
            let listeners = listeners.with_loopbacks(None)?;
            assert_eq!(listeners.tcp.len(), expected(tcp_v6_only));
            assert_eq!(listeners.udp.len(), expected(udp_v6_only));
            let service = listeners.start(local_resolver(1), 2);
            let port = service.listen_addr().port();
            assert_eq!(service.listen_addr().ip(), listen.ip());
            assert_eq!(service.capture_addr(), (Ipv6Addr::UNSPECIFIED, port).into());
            assert_eq!(service.ipv6_only(), (false, false));
            for address in [
                (Ipv4Addr::LOCALHOST, port).into(),
                (Ipv6Addr::LOCALHOST, port).into(),
            ] {
                assert_answer(udp_query(address, &request).await, 1);
                let mut stream = TcpStream::connect(address).await?;
                assert_answer(tcp_query(&mut stream, &request).await, 1);
            }
        }
        Ok(())
    })
    .await?
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sibling_conflicts_release_primary_and_partial_binds() -> io::Result<()> {
    for block_tcp in [true, false] {
        let (loopback, udp, tcp) = bind_pair(
            (Ipv4Addr::LOCALHOST, 0).into(),
            std::net::UdpSocket::bind,
            std::net::TcpListener::bind,
        )?;
        let blocked_udp = (!block_tcp).then_some(udp);
        let blocked_tcp = block_tcp.then_some(tcp);
        let primary = ([127, 0, 0, 2], loopback.port()).into();
        let listeners = Listeners::bind(primary, None)?;
        let err = listeners
            .with_loopbacks(None)
            .err()
            .expect("sibling conflict");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        std::net::TcpListener::bind(primary)?;
        std::net::UdpSocket::bind(primary)?;
        drop((blocked_udp, blocked_tcp));
        std::net::UdpSocket::bind(loopback)?;
        std::net::TcpListener::bind(loopback)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn loopbacks_share_reload_admission_and_shutdown() -> io::Result<()> {
    // Exercise the same sibling binds without requiring SO_MARK privileges.
    let listeners = Listeners::bind(([127, 0, 0, 2], 0).into(), None)?.with_loopbacks(None)?;
    let primary = listeners.listen;
    let port = primary.port();
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let dual = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    let addresses = if dual {
        vec![primary, v4, v6]
    } else {
        vec![primary, v4]
    };
    assert_eq!(listeners.tcp.len(), addresses.len());
    assert_eq!(listeners.udp.len(), addresses.len());
    let service = listeners.start(local_resolver(1), 1);
    assert_eq!(service.listen_addr(), primary);
    let capture = if dual {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
    } else {
        v4
    };
    assert_eq!(service.capture_addr(), capture);
    assert_eq!(service.ipv6_only(), (false, false));
    // A synthetic wildcard must not expand the actual bind surface.
    let other = (Ipv4Addr::new(127, 0, 0, 3), port);
    std::net::TcpListener::bind(other)?;
    std::net::UdpSocket::bind(other)?;
    timeout(Duration::from_secs(3), async {
        let request = request();
        let mut stream = TcpStream::connect(v4).await?;
        assert_answer(tcp_query(&mut stream, &request).await, 1);
        let mut excess = TcpStream::connect(primary).await?;
        assert_eq!(excess.read(&mut [0]).await?, 0);
        for address in &addresses {
            assert_answer(udp_query(*address, &request).await, 1);
        }
        service.replace_resolver(local_resolver(2));
        assert_answer(tcp_query(&mut stream, &request).await, 2);
        for address in &addresses {
            assert_answer(udp_query(*address, &request).await, 2);
        }
        drop(service);
        assert_eq!(stream.read(&mut [0]).await?, 0);
        for address in addresses {
            std::net::UdpSocket::bind(address)?;
            bind_tcp(address, None)?;
        }
        Ok(())
    })
    .await?
}
