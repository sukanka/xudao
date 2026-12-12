mod support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::{RData, RecordType};
#[cfg(target_os = "linux")]
use nix::sys::resource::{self, Resource::RLIMIT_NOFILE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use xudao_dns::{DnsService, ListenerOptions, Resolver, ResolverOptions, start_with_resolver};

const LOOPBACK: &str = "127.0.0.1:0";
const ANSWER: [u8; 4] = [192, 0, 2, 42];
const DEADLINE: Duration = Duration::from_secs(2);

fn expected_capacity() -> u16 {
    #[cfg(target_os = "linux")]
    {
        let (soft, _) = resource::getrlimit(RLIMIT_NOFILE).expect("soft descriptor limit");
        (soft / 16).clamp(1, 256) as u16
    }
    #[cfg(not(target_os = "linux"))]
    {
        256
    }
}

fn local_resolver() -> Arc<Resolver> {
    let options = ResolverOptions {
        use_hosts: true,
        hosts: vec![("*.probe.test".into(), vec![IpAddr::from(ANSWER)])],
        ..ResolverOptions::default()
    };
    Arc::new(Resolver::new(options).expect("local resolver"))
}

async fn start(resolver: Arc<Resolver>) -> DnsService {
    start_with_resolver(ListenerOptions {
        listen: LOOPBACK.parse().expect("loopback address"),
        resolver,
        mark: None,
    })
    .await
    .expect("DNS listener")
}

fn probe(id: u16) -> Vec<u8> {
    support::query_bytes(&format!("{id}.probe.test."), RecordType::A, id)
}

fn check_answer(response: &[u8], id: u16) {
    let message = Message::from_vec(response).expect("DNS response");
    assert_eq!(message.metadata.id, id);
    assert_eq!(message.answers.len(), 1);
    let RData::A(address) = &message.answers[0].data else {
        panic!("expected A record");
    };
    assert_eq!(address.0.octets(), ANSWER);
}

async fn tcp_query(stream: &mut TcpStream, id: u16) -> io::Result<()> {
    let request = probe(id);
    stream.write_u16(request.len() as u16).await?;
    stream.write_all(&request).await?;
    let mut response = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut response).await?;
    check_answer(&response, id);
    Ok(())
}

async fn udp_query(addr: SocketAddr) -> io::Result<()> {
    let client = UdpSocket::bind(LOOPBACK).await?;
    client.connect(addr).await?;
    client.send(&probe(1)).await?;
    let mut buffer = [0; 512];
    let n = client.recv(&mut buffer).await?;
    check_answer(&buffer[..n], 1);
    Ok(())
}

async fn fill_tcp(addr: SocketAddr, limit: u16) -> io::Result<Vec<TcpStream>> {
    let mut held = Vec::new();
    for id in 0..limit {
        let mut stream = TcpStream::connect(addr).await?;
        // A completed handshake alone could still be in the kernel backlog.
        tcp_query(&mut stream, id).await?;
        held.push(stream);
    }
    let mut excess = TcpStream::connect(addr).await?;
    assert_eq!(excess.read(&mut [0]).await?, 0);
    Ok(held)
}

#[tokio::test]
async fn idle_tcp_sessions_leave_udp_available_and_release_on_close() -> io::Result<()> {
    let service = start(local_resolver()).await;
    let addr = service.listen_addr();
    let limit = expected_capacity();
    timeout(DEADLINE, async {
        let mut held = fill_tcp(addr, limit).await?;
        udp_query(addr).await?;

        let mut released = held.pop().expect("held session");
        released.shutdown().await?;
        assert_eq!(released.read(&mut [0]).await?, 0);
        let mut replacement = TcpStream::connect(addr).await?;
        tcp_query(&mut replacement, limit).await?;
        held.push(replacement);

        drop(service);
        for mut stream in held {
            assert_eq!(stream.read(&mut [0]).await?, 0);
        }
        Ok(())
    })
    .await?
}

fn upstream_resolver(upstream: &UdpSocket) -> io::Result<Arc<Resolver>> {
    let options = ResolverOptions::new([format!("udp://{}", upstream.local_addr()?)]);
    Ok(Arc::new(Resolver::new(options).expect("upstream resolver")))
}

async fn fill_udp(
    addr: SocketAddr,
    upstream: &UdpSocket,
    limit: u16,
) -> io::Result<(UdpSocket, SocketAddr)> {
    let client = UdpSocket::bind(LOOPBACK).await?;
    client.connect(addr).await?;
    let mut buffer = [0; 512];
    let mut last_peer = None;
    for id in 0..limit {
        let request = probe(id);
        client.send(&request).await?;
        let (n, peer) = upstream.recv_from(&mut buffer).await?;
        assert_eq!(buffer[..n], request);
        last_peer = Some(peer);
    }
    Ok((client, last_peer.expect("pending UDP request")))
}

#[tokio::test]
async fn pending_udp_queries_leave_tcp_available_and_cancel_on_shutdown() -> io::Result<()> {
    let upstream = UdpSocket::bind(LOOPBACK).await?;
    let resolver = upstream_resolver(&upstream)?;
    let pending = Arc::downgrade(&resolver);
    let service = start(resolver).await;
    let addr = service.listen_addr();
    let limit = expected_capacity();
    timeout(DEADLINE, async {
        let (client, last_peer) = fill_udp(addr, &upstream, limit).await?;
        let mut buffer = [0; 512];

        let mut stream = TcpStream::connect(addr).await?;
        let reload = async {
            let (n, peer) = upstream.recv_from(&mut buffer).await?;
            assert_eq!(buffer[..n], probe(limit + 1));
            service.replace_resolver(local_resolver());
            let response = support::response_bytes(&buffer[..n], ANSWER);
            upstream.send_to(&response, peer).await
        };
        tokio::try_join!(tcp_query(&mut stream, limit + 1), reload)?;

        // The same TCP session sees the new hosts entry. UDP still has no free slot.
        client.send(&probe(limit)).await?;
        tcp_query(&mut stream, limit + 2).await?;
        assert_eq!(
            client.try_recv(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let response = support::response_bytes(&probe(limit - 1), ANSWER);
        upstream.send_to(&response, last_peer).await?;
        for id in [limit - 1, limit] {
            let n = client.recv(&mut buffer).await?;
            check_answer(&buffer[..n], id);
        }

        drop(service);
        while pending.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
        UdpSocket::bind(addr).await?;
        Ok(())
    })
    .await?
}

#[cfg(target_os = "linux")]
fn with_nofile(
    test: &str,
    limit: libc::rlim_t,
    check: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    // The soft limit is process-wide. Change it only in a dedicated test child.
    const CHILD: &str = "XUDAO_DNS_CAPACITY_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(test) {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", test])
            .env(CHILD, test)
            .status()?;
        assert!(status.success(), "{test} child failed: {status}");
        return Ok(());
    }
    let (_, hard) = resource::getrlimit(RLIMIT_NOFILE)?;
    resource::setrlimit(RLIMIT_NOFILE, limit.min(hard), hard)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async { timeout(DEADLINE, check).await? })
}

#[cfg(target_os = "linux")]
#[test]
fn saturated_dns_preserves_headroom() -> io::Result<()> {
    with_nofile("saturated_dns_preserves_headroom", 512, async {
        let (soft, _) = resource::getrlimit(RLIMIT_NOFILE)?;
        let limit = if soft == 512 { 32 } else { expected_capacity() };
        let service = start(local_resolver()).await;
        let addr = service.listen_addr();
        let mut sessions = fill_tcp(addr, limit).await?;
        let upstream = UdpSocket::bind(LOOPBACK).await?;
        service.replace_resolver(upstream_resolver(&upstream)?);
        let (client, _) = fill_udp(addr, &upstream, limit).await?;
        client.send(&probe(limit)).await?;

        // Model one inbound and one outbound per admitted proxy connection. At tiny
        // hard limits, reserve 24 descriptors for the runtime, DNS sockets and probe.
        let pairs = (soft / 4).min(soft.saturating_sub(24) / 2);
        let listener = tokio::net::TcpListener::bind(LOOPBACK).await?;
        let probe_addr = listener.local_addr()?;
        let mut connections = Vec::new();
        for _ in 0..pairs {
            let outbound = TcpStream::connect(probe_addr).await?;
            let (inbound, _) = listener.accept().await?;
            connections.push((inbound, outbound));
        }

        // A fresh health probe can still connect and receive a response.
        let mut probe_client = TcpStream::connect(probe_addr).await?;
        let (mut peer, _) = listener.accept().await?;
        peer.write_all(b"OK").await?;
        let mut reply = [0; 2];
        probe_client.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"OK");

        // Only the TCP session can start another upstream exchange while UDP is full.
        let answer = async {
            let mut buffer = [0; 512];
            let (n, peer) = upstream.recv_from(&mut buffer).await?;
            assert_eq!(buffer[..n], probe(limit + 1));
            let response = support::response_bytes(&buffer[..n], ANSWER);
            upstream.send_to(&response, peer).await
        };
        tokio::try_join!(tcp_query(&mut sessions[0], limit + 1), answer)?;
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_recovers_from_emfile() -> io::Result<()> {
    with_nofile("tcp_recovers_from_emfile", 64, async {
        let service = start(local_resolver()).await;
        // Reserve the client socket before exhausting descriptors so only accept fails.
        let socket = tokio::net::TcpSocket::new_v4()?;
        let mut files = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => files.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
            assert!(files.len() <= 64, "child descriptor limit missing");
        }
        let start = tokio::time::Instant::now();
        let mut stream = socket.connect(service.listen_addr()).await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(files);
        tcp_query(&mut stream, 1).await?;
        assert!(start.elapsed() >= Duration::from_millis(100));
        Ok(())
    })
}
