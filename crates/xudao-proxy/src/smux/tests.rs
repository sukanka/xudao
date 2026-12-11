use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, duplex};
use tokio::net::TcpListener;

use super::*;
use crate::{HostResolver, Outbound, address::decode_socks_addr};

mod h2mux;
mod yamux;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn target() -> Target {
    Target::parse_authority("127.0.0.1:8080").unwrap()
}

// This peer writes frames independently and asserts the sing-mux envelope
// and the smux v1 header values expected by the Go peer.
async fn echo_peer(mut io: impl AsyncRead + AsyncWrite + Unpin, padding: bool) {
    let mut preface = [0; 2];
    io.read_exact(&mut preface).await.unwrap();
    assert_eq!(preface, [u8::from(padding), 0]);
    if padding {
        assert_eq!(io.read_u8().await.unwrap(), 1);
        let len = usize::from(io.read_u16().await.unwrap());
        assert!((256..768).contains(&len));
        io.read_exact(&mut vec![0; len]).await.unwrap();
    }
    let (reader, mut writer) = split(io);
    let mut reader = wire::Reader::new(reader, padding);
    let mut opened = HashSet::new();
    let mut requests = HashSet::new();
    let mut records = 0;
    loop {
        let (command, id, len) = match reader.header().await {
            Ok(header) => header,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return,
            Err(error) => panic!("invalid client frame: {error}"),
        };
        let mut payload = vec![0; len];
        reader.read_exact(&mut payload).await.unwrap();
        assert!(id >= 3 && id % 2 == 1);
        let response = match command {
            0 => {
                assert!(opened.insert(id));
                continue;
            }
            1 => {
                assert!(opened.remove(&id));
                requests.remove(&id);
                let mut response = vec![1, 1, 0, 0];
                response.extend_from_slice(&id.to_le_bytes());
                response
            }
            2 => {
                assert!(opened.contains(&id));
                if requests.insert(id) {
                    assert_eq!(payload[..2], [0, 0]);
                    let (destination, consumed) = decode_socks_addr(&payload[2..]).unwrap();
                    assert_eq!(destination, target());
                    assert_eq!(payload.len(), 2 + consumed);
                    payload = vec![0]; // success, independent from the first data frame
                }
                let mut response = vec![1, 2];
                response.extend_from_slice(&(payload.len() as u16).to_le_bytes());
                response.extend_from_slice(&id.to_le_bytes());
                response.extend_from_slice(&payload);
                response
            }
            other => panic!("unexpected client command {other}"),
        };
        if padding && records < 16 {
            writer.write_u16(response.len() as u16).await.unwrap();
            writer.write_u16(256).await.unwrap();
        }
        writer.write_all(&response).await.unwrap();
        if padding && records < 16 {
            writer.write_all(&[0; 256]).await.unwrap();
        }
        records += 1;
    }
}

async fn round_trip(stream: &mut BoxedStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut output = vec![0; payload.len()];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(payload, output);
}

async fn finish(stream: &mut BoxedStream) {
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn shares_padded_session_and_crosses_into_unpadded_records() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::new(1, 1, 4, true);
        let destination = target();
        let dialer = Dialer::default();
        let dials = AtomicUsize::new(0);
        let dial = || async {
            dials.fetch_add(1, Ordering::Relaxed);
            let (client, peer) = duplex(8192);
            tokio::spawn(echo_peer(peer, true));
            Ok(ProxyTransport {
                io: Box::new(client),
                relay: None,
            })
        };
        let (one, two) = tokio::join!(
            pool.connect(&destination, &dialer, dial),
            pool.connect(&destination, &dialer, dial),
        );
        let (mut one, mut two) = (one.unwrap(), two.unwrap());
        for _ in 0..18 {
            tokio::join!(round_trip(&mut one, b"one"), round_trip(&mut two, b"two"));
        }
        tokio::join!(finish(&mut one), finish(&mut two));
        assert_eq!(dials.load(Ordering::Relaxed), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn enforces_session_and_stream_caps_during_concurrent_opens() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::new(2, 1, 1, false);
        let destination = target();
        let dialer = Dialer::default();
        let dials = AtomicUsize::new(0);
        let dial = || async {
            dials.fetch_add(1, Ordering::Relaxed);
            let (client, peer) = duplex(8192);
            tokio::spawn(echo_peer(peer, false));
            Ok(ProxyTransport {
                io: Box::new(client),
                relay: None,
            })
        };
        let (first, second, third) = tokio::join!(
            pool.connect(&destination, &dialer, dial),
            pool.connect(&destination, &dialer, dial),
            pool.connect(&destination, &dialer, dial),
        );
        let mut streams: Vec<_> = [first, second, third]
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(streams.len(), 2);
        assert_eq!(dials.load(Ordering::Relaxed), 2);
        drop(streams.pop());
        let mut replacement = pool.connect(&destination, &dialer, dial).await.unwrap();
        round_trip(&mut replacement, b"reused").await;
        assert_eq!(dials.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replaces_a_closed_session_within_the_same_slot() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::new(1, 1, 4, false);
        let destination = target();
        let dialer = Dialer::default();
        let (kill, killed) = oneshot::channel();
        let killed = AsyncMutex::new(Some(killed));
        let dials = AtomicUsize::new(0);
        let dial = || async {
            dials.fetch_add(1, Ordering::Relaxed);
            let (client, peer) = duplex(8192);
            let shutdown = killed.lock().await.take();
            tokio::spawn(async move {
                if let Some(shutdown) = shutdown {
                    tokio::select! { () = echo_peer(peer, false) => {}, _ = shutdown => {} }
                } else {
                    echo_peer(peer, false).await;
                }
            });
            Ok(ProxyTransport {
                io: Box::new(client),
                relay: None,
            })
        };
        let mut first = pool.connect(&destination, &dialer, dial).await.unwrap();
        round_trip(&mut first, b"before closing").await;
        kill.send(()).unwrap();
        assert_eq!(
            first.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        let mut second = pool.connect(&destination, &dialer, dial).await.unwrap();
        round_trip(&mut second, b"after closing").await;
        assert_eq!(dials.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn idle_expiry_only_retires_empty_sessions() {
    let pool = SmuxPool::new(1, 1, 4, false);
    let destination = target();
    let dialer = Dialer::default();
    let dial = || async {
        let (client, peer) = duplex(8192);
        tokio::spawn(echo_peer(peer, false));
        Ok(ProxyTransport {
            io: Box::new(client),
            relay: None,
        })
    };
    let mut stream = pool.connect(&destination, &dialer, dial).await.unwrap();
    let mut closed = pool.sessions.lock().await[0].state.closed.subscribe();
    tokio::time::advance(IDLE_TIMEOUT + IDLE_CHECK).await;
    timeout(TEST_TIMEOUT, round_trip(&mut stream, b"live"))
        .await
        .unwrap();
    assert!(!*closed.borrow());

    drop(stream);
    tokio::time::advance(IDLE_TIMEOUT + IDLE_CHECK).await;
    timeout(TEST_TIMEOUT, closed.wait_for(|closed| *closed))
        .await
        .unwrap()
        .unwrap();
    let mut replacement = pool.connect(&destination, &dialer, dial).await.unwrap();
    round_trip(&mut replacement, b"replacement").await;
}

#[tokio::test]
async fn retries_a_failed_stream_open_once() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::new(1, 1, 4, false);
        let dials = AtomicUsize::new(0);
        let result = pool
            .connect(&target(), &Dialer::default(), || async {
                dials.fetch_add(1, Ordering::Relaxed);
                let (client, peer) = duplex(8192);
                drop(peer);
                Ok(ProxyTransport {
                    io: Box::new(client),
                    relay: None,
                })
            })
            .await;
        assert!(matches!(result, Err(ProxyError::Io(_))));
        assert_eq!(dials.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
}

struct LoopbackResolver(AtomicUsize);

#[async_trait]
impl HostResolver for LoopbackResolver {
    async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        assert_eq!(host, "proxy.example.invalid");
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }

    async fn resolve_direct(&self, _host: &str) -> Result<Vec<IpAddr>> {
        panic!("proxy dial used the direct resolver");
    }
}

#[tokio::test]
async fn vless_outbound_clones_share_one_tcp_transport() {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = [0; 43];
            tcp.read_exact(&mut request).await.unwrap();
            let mut expected = vec![0; 18]; // version, nil UUID, no addons
            expected.extend_from_slice(b"\x01\x01\xbc\x02\x14sp.mux.sing-box.arpa");
            assert_eq!(request.as_slice(), expected);
            tcp.write_all(&[0, 0]).await.unwrap();
            echo_peer(tcp, false).await;
            assert!(
                timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
        });
        let resolver = Arc::new(LoopbackResolver(AtomicUsize::new(0)));
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound = Outbound::Vless {
            server: "proxy.example.invalid".to_string(),
            port,
            uuid: uuid::Uuid::nil().to_string(),
            tls: false,
            sni: None,
            skip_cert_verify: false,
            udp: crate::VlessUdpMode::Plain,
            tls_profile: crate::VlessTlsProfile::Default,
            transport: crate::StreamTransport::Tcp,
            smux: Some(Arc::new(SmuxPool::new(1, 1, 4, false))),
        };
        let clone = outbound.clone();
        let target = target();
        let (first, second) = tokio::join!(
            outbound.connect(&target, &dialer),
            clone.connect(&target, &dialer)
        );
        let (mut first, mut second) = (first.unwrap(), second.unwrap());
        tokio::join!(
            round_trip(&mut first, b"hello"),
            round_trip(&mut second, b"world")
        );
        tokio::join!(finish(&mut first), finish(&mut second));
        drop((first, second, outbound, clone));
        server.await.unwrap();
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_smux_rejects_http_transports_before_dialing() {
    use crate::{GrpcOptions, H2Options, Http2Options, HttpCamouflageOptions, StreamTransport};

    for transport in [
        StreamTransport::HttpCamouflage(
            HttpCamouflageOptions::new(None, vec![], Default::default()).unwrap(),
        ),
        StreamTransport::Http2(Http2Options::H2(H2Options::new(vec![], None).unwrap())),
        StreamTransport::Http2(Http2Options::Grpc(GrpcOptions::new(None, None).unwrap())),
    ] {
        let resolver = Arc::new(LoopbackResolver(AtomicUsize::new(0)));
        let dialer = Dialer::new(None, Some(resolver.clone()));
        let outbound = Outbound::Vless {
            server: "proxy.example.invalid".to_string(),
            port: 443,
            uuid: uuid::Uuid::nil().to_string(),
            tls: true,
            sni: None,
            skip_cert_verify: false,
            udp: crate::VlessUdpMode::Plain,
            tls_profile: crate::VlessTlsProfile::Default,
            transport,
            smux: Some(Arc::new(SmuxPool::new(1, 1, 4, false))),
        };
        let result = outbound.connect(&target(), &dialer).await;
        assert!(
            matches!(result, Err(ProxyError::Unsupported(message)) if message.contains("smux requires TCP or WebSocket"))
        );
        assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
    }
}
