use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, server};
use http::{Method, Request, Response};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex, split};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::{LoopbackResolver, TEST_TIMEOUT, finish, round_trip, target};
use crate::address::decode_socks_addr;
use crate::smux::OPEN_TIMEOUT;
use crate::transport::ProxyTransport;
use crate::{
    BoxedStream, Dialer, Outbound, ProxyError, SmuxPool, SmuxProtocol, StreamTransport, Target,
};

const RECORDS: usize = 16;
const REFUSAL: &str = "fixture refused the requested TCP target";

async fn serve_wire(mut wire: impl AsyncRead + AsyncWrite + Unpin, padding: bool) {
    let mut prefix = [0; 2];
    wire.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, [u8::from(padding), 2]);
    if !padding {
        serve_h2(wire).await;
        return;
    }
    assert_eq!(wire.read_u8().await.unwrap(), 1);
    let length = usize::from(wire.read_u16().await.unwrap());
    assert!((256..768).contains(&length));
    wire.read_exact(&mut vec![0; length]).await.unwrap();

    let (peer, bridge) = duplex(8192);
    let (wire_read, wire_write) = split(wire);
    let (bridge_read, bridge_write) = split(bridge);
    tokio::select! {
        result = read_padded(wire_read, bridge_write) => { result.unwrap(); }
        result = write_padded(bridge_read, wire_write) => { result.unwrap(); }
        () = serve_h2(peer) => {}
    }
}

async fn read_padded(
    mut wire: impl AsyncRead + Unpin,
    mut h2: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    for _ in 0..RECORDS {
        let data_len = usize::from(wire.read_u16().await?);
        let padding_len = usize::from(wire.read_u16().await?);
        assert!((256..768).contains(&padding_len));
        let mut record = vec![0; data_len + padding_len];
        wire.read_exact(&mut record).await?;
        h2.write_all(&record[..data_len]).await?;
    }
    io::copy(&mut wire, &mut h2).await?;
    Ok(())
}

async fn write_padded(
    mut h2: impl AsyncRead + Unpin,
    mut wire: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    // Split HTTP/2 frames across padding records using a fixed record size.
    let mut record = [0; 7];
    for _ in 0..RECORDS {
        let length = h2.read(&mut record).await?;
        if length == 0 {
            return Ok(());
        }
        wire.write_u16(length as u16).await?;
        wire.write_u16(256).await?;
        wire.write_all(&record[..length]).await?;
        wire.write_all(&[0xa5; 256]).await?;
    }
    io::copy(&mut h2, &mut wire).await?;
    Ok(())
}

async fn serve_h2(io: impl AsyncRead + AsyncWrite + Unpin) {
    // The server handshake validates the HTTP/2 connection preface.
    let mut session = server::Builder::new()
        .initial_window_size(16 * 1024)
        .max_concurrent_streams(2)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            opened = session.accept() => {
                let Some(opened) = opened else { return; };
                let (request, respond) = opened.unwrap();
                streams.spawn(serve_stream(request, respond));
            }
            Some(done) = streams.join_next(), if !streams.is_empty() => { done.unwrap(); }
        }
    }
}

async fn recv_data(body: &mut RecvStream) -> Option<Bytes> {
    let data = body.data().await?.ok()?;
    body.flow_control().release_capacity(data.len()).unwrap();
    Some(data)
}

async fn serve_stream(request: Request<RecvStream>, mut respond: server::SendResponse<Bytes>) {
    assert_eq!(request.method(), Method::CONNECT);
    assert_eq!(request.uri().authority().unwrap().as_str(), "localhost");
    assert!(request.uri().path_and_query().is_none());
    let mut body = request.into_body();
    let mut input = BytesMut::new();
    let (target, length) = loop {
        let Some(data) = recv_data(&mut body).await else {
            return;
        };
        input.extend_from_slice(&data);
        if let Some(address) = input.get(2..)
            && let Ok((target, length)) = decode_socks_addr(address)
        {
            break (target, 2 + length);
        }
    };
    let expected = match target.port {
        8080 => b"\x00\x00\x01\x7f\x00\x00\x01\x1f\x90".as_slice(),
        8081 => b"\x00\x00\x01\x7f\x00\x00\x01\x1f\x91".as_slice(),
        8443 => b"\x00\x00\x03\x0eorigin.invalid\x20\xfb".as_slice(),
        port => panic!("unexpected destination port {port}"),
    };
    assert_eq!(&input[..length], expected);
    input.advance(length);

    // Mihomo can wait for upstream data before flushing either layer's status.
    while input.is_empty() {
        let Some(data) = recv_data(&mut body).await else {
            return;
        };
        input.extend_from_slice(&data);
    }
    let mut sender = respond.send_response(Response::new(()), false).unwrap();
    if target.port == 8081 {
        sender.send_data(Bytes::from_static(&[1]), false).unwrap();
        let mut message = vec![REFUSAL.len() as u8]; // one-byte uvarint
        message.extend_from_slice(REFUSAL.as_bytes());
        sender.send_data(message.into(), true).unwrap();
        return;
    }
    let mut first = BytesMut::from(&[0][..]);
    first.extend_from_slice(&target.port.to_be_bytes());
    first.extend_from_slice(&input);
    sender.send_data(first.freeze(), false).unwrap();
    while let Some(data) = recv_data(&mut body).await {
        if sender.send_data(data, false).is_err() {
            return;
        }
    }
    let _ = sender.send_data(Bytes::new(), true);
}

async fn verify_target(stream: &mut BoxedStream, target: &Target) {
    stream.write_all(b"probe").await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), target.port);
    let mut echoed = [0; 5];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"probe");
}

#[tokio::test]
async fn authenticates_one_vless_dial_for_distinct_streams_with_and_without_padding() {
    for padding in [false, true] {
        timeout(TEST_TIMEOUT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let uuid = uuid::Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2222);
            let resolver = Arc::new(LoopbackResolver(AtomicUsize::new(0)));
            let dialer = Dialer::new(None, Some(resolver.clone()));
            let outbound = Outbound::Vless {
                server: "proxy.example.invalid".to_string(),
                port,
                uuid: uuid.to_string(),
                tls: false,
                sni: None,
                skip_cert_verify: false,
                udp: crate::VlessUdpMode::Plain,
                tls_profile: crate::VlessTlsProfile::Default,
                transport: StreamTransport::Tcp,
                smux: Some(Arc::new(SmuxPool::with_protocol(
                    SmuxProtocol::H2mux,
                    1,
                    1,
                    3,
                    padding,
                ))),
            };
            let client = async {
                let first_target = target();
                let second_target = Target::parse_authority("origin.invalid:8443").unwrap();
                let (mut one, mut two) = tokio::try_join!(
                    outbound.connect(&first_target, &dialer),
                    outbound.connect(&second_target, &dialer)
                )
                .unwrap();
                tokio::join!(
                    verify_target(&mut one, &first_target),
                    verify_target(&mut two, &second_target)
                );
                // The peer has advertised two streams, below the local cap of three.
                assert!(matches!(
                    outbound.connect(&first_target, &dialer).await,
                    Err(ProxyError::Connect(message)) if message.contains("pool capacity")
                ));
                // Each round trip forces network progress across the padding boundary.
                for _ in 0..RECORDS + 2 {
                    tokio::join!(
                        round_trip(&mut one, b"first stream"),
                        round_trip(&mut two, b"second stream")
                    );
                }
                // Leave more than a stream window of echo unread on the first
                // stream. Its sibling must retain connection credit to finish.
                let bulk = vec![0x5a; 128 * 1024];
                one.write_all(&bulk).await.unwrap();
                round_trip(&mut two, b"sibling has receive credit").await;
                finish(&mut two).await;
                let mut echoed = vec![0; bulk.len()];
                one.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, bulk);
                finish(&mut one).await;
                assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
            };
            let peer = async {
                let (mut wire, _) = listener.accept().await.unwrap();
                let mut request = [0; 43];
                wire.read_exact(&mut request).await.unwrap();
                let mut expected = vec![0];
                expected.extend_from_slice(uuid.as_bytes());
                expected.extend_from_slice(b"\x00\x01\x01\xbc\x02\x14sp.mux.sing-box.arpa");
                assert_eq!(request.as_slice(), expected);
                wire.write_all(&[0, 0]).await.unwrap();
                serve_wire(wire, padding).await;
            };
            tokio::select! {
                biased;
                () = client => {}
                () = peer => panic!("authenticated h2mux session closed early"),
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn enforces_caps_and_reuses_slots_after_drop_refusal_and_session_loss() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::with_protocol(SmuxProtocol::H2mux, 1, 1, 2, false);
        let destination = target();
        let refusal = Target::parse_authority("127.0.0.1:8081").unwrap();
        let dialer = Dialer::default();
        let dials = AtomicUsize::new(0);
        let (send_peer, mut peers) = mpsc::unbounded_channel();
        let (disconnect, disconnected) = oneshot::channel();
        let dial = || async {
            dials.fetch_add(1, Ordering::Relaxed);
            let (client, peer) = duplex(8192);
            send_peer.send(peer).unwrap();
            Ok(ProxyTransport {
                io: Box::new(client),
                relay: None,
            })
        };
        let client = async {
            let (first, second, third) = tokio::join!(
                pool.connect(&destination, &dialer, dial),
                pool.connect(&destination, &dialer, dial),
                pool.connect(&destination, &dialer, dial),
            );
            let mut active = [first, second, third].into_iter().filter_map(Result::ok);
            let mut survivor = active.next().unwrap();
            let mut dropped = active.next().unwrap();
            assert!(active.next().is_none());
            assert_eq!(dials.load(Ordering::Relaxed), 1);
            tokio::join!(
                verify_target(&mut survivor, &destination),
                verify_target(&mut dropped, &destination)
            );
            drop(dropped);

            let mut refused = pool.connect(&refusal, &dialer, dial).await.unwrap();
            let error = async {
                refused.write_all(b"early request data").await?;
                refused.flush().await?;
                refused.read_u8().await
            }
            .await
            .unwrap_err();
            assert!(error.to_string().contains(REFUSAL), "{error}");
            // A refused stream and a fully closed stream release their slots
            // even while the application retains the handles.
            round_trip(&mut survivor, b"sibling still works").await;
            let mut reused = pool.connect(&destination, &dialer, dial).await.unwrap();
            verify_target(&mut reused, &destination).await;
            finish(&mut reused).await;
            let mut next = pool.connect(&destination, &dialer, dial).await.unwrap();
            verify_target(&mut next, &destination).await;
            assert_eq!(dials.load(Ordering::Relaxed), 1);

            disconnect.send(()).unwrap();
            for stream in [&mut survivor, &mut next] {
                assert!(matches!(stream.read(&mut [0]).await, Ok(0) | Err(_)));
            }
            let mut replacement = pool.connect(&destination, &dialer, dial).await.unwrap();
            verify_target(&mut replacement, &destination).await;
            assert_eq!(dials.load(Ordering::Relaxed), 2);
        };
        let peer = async {
            tokio::select! {
                () = serve_wire(peers.recv().await.unwrap(), false) => {
                    panic!("first h2mux session closed before disconnect")
                }
                _ = disconnected => {}
            }
            serve_wire(peers.recv().await.unwrap(), false).await;
        };
        tokio::select! {
            biased;
            () = client => {}
            () = peer => panic!("replacement h2mux session closed early"),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_then_drop_delivers_queued_data_and_end_stream() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::with_protocol(SmuxProtocol::H2mux, 1, 1, 1, false);
        let (send_wire, mut wires) = mpsc::channel(1);
        let client = async {
            let mut stream = pool
                .connect(&target(), &Dialer::default(), || async {
                    let (io, wire) = duplex(8192);
                    send_wire.try_send(wire).unwrap();
                    Ok(ProxyTransport {
                        io: Box::new(io),
                        relay: None,
                    })
                })
                .await
                .unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
            stream.write_all(b"final data").await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
        };
        let peer = async {
            let mut wire = wires.recv().await.unwrap();
            assert_eq!(wire.read_u16().await.unwrap(), 2);
            let mut session = server::handshake(wire).await.unwrap();
            let (request, mut respond) = session.accept().await.unwrap().unwrap();
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            send.send_data(Bytes::from_static(b"\x00!"), true).unwrap();
            let read = async {
                let mut body = request.into_body();
                let mut received = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("clean request half-close");
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    received.extend_from_slice(&chunk);
                }
                assert_eq!(&received, b"\x00\x00\x01\x7f\x00\x00\x01\x1f\x90final data");
            };
            tokio::select! {
                () = read => {}
                _ = session.accept() => panic!("unexpected session close or additional stream"),
            }
        };
        tokio::join!(client, peer);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn reads_buffered_response_after_open_timeout() {
    let pool = SmuxPool::with_protocol(SmuxProtocol::H2mux, 1, 1, 2, false);
    let destination = target();
    let dialer = Dialer::default();
    let (send_peer, mut peers) = mpsc::unbounded_channel();
    let dial = || async {
        let (client, peer) = duplex(8192);
        send_peer.send(peer).unwrap();
        Ok(ProxyTransport {
            io: Box::new(client),
            relay: None,
        })
    };
    let client = async {
        let (mut delayed, _barrier) = timeout(TEST_TIMEOUT, async {
            let delayed = pool.connect(&destination, &dialer, dial).await.unwrap();
            let mut barrier = pool.connect(&destination, &dialer, dial).await.unwrap();
            verify_target(&mut barrier, &destination).await;
            (delayed, barrier)
        })
        .await
        .unwrap();

        tokio::time::advance(OPEN_TIMEOUT + TEST_TIMEOUT).await;
        let mut payload = [0; 5];
        delayed.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"reply");
    };
    let peer = async {
        let mut wire = peers.recv().await.unwrap();
        let mut prefix = [0; 2];
        wire.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, [0, 2]);
        let mut session = server::handshake(wire).await.unwrap();
        let (_request, mut respond) = session.accept().await.unwrap().unwrap();
        let mut response = respond.send_response(Response::new(()), false).unwrap();
        response
            .send_data(Bytes::from_static(b"\0reply"), true)
            .unwrap();

        // Accept drives the first response onto the wire before serving the barrier.
        let (request, respond) = session.accept().await.unwrap().unwrap();
        tokio::select! {
            () = serve_stream(request, respond) => {}
            _ = session.accept() => panic!("h2mux session closed or opened an extra stream"),
        }
    };
    tokio::select! {
        biased;
        () = client => {}
        () = peer => panic!("h2mux session closed before the delayed read"),
    }
}
