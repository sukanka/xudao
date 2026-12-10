use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ::yamux::{Config, Connection, Mode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use super::{TEST_TIMEOUT, target};
use crate::smux::wire;
use crate::transport::ProxyTransport;
use crate::{Dialer, ProxyError, SmuxPool, SmuxProtocol, Target};

const FIRST: &[u8] = b"\x00\x00\x01\x7f\x00\x00\x01\x1f\x90";
const SECOND: &[u8] = b"\x00\x00\x03\x0eorigin.invalid\x20\xfb";

struct Peer {
    incoming: mpsc::Receiver<::yamux::Stream>,
    driver: JoinHandle<()>,
}

impl Peer {
    fn dial(padding: bool) -> (ProxyTransport, Self) {
        let (client, peer) = duplex(8192);
        (
            ProxyTransport {
                io: Box::new(client),
                relay: None,
            },
            Self::start(peer, padding),
        )
    }

    fn start(io: DuplexStream, padding: bool) -> Self {
        let (incoming, streams) = mpsc::channel(2);
        let driver = tokio::spawn(serve(io, padding, incoming));
        Self {
            incoming: streams,
            driver,
        }
    }

    async fn accept(&mut self, request: &[u8]) -> Compat<::yamux::Stream> {
        let mut io = self.incoming.recv().await.unwrap().compat();
        let mut received = vec![0; request.len()];
        io.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        io
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn serve(mut io: DuplexStream, padding: bool, incoming: mpsc::Sender<::yamux::Stream>) {
    let mut prefix = [0; 2];
    io.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, [u8::from(padding), 1]);
    if padding {
        assert_eq!(io.read_u8().await.unwrap(), 1);
        let size = usize::from(io.read_u16().await.unwrap());
        assert!((256..768).contains(&size));
        io.read_exact(&mut vec![0; size]).await.unwrap();
    }
    let mut connection = Connection::new(
        wire::Padded::new(io, padding).compat(),
        Config::default(),
        Mode::Server,
    );
    while let Some(Ok(stream)) = poll_fn(|cx| connection.poll_next_inbound(cx)).await {
        if incoming.send(stream).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn flow_control_and_half_close_preserve_sibling_streams() {
    for padding in [false, true] {
        timeout(TEST_TIMEOUT, async {
            let pool = SmuxPool::with_protocol(SmuxProtocol::Yamux, 1, 1, 2, padding);
            let dialer = Dialer::default();
            let (peers, mut physical) = mpsc::channel(1);
            let dials = AtomicUsize::new(0);
            let dial = || async {
                dials.fetch_add(1, Ordering::Relaxed);
                let (transport, peer) = Peer::dial(padding);
                peers
                    .try_send(peer)
                    .unwrap_or_else(|_| panic!("unexpected physical dial"));
                Ok(transport)
            };
            let mut first = pool.connect(&target(), &dialer, dial).await.unwrap();
            let mut peer = physical.recv().await.unwrap();
            let mut first_peer = peer.accept(FIRST).await;
            let domain = Target::parse_authority("origin.invalid:8443").unwrap();
            let mut second = pool.connect(&domain, &dialer, dial).await.unwrap();
            let mut second_peer = peer.accept(SECOND).await;
            assert!(matches!(
                pool.connect(&target(), &dialer, dial).await,
                Err(ProxyError::Connect(message)) if message.contains("pool capacity")
            ));

            let large = vec![0x5a; 512 * 1024];
            let mut read = vec![0; large.len()];
            // The first peer leaves its receive window full. The second
            // stream still completes while the writer remains backpressured.
            {
                let write = first.write_all(&large);
                tokio::pin!(write);
                assert!(
                    timeout(Duration::from_millis(25), &mut write)
                        .await
                        .is_err()
                );

                second.write_all(b"probe").await.unwrap();
                second.shutdown().await.unwrap();
                second.shutdown().await.unwrap();
                let mut payload = Vec::new();
                second_peer.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload, b"probe");
                second_peer.write_all(b"\0after FIN").await.unwrap();
                second_peer.shutdown().await.unwrap();
                let mut reply = Vec::new();
                second.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"after FIN");

                tokio::try_join!(&mut write, first_peer.read_exact(&mut read)).unwrap();
            }
            assert_eq!(read, large);
            first_peer.write_all(b"\0first still alive").await.unwrap();
            first_peer.shutdown().await.unwrap();
            let mut reply = Vec::new();
            first.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"first still alive");
            first.write_all(b"after remote FIN").await.unwrap();
            first.shutdown().await.unwrap();
            let mut payload = Vec::new();
            first_peer.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"after remote FIN");
            assert_eq!(dials.load(Ordering::Relaxed), 1);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn refusal_and_drop_release_stream_slots_and_connection_loss_replaces_the_session() {
    timeout(TEST_TIMEOUT, async {
        let pool = SmuxPool::with_protocol(SmuxProtocol::Yamux, 1, 1, 1, false);
        let dialer = Dialer::default();
        let (peers, mut physical) = mpsc::channel(1);
        let dial = || async {
            let (transport, peer) = Peer::dial(false);
            peers
                .try_send(peer)
                .unwrap_or_else(|_| panic!("unexpected physical dial"));
            Ok(transport)
        };
        let mut refused = pool.connect(&target(), &dialer, dial).await.unwrap();
        let mut first = physical.recv().await.unwrap();
        let mut first_stream = first.accept(FIRST).await;
        first_stream.write_all(&[1, 3]).await.unwrap();
        first_stream.write_all(b"no!").await.unwrap();
        let error = refused.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.to_string().contains("no!"));
        drop(first_stream);

        let dropped = pool.connect(&target(), &dialer, dial).await.unwrap();
        let dropped_peer = first.accept(FIRST).await;
        drop(dropped);
        drop(dropped_peer);
        let mut lost = pool.connect(&target(), &dialer, dial).await.unwrap();
        let mut lost_peer = first.accept(FIRST).await;
        lost_peer.write_all(b"\0ok").await.unwrap();
        let mut reply = [0; 2];
        lost.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");

        let mut closed = pool.sessions.lock().await[0].state.closed.subscribe();
        drop(first);
        closed.wait_for(|closed| *closed).await.unwrap();
        assert_eq!(
            lost.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        let mut replacement = pool.connect(&target(), &dialer, dial).await.unwrap();
        let mut next = physical.recv().await.unwrap();
        let mut next_stream = next.accept(FIRST).await;
        next_stream.write_all(b"\0ok").await.unwrap();
        replacement.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn response_timeout_and_idle_expiry_release_the_transport() {
    let (transport, mut peer) = Peer::dial(false);
    let pool = SmuxPool::with_protocol(SmuxProtocol::Yamux, 1, 1, 1, false);
    let dialer = Dialer::default();
    // The closure must remain callable for the pool's bounded open retry.
    let transport = Cell::new(Some(transport));
    let mut stream = pool
        .connect(&target(), &dialer, || async {
            Ok(transport.take().expect("one physical dial"))
        })
        .await
        .unwrap();
    let _unresponsive = peer.accept(FIRST).await;
    let mut closed = pool.sessions.lock().await[0].state.closed.subscribe();
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!*closed.borrow());
    timeout(
        super::super::IDLE_TIMEOUT + super::super::IDLE_CHECK,
        closed.wait_for(|closed| *closed),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn cancelled_streams_reopen_at_the_cap_after_a_blocked_transport_drains() {
    timeout(TEST_TIMEOUT, async {
        let (client, peer) = duplex(256);
        let client = Cell::new(Some(client));
        let dial = || async {
            Ok(ProxyTransport {
                io: Box::new(client.take().expect("one physical dial")),
                relay: None,
            })
        };
        let pool = SmuxPool::with_protocol(SmuxProtocol::Yamux, 1, 1, 1, false);
        let dialer = Dialer::default();
        let mut first = pool.connect(&target(), &dialer, dial).await.unwrap();
        first.write_all(&[0x5a; 1024]).await.unwrap();
        drop(first);

        let destination = Target::parse_authority("origin.invalid:8443").unwrap();
        let reopen = pool.connect(&destination, &dialer, dial);
        tokio::pin!(reopen);
        assert!(
            timeout(Duration::from_millis(25), &mut reopen)
                .await
                .is_err()
        );

        let mut peer = Peer::start(peer, false);
        let _cancelled = peer.accept(FIRST).await;
        let mut second = reopen.await.unwrap();
        let mut accepted = peer.accept(SECOND).await;
        accepted.write_all(b"\0b").await.unwrap();
        assert_eq!(second.read_u8().await.unwrap(), b'b');
    })
    .await
    .unwrap();
}
