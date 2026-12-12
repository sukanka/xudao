use std::io::ErrorKind;

use tokio::task::{JoinHandle, yield_now};
use tokio::time::{advance, pause, resume, timeout};

use super::*;
use crate::TcpAdmissionSnapshot;

const MIXED: Protocols = Protocols {
    socks: true,
    http: true,
};
const WAIT: Duration = Duration::from_secs(2);
const CONNECT: &[u8] = b"CONNECT example.test:443 HTTP/1.1\r\n\r\n";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

struct Echo(Arc<TcpAdmission>);

#[async_trait]
impl TrafficHandler for Echo {
    fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
        Some(Arc::clone(&self.0))
    }

    async fn handle_tcp(
        &self,
        _target: Target,
        stream: BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> Result<()> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::io::copy(&mut reader, &mut writer).await?;
        Ok(())
    }
}

struct Unmanaged;

#[async_trait]
impl TrafficHandler for Unmanaged {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> Result<()> {
        Ok(())
    }
}

async fn listen(
    handler: Arc<dyn TrafficHandler>,
    udp: bool,
) -> (SocketAddr, JoinHandle<Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let udp = if udp {
        Some(UdpSocket::bind(address).await.unwrap())
    } else {
        None
    };
    let task = tokio::spawn(serve(listener, udp, Arc::from("test"), MIXED, handler));
    (address, task)
}

async fn wait_active(admission: &TcpAdmission, expected: usize) -> TcpAdmissionSnapshot {
    timeout(WAIT, async {
        loop {
            let snapshot = admission.snapshot();
            if snapshot.active == expected {
                return snapshot;
            }
            yield_now().await;
        }
    })
    .await
    .expect("active connection count")
}

// Leave time running during loopback I/O so an idle runtime cannot auto-advance
// to the next deadline while the kernel is delivering a reply.
async fn elapse(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    resume();
    yield_now().await;
}

async fn expect_bytes(stream: &mut TcpStream, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    timeout(WAIT, stream.read_exact(&mut actual))
        .await
        .expect("reply timeout")
        .expect("read reply");
    assert_eq!(actual, expected);
}

async fn expect_closed(mut stream: TcpStream) {
    match timeout(WAIT, stream.read(&mut [0]))
        .await
        .expect("close timeout")
    {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
        result => panic!("expected EOF or reset, got {result:?}"),
    }
}

async fn tunnel(address: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(CONNECT).await.unwrap();
    expect_bytes(&mut client, ESTABLISHED).await;
    client
}

async fn greet(client: &mut TcpStream) {
    client.write_all(&[5, 1, 0]).await.unwrap();
    expect_bytes(client, &[5, 0]).await;
}

// Run alone with Cargo's target runner set to `prlimit --nofile=64:64 --`.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires a private test process with RLIMIT_NOFILE=64"]
async fn descriptor_exhaustion_backs_off_and_recovers_the_queued_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client.write_all(CONNECT).await.unwrap();
    let admission = Arc::new(TcpAdmission::new(1));
    let handler = Arc::new(Echo(admission.clone()));
    let mut files = Vec::new();
    loop {
        assert!(files.len() < 64, "run with the private descriptor limit");
        match std::fs::File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(error) if error.raw_os_error() == Some(libc::EMFILE) => break,
            Err(error) => panic!("unexpected open error: {error}"),
        }
    }

    pause();
    let _task = tokio::spawn(serve(listener, None, Arc::from("test"), MIXED, handler));
    // Attempts at 0, 100, 300 and 700 ms with no intervening busy retries.
    for (elapsed, attempts) in [(50, 1), (100, 2), (200, 3), (400, 4)] {
        sleep(Duration::from_millis(elapsed)).await;
        let snapshot = admission.snapshot();
        assert_eq!(snapshot.emfile, attempts);
        assert_eq!(
            (snapshot.active, snapshot.accepted, snapshot.rejected),
            (0, 0, 0)
        );
    }
    drop(files);
    advance(Duration::from_secs(1)).await;
    resume();
    expect_bytes(&mut client, ESTABLISHED).await;
    assert_eq!(admission.snapshot().accepted, 1);
}

#[tokio::test]
async fn stalled_peek_blocks_other_listeners_until_timeout_then_capacity_recovers() {
    let admission = Arc::new(TcpAdmission::new(1));
    let handler = Arc::new(Echo(admission.clone()));
    let (first, _first_task) = listen(handler.clone(), false).await;
    let (second, _second_task) = listen(handler, false).await;
    let silent = TcpStream::connect(first).await.unwrap();
    wait_active(&admission, 1).await;
    expect_closed(TcpStream::connect(second).await.unwrap()).await;
    elapse(9).await;
    assert_eq!(admission.snapshot().active, 1);
    elapse(2).await;
    expect_closed(silent).await;
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!(snapshot.accepted, 1);
    assert_eq!(snapshot.rejected, 1);
    assert_eq!(snapshot.handshake_timeouts, 1);

    let mut established = tunnel(second).await;
    elapse(30).await;
    expect_closed(TcpStream::connect(first).await.unwrap()).await;
    established.write_all(b"alive").await.unwrap();
    expect_bytes(&mut established, b"alive").await;
    drop(established);
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.rejected, 2);
    assert_eq!(snapshot.handshake_timeouts, 1);
}

#[tokio::test]
async fn absolute_form_http_preserves_the_head_and_reuses_the_admitted_stream() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let first = b"POST http://example.test/ HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
    client.write_all(first).await.unwrap();
    expect_bytes(&mut client, first).await;
    elapse(30).await;
    let second = b"GET http://example.test/next HTTP/1.1\r\n\r\n";
    client.write_all(second).await.unwrap();
    expect_bytes(&mut client, second).await;
    drop(client);
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!(snapshot.accepted, 1);
    assert_eq!(snapshot.handshake_timeouts, 0);
}

#[tokio::test]
async fn partial_http_and_socks_progress_never_restart_the_deadline() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), false).await;
    for (index, (first, next)) in [
        (b"CONNECT ".as_slice(), b"example.test:443 ".as_slice()),
        (&[5], &[2, 0]),
        (&[5, 1, 0], &[5, 1, 0, 3, 4, b't']),
    ]
    .into_iter()
    .enumerate()
    {
        let mut client = TcpStream::connect(address).await.unwrap();
        wait_active(&admission, 1).await;
        elapse(4).await;
        client.write_all(first).await.unwrap();
        if first == [5, 1, 0] {
            expect_bytes(&mut client, &[5, 0]).await;
        }
        elapse(4).await;
        client.write_all(next).await.unwrap();
        assert_eq!(admission.snapshot().active, 1);
        elapse(3).await;
        expect_closed(client).await;
        let snapshot = wait_active(&admission, 0).await;
        assert_eq!(snapshot.handshake_timeouts, index as u64 + 1);
        assert_eq!(snapshot.accepted, snapshot.handshake_timeouts);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn blocked_http_and_socks_replies_share_the_initial_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    for request in [CONNECT, &[5, 1, 0]] {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(1024).unwrap();
        let mut client = socket.connect(local).await.unwrap();
        let (mut server, source) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        // Keep the receive window closed before the server tries to reply.
        let fill = [0; 64 * 1024];
        assert!(
            timeout(Duration::from_millis(50), server.write_all(&fill))
                .await
                .is_err()
        );
        client.write_all(request).await.unwrap();
        server.readable().await.unwrap();

        let admission = Arc::new(TcpAdmission::new(1));
        let meta = ConnectionMeta {
            inbound: Arc::from("test"),
            inbound_port: local.port(),
            source,
            client_remote: Some(local),
            process: None,
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let connection = handle_connection(
            server,
            meta,
            MIXED,
            Arc::new(Unmanaged),
            None,
            InboundOptions::default(),
            Some((admission.clone(), deadline)),
        );
        tokio::pin!(connection);
        tokio::select! {
            biased;
            result = &mut connection => panic!("reply should be blocked: {result:?}"),
            _ = yield_now() => {}
        }
        elapse(2).await;
        timeout(WAIT, connection)
            .await
            .expect("expired handshake")
            .unwrap();
        assert_eq!(admission.snapshot().handshake_timeouts, 1);
    }
}

#[tokio::test]
async fn protocol_failure_releases_capacity_and_socks_connect_survives_idle() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), false).await;
    let mut invalid = TcpStream::connect(address).await.unwrap();
    invalid.write_all(&[5, 1, 2]).await.unwrap();
    expect_bytes(&mut invalid, &[5, 0xff]).await;
    expect_closed(invalid).await;
    wait_active(&admission, 0).await;

    let mut client = TcpStream::connect(address).await.unwrap();
    greet(&mut client).await;
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    expect_bytes(&mut client, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    elapse(30).await;
    client.write_all(b"echo").await.unwrap();
    expect_bytes(&mut client, b"echo").await;
    let snapshot = admission.snapshot();
    assert_eq!(snapshot.active, 1);
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.handshake_timeouts, 0);
}

#[tokio::test]
async fn udp_association_holds_capacity_until_control_close() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), true).await;
    let mut control = TcpStream::connect(address).await.unwrap();
    greet(&mut control).await;
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let [high, low] = address.port().to_be_bytes();
    expect_bytes(&mut control, &[5, 0, 0, 1, 127, 0, 0, 1, high, low]).await;
    elapse(30).await;
    expect_closed(TcpStream::connect(address).await.unwrap()).await;
    assert_eq!(admission.snapshot().active, 1);
    drop(control);
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!((snapshot.rejected, snapshot.handshake_timeouts), (1, 0));
    drop(tunnel(address).await);
    assert_eq!(wait_active(&admission, 0).await.accepted, 2);
}

#[tokio::test]
async fn cancelling_the_managed_listener_releases_handshakes_and_relays() {
    let admission = Arc::new(TcpAdmission::new(2));
    let (address, task) = listen(Arc::new(Echo(admission.clone())), false).await;
    let silent = TcpStream::connect(address).await.unwrap();
    let established = tunnel(address).await;
    wait_active(&admission, 2).await;
    task.abort();
    assert!(task.await.expect_err("aborted").is_cancelled());
    expect_closed(silent).await;
    expect_closed(established).await;
    assert_eq!(wait_active(&admission, 0).await.handshake_timeouts, 0);
}

#[tokio::test]
async fn default_handler_keeps_unbounded_peek_and_socks_but_times_out_http_heads() {
    assert!(Unmanaged.tcp_admission().is_none());
    let (address, _task) = listen(Arc::new(Unmanaged), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    elapse(15).await;
    greet(&mut client).await;
    elapse(15).await;
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    expect_bytes(&mut client, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;

    let mut http = TcpStream::connect(address).await.unwrap();
    http.write_all(b"GET ").await.unwrap();
    sleep(Duration::from_millis(10)).await;
    elapse(11).await;
    expect_bytes(&mut http, b"HTTP/1.1 400 Bad Request\r\n").await;
}
