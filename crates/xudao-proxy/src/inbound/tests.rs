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
const UDP_ASSOCIATE: &[u8] = &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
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

async fn bind_socks() -> (TcpListener, UdpSocket) {
    // The kernel can choose a TCP port that another test already uses for UDP.
    for _ in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        match UdpSocket::bind(listener.local_addr().unwrap()).await {
            Ok(socket) => return (listener, socket),
            Err(error) if error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => panic!("UDP bind failed with {error}"),
        }
    }
    panic!("could not bind a shared TCP and UDP port");
}

async fn listen(
    handler: Arc<dyn TrafficHandler>,
    udp: bool,
) -> (SocketAddr, JoinHandle<Result<()>>) {
    let (listener, udp) = if udp {
        let (listener, socket) = bind_socks().await;
        (listener, Some(socket))
    } else {
        (TcpListener::bind("127.0.0.1:0").await.unwrap(), None)
    };
    let address = listener.local_addr().unwrap();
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
async fn connect_handshake_leaves_a_coalesced_payload_for_the_tunnel() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    // The first tunnel bytes arrive in the same write as the request head.
    client
        .write_all(b"CONNECT example.test:443 HTTP/1.1\r\n\r\nearly")
        .await
        .unwrap();
    expect_bytes(&mut client, ESTABLISHED).await;
    expect_bytes(&mut client, b"early").await;
    drop(client);
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!(snapshot.accepted, 1);
    assert_eq!(snapshot.handshake_timeouts, 0);
}

#[tokio::test]
async fn malformed_connect_authority_gets_a_400_and_a_clean_close() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    // No port: the request line parses, but the CONNECT authority does not.
    client
        .write_all(b"CONNECT example.test HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .expect("close timeout")
        .expect("400 reply followed by a clean EOF");
    assert_eq!(
        response,
        b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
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

async fn associate(control: &mut TcpStream, address: SocketAddr) {
    control.write_all(UDP_ASSOCIATE).await.unwrap();
    let [high, low] = address.port().to_be_bytes();
    expect_bytes(control, &[5, 0, 0, 1, 127, 0, 0, 1, high, low]).await;
}

#[tokio::test]
async fn unmanaged_udp_associate_can_finish_after_the_managed_deadline() {
    let (address, _task) = listen(Arc::new(Unmanaged), true).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    greet(&mut client).await;
    elapse(15).await;
    associate(&mut client, address).await;
}

#[tokio::test]
async fn udp_registration_uses_the_remaining_handshake_budget_and_releases_capacity() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (listener, socket) = bind_socks().await;
    let address = listener.local_addr().unwrap();
    let (mut relay, handle) = Relay::new(socket).unwrap();
    let task = tokio::spawn(accept_loop(
        listener,
        Arc::from("test"),
        MIXED,
        Arc::new(Echo(admission.clone())),
        Some(handle),
        InboundOptions::default(),
    ));
    let mut client = TcpStream::connect(address).await.unwrap();
    greet(&mut client).await;
    elapse(8).await;
    client.write_all(UDP_ASSOCIATE).await.unwrap();
    let register = timeout(WAIT, relay.pending_registration()).await.unwrap();
    // Only two seconds remain, less than the relay's own five-second timeout.
    elapse(3).await;
    expect_closed(client).await;
    assert_eq!(wait_active(&admission, 0).await.handshake_timeouts, 1);
    assert!(!register(), "late registration survived the deadline");

    let relay = tokio::spawn(relay.run());
    let mut client = TcpStream::connect(address).await.unwrap();
    greet(&mut client).await;
    associate(&mut client, address).await;
    assert_eq!(admission.snapshot().active, 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    expect_closed(client).await;
    let snapshot = wait_active(&admission, 0).await;
    assert_eq!((snapshot.accepted, snapshot.handshake_timeouts), (2, 1));
    timeout(WAIT, relay)
        .await
        .expect("relay shutdown")
        .unwrap()
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn udp_ack_at_deadline_and_blocked_success_reply_both_unregister() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut relay, handle) = Relay::new(socket).unwrap();
    let source = handle.local_addr();
    let admission = Arc::new(TcpAdmission::new(1));
    for (index, ack_at_deadline) in [true, false].into_iter().enumerate() {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        advance(Duration::from_secs(9)).await;
        // Leave space for just the version byte of the success reply.
        let (mut control, mut client) = tokio::io::duplex(1);
        let handshake = async {
            handle
                .clone()
                .associate(&mut control, source.ip(), 0, None, false)
                .await
                .map(|registration| Request::UdpAssociate(registration, None))
        };
        let mut setup = Box::pin(complete_handshake(
            handshake,
            Some((admission.clone(), deadline)),
        ));
        let register = tokio::select! {
            _ = &mut setup => panic!("registered without an acknowledgement"),
            register = relay.pending_registration() => register,
        };
        if ack_at_deadline {
            // Make both branches ready before polling the handshake again.
            sleep_until(deadline).await;
        }
        assert!(register());
        assert!(matches!(setup.await, Ok(Request::Closed)));
        assert!(Instant::now() <= deadline + Duration::from_millis(1));
        assert_eq!(admission.snapshot().handshake_timeouts, index as u64 + 1);
        relay.assert_unregistered(source);
        drop(control);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, if ack_at_deadline { &[][..] } else { &[5][..] });
    }
}

#[tokio::test]
async fn udp_association_holds_capacity_until_control_close() {
    let admission = Arc::new(TcpAdmission::new(1));
    let (address, _task) = listen(Arc::new(Echo(admission.clone())), true).await;
    let mut control = TcpStream::connect(address).await.unwrap();
    greet(&mut control).await;
    associate(&mut control, address).await;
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
async fn policy_rejection_is_not_a_connection_error_but_task_failure_is() {
    assert!(!connection_failed(&Ok(Ok(()))));
    assert!(!connection_failed(&Ok(Err(ProxyError::Rejected))));
    assert!(connection_failed(&Ok(Err(ProxyError::Timeout(
        "relay".to_string()
    )))));
    assert!(is_rejection(&ProxyError::Rejected));
    assert!(!is_rejection(&ProxyError::Unsupported(
        "disabled".to_string()
    )));

    let task = tokio::spawn(std::future::pending::<()>());
    task.abort();
    let cancelled = task.await.expect_err("cancelled task");
    assert!(connection_failed(&Err(cancelled)));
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

struct Verifier;

impl InboundAuthenticator for Verifier {
    fn verify(&self, user: &[u8], password: &[u8]) -> bool {
        user == b"alice" && password == b"secret"
    }
}

fn authenticated() -> InboundAccess {
    InboundAccess::Authenticate(Arc::new(Verifier))
}

struct PolicyEcho(InboundAccess);

#[async_trait]
impl TrafficHandler for PolicyEcho {
    fn inbound_access(&self, _inbound: &str, _source: IpAddr) -> InboundAccess {
        self.0.clone()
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

struct PolicyRecorder {
    policy: InboundAccess,
    captured: mpsc::UnboundedSender<Vec<u8>>,
}

#[async_trait]
impl TrafficHandler for PolicyRecorder {
    fn inbound_access(&self, _inbound: &str, _source: IpAddr) -> InboundAccess {
        self.policy.clone()
    }

    async fn handle_tcp(
        &self,
        _target: Target,
        mut stream: BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> Result<()> {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        let _ = self.captured.send(bytes);
        Ok(())
    }
}

fn basic_header(user: &str, password: &str) -> String {
    use base64::Engine as _;
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn content_length_lines(head: &str) -> Vec<&str> {
    head.split("\r\n")
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        })
        .collect()
}

async fn read_response_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    timeout(WAIT, async {
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return Ok::<(), std::io::Error>(());
            }
        }
    })
    .await
    .expect("response timeout")
    .expect("read response");
    head
}

fn socks_connect(host: &str) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&[0, 80]);
    request
}

#[tokio::test]
async fn deny_closes_before_reading_client_bytes() {
    let (address, _task) = listen(Arc::new(PolicyEcho(InboundAccess::Deny)), false).await;
    let client = TcpStream::connect(address).await.unwrap();
    expect_closed(client).await;
}

#[tokio::test]
async fn socks5_requires_rfc1929_without_downgrade() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    expect_bytes(&mut client, &[5, 0xff]).await;
    drop(client);

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 2, 0, 2]).await.unwrap();
    expect_bytes(&mut client, &[5, 2]).await;
    client
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .await
        .unwrap();
    expect_bytes(&mut client, &[1, 0]).await;
    client
        .write_all(&socks_connect("example.test"))
        .await
        .unwrap();
    expect_bytes(&mut client, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    client.write_all(b"ping").await.unwrap();
    expect_bytes(&mut client, b"ping").await;
}

#[tokio::test]
async fn socks5_rejects_wrong_credentials() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 1, 2]).await.unwrap();
    expect_bytes(&mut client, &[5, 2]).await;
    client
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 5, b'w', b'r', b'o', b'n', b'g',
        ])
        .await
        .unwrap();
    expect_bytes(&mut client, &[1, 1]).await;
    expect_closed(client).await;
}

#[tokio::test]
async fn authenticated_udp_associate_needs_auth_and_a_bound_udp_listener() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 1, 2]).await.unwrap();
    expect_bytes(&mut client, &[5, 2]).await;
    client
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .await
        .unwrap();
    expect_bytes(&mut client, &[1, 0]).await;
    client.write_all(UDP_ASSOCIATE).await.unwrap();
    expect_bytes(&mut client, &[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    expect_closed(client).await;
}

#[tokio::test]
async fn http_connect_requires_basic_credentials() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(CONNECT).await.unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 407 "), "{head:?}");
    expect_closed(client).await;

    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT example.test:443 HTTP/1.1\r\n{}\r\n",
                basic_header("alice", "wrong")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 403 "), "{head:?}");
    drop(client);

    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT example.test:443 HTTP/1.1\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    expect_bytes(&mut client, ESTABLISHED).await;
    client.write_all(b"ping").await.unwrap();
    expect_bytes(&mut client, b"ping").await;
}

#[tokio::test]
async fn authenticated_absolute_form_is_sanitized_and_bounded() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: authenticated(),
            captured: sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n\
                 Connection: keep-alive, X-Hop\r\nX-Hop: secret-hop\r\n\
                 {}Content-Length: 3\r\n\r\nabc",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    // A pipelined request after the declared body must never be forwarded.
    client
        .write_all(b"GET /evil HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.starts_with("GET http://origin.test/path HTTP/1.1\r\n"),
        "{text:?}"
    );
    assert!(
        !text.to_ascii_lowercase().contains("proxy-authorization"),
        "{text:?}"
    );
    assert!(text.contains("Connection: close\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\nabc"), "{text:?}");
    assert!(!text.contains("evil"), "{text:?}");
    assert!(!text.contains("secret-hop"), "{text:?}");
    assert!(!text.contains("X-Hop"), "{text:?}");
    assert_eq!(content_length_lines(&text), ["Content-Length: 3"]);
}

#[tokio::test]
async fn skip_auth_absolute_form_still_strips_credentials() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: InboundAccess::Allow,
            captured: sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        !text.to_ascii_lowercase().contains("proxy-authorization"),
        "{text:?}"
    );
    assert!(text.ends_with("Connection: close\r\n\r\n"), "{text:?}");
}

#[tokio::test]
async fn exempt_absolute_form_sanitizes_one_request_without_credentials() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: InboundAccess::Exempt,
            captured: sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            b"GET http://origin.test/first HTTP/1.1\r\nHost: origin.test\r\n\r\n\
              GET http://origin.test/second HTTP/1.1\r\n\
              Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
        )
        .await
        .unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.starts_with("GET http://origin.test/first HTTP/1.1\r\n"),
        "{text:?}"
    );
    assert!(!text.contains("second"), "{text:?}");
    assert!(
        !text.to_ascii_lowercase().contains("proxy-authorization"),
        "{text:?}"
    );
    assert!(text.ends_with("Connection: close\r\n\r\n"), "{text:?}");
}

#[tokio::test]
async fn authenticated_absolute_form_rejects_transfer_encoding() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n{}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 400 "), "{head:?}");
}

#[tokio::test]
async fn unauthenticated_absolute_form_keeps_previous_passthrough() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: InboundAccess::Allow,
            captured: sender,
        }),
        false,
    )
    .await;
    let request = b"GET http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n\r\n";
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(request).await.unwrap();
    client.shutdown().await.unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    assert_eq!(bytes, request);
}

#[tokio::test]
async fn authenticated_absolute_form_rejects_malformed_request_line() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "GET  http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 400 "), "{head:?}");
}

#[tokio::test]
async fn authenticated_absolute_form_rejects_bad_credentials() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://origin.test/path HTTP/1.1\r\nHost: origin.test\r\n{}\r\n",
                basic_header("alice", "wrong")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 403 "), "{head:?}");
}

struct PeekRecorder {
    captured: mpsc::UnboundedSender<Vec<u8>>,
    peeked: mpsc::UnboundedSender<Vec<u8>>,
}

#[async_trait]
impl TrafficHandler for PeekRecorder {
    fn inbound_access(&self, _inbound: &str, _source: IpAddr) -> InboundAccess {
        authenticated()
    }

    async fn handle_tcp(
        &self,
        _target: Target,
        mut stream: BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> Result<()> {
        let mut buffer = vec![0u8; 16 * 1024];
        let length =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_peek(cx, &mut buffer))
                .await?;
        let _ = self.peeked.send(buffer[..length].to_vec());
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        let _ = self.captured.send(bytes);
        Ok(())
    }
}

#[tokio::test]
async fn authenticated_absolute_form_rejects_expect_before_body() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://origin.test/upload HTTP/1.1\r\nHost: origin.test\r\n\
                 Expect: 100-continue\r\nContent-Length: 5\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 417 "), "{head:?}");
    expect_closed(client).await;
}

#[tokio::test]
async fn authenticated_absolute_form_rejects_oversized_body_before_reading_it() {
    let (address, _task) = listen(Arc::new(PolicyEcho(authenticated())), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://origin.test/upload HTTP/1.1\r\nHost: origin.test\r\n\
                 Content-Length: {}\r\n{}\r\n",
                (1024 * 1024) + 1,
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_response_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 400 "), "{head:?}");
    expect_closed(client).await;
}

#[tokio::test]
async fn authenticated_absolute_form_streams_one_maximal_body() {
    const BODY: usize = 1024 * 1024;
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (peek_sender, mut peeked) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PeekRecorder {
            captured: sender,
            peeked: peek_sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let body = vec![b'x'; BODY];
    client
        .write_all(
            format!(
                "POST http://origin.test/upload HTTP/1.1\r\nHost: origin.test\r\n\
                 Content-Length: {BODY}\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.write_all(&body).await.unwrap();
    // A coalesced pipelined request after the declared body must not be read.
    client
        .write_all(b"GET /evil HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();

    let peek = timeout(WAIT, peeked.recv())
        .await
        .expect("peek timeout")
        .expect("peek");
    let peek = String::from_utf8_lossy(&peek);
    assert!(
        peek.starts_with("POST http://origin.test/upload HTTP/1.1\r\n"),
        "{peek:?}"
    );
    assert!(
        !peek.to_ascii_lowercase().contains("proxy-authorization"),
        "{peek:?}"
    );
    assert!(!peek.contains("evil"), "{peek:?}");
    assert!(peek.contains("Content-Length: 1048576\r\n"), "{peek:?}");

    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("head end");
    let (head, forwarded_body) = bytes.split_at(split + 4);
    let head = String::from_utf8_lossy(head);
    assert!(
        !head.to_ascii_lowercase().contains("proxy-authorization"),
        "{head:?}"
    );
    assert!(head.contains("Connection: close\r\n"), "{head:?}");
    assert_eq!(content_length_lines(&head), ["Content-Length: 1048576"]);
    assert_eq!(forwarded_body, body.as_slice());
    assert!(!bytes.windows(4).any(|window| window == b"evil"));
}

#[tokio::test]
async fn authenticated_absolute_form_sends_one_zero_length_header() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: authenticated(),
            captured: sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://origin.test/empty HTTP/1.1\r\nHost: origin.test\r\n\
                 Content-Length: 0\r\n{}\r\n",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(content_length_lines(&text), ["Content-Length: 0"]);
    assert!(text.ends_with("\r\n\r\n"), "{text:?}");
    assert!(
        !text.to_ascii_lowercase().contains("proxy-authorization"),
        "{text:?}"
    );
}

#[tokio::test]
async fn exempt_absolute_form_sends_one_normalized_length_header() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(
        Arc::new(PolicyRecorder {
            policy: InboundAccess::Exempt,
            captured: sender,
        }),
        false,
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            b"POST http://origin.test/exempt HTTP/1.1\r\nHost: origin.test\r\n\
              Content-Length: 4\r\n\r\ndata",
        )
        .await
        .unwrap();
    let bytes = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(content_length_lines(&text), ["Content-Length: 4"]);
    assert!(text.ends_with("\r\n\r\ndata"), "{text:?}");
}

struct EofRecorder {
    captured: mpsc::UnboundedSender<Option<std::io::ErrorKind>>,
}

#[async_trait]
impl TrafficHandler for EofRecorder {
    fn inbound_access(&self, _inbound: &str, _source: IpAddr) -> InboundAccess {
        authenticated()
    }

    async fn handle_tcp(
        &self,
        _target: Target,
        mut stream: BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> Result<()> {
        let mut bytes = Vec::new();
        let kind = stream
            .read_to_end(&mut bytes)
            .await
            .err()
            .map(|error| error.kind());
        let _ = self.captured.send(kind);
        Ok(())
    }
}

#[tokio::test]
async fn authenticated_absolute_form_truncated_body_is_unexpected_eof() {
    let (sender, mut captured) = mpsc::unbounded_channel();
    let (address, _task) = listen(Arc::new(EofRecorder { captured: sender }), false).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://origin.test/truncated HTTP/1.1\r\nHost: origin.test\r\n\
                 Content-Length: 10\r\n{}\r\nabc",
                basic_header("alice", "secret")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let kind = timeout(WAIT, captured.recv())
        .await
        .expect("capture timeout")
        .expect("capture");
    assert_eq!(kind, Some(std::io::ErrorKind::UnexpectedEof));
}
