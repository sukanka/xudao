#![cfg(target_os = "linux")]

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use xudao_config::parse_mihomo;
use xudao_core::tracker::UdpQualitySnapshot;
use xudao_core::{Engine, RunningServer};
use xudao_proxy::sniff::parse_quic_initial;
use xudao_proxy::{ConnectionMeta, InboundType, Target, TrafficHandler, UdpFlow};

const INITIAL: &[u8] = include_bytes!("../../../tests/fixtures/quic/rfc9001-client-initial.bin");
const HTTP_DELAYS: [(&str, u32); 3] = [("silent", 5), ("refusing", 50), ("working", 100)];
const TCP: u8 = 1;
const MUX: u8 = 3;
const NEW: u8 = 1;
const KEEP: u8 = 2;

async fn accept_vless(listener: &TcpListener, command: u8) -> TcpStream {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut header = [0; 19];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(header[..18], [0; 18]); // Version, nil UUID and empty addons.
    assert_eq!(header[18], command);
    peer
}

async fn accept_http(listener: &TcpListener) -> TcpStream {
    let mut peer = accept_vless(listener, TCP).await;
    let mut target = [0; 7];
    peer.read_exact(&mut target).await.unwrap();
    assert_eq!(target, [1, 187, 1, 127, 0, 0, 1]);
    peer.write_all(b"\0\0").await.unwrap();
    peer
}

async fn answer_http(listener: &TcpListener) {
    respond_http(accept_http(listener).await).await;
}

async fn accept_socks(listener: &TcpListener, command: u8) -> TcpStream {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    peer.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    peer.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..4], [5, command, 0, 1]);
    peer
}

async fn respond_http(mut peer: TcpStream) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 4096);
        request.push(peer.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET "));
    peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}

async fn check_http_route(server: &RunningServer, silent: &TcpListener) {
    let engine = server.engine();
    for (name, delay) in HTTP_DELAYS {
        let health = engine.health_entry(name).unwrap();
        assert!(health.alive);
        assert_eq!(health.delay, Some(delay));
        assert_eq!(health.history.len(), 2, "unexpected HTTP sample for {name}");
    }

    check_tcp_route(server, "silent", silent).await;
}

async fn check_tcp_route(server: &RunningServer, member: &str, listener: &TcpListener) {
    let engine = server.engine();
    assert_eq!(engine.health().selected("auto").as_deref(), Some(member));
    assert_eq!(engine.group_now("auto").as_deref(), Some(member));
    let mut client = TcpStream::connect(server.addresses()[0].1).await.unwrap();
    client
        .write_all(b"GET http://127.0.0.1:443/ HTTP/1.1\r\nHost: 127.0.0.1:443\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let peer = accept_http(listener).await;
    let tracked = engine.tracker().snapshot().connections;
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].network.as_str(), "tcp");
    assert_eq!(tracked[0].chains().collect::<Vec<_>>(), [member, "auto"]);
    respond_http(peer).await;
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 204"));
}

async fn read_initial(peer: &mut TcpStream, status: u8, expected: &[u8]) {
    let mut meta = [0; 14];
    peer.read_exact(&mut meta).await.unwrap();
    // Session zero, DATA, UDP, port 443, IPv4 loopback.
    assert_eq!(meta, [0, 12, 0, 0, status, 1, 2, 1, 187, 1, 127, 0, 0, 1]);
    assert_eq!(usize::from(peer.read_u16().await.unwrap()), INITIAL.len());
    let mut payload = [0; INITIAL.len()];
    peer.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, expected);
}

async fn start(
    silent: &TcpListener,
    refusing: &TcpListener,
    working: &TcpListener,
) -> RunningServer {
    let uuid = "00000000-0000-0000-0000-000000000000";
    let mut config = parse_mihomo(&format!(
        r#"
port: 7890
proxies:
  - {{name: silent, type: vless, server: 127.0.0.1, port: {}, uuid: {uuid}, udp: true}}
  - {{name: refusing, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: working, type: vless, server: 127.0.0.1, port: {}, uuid: {uuid}, udp: true}}
proxy-groups:
  - {{name: outer, type: select, proxies: [auto, DIRECT]}}
  - {{name: auto, type: url-test, proxies: [silent, refusing, working], url: http://127.0.0.1:443/, lazy: false}}
sniffer:
  enable: true
  parse-pure-ip: true
  sniff:
    QUIC: {{ports: [443]}}
rules: ['DOMAIN,example.com,outer', 'NETWORK,TCP,auto', 'MATCH,REJECT']
"#,
        silent.local_addr().unwrap().port(),
        refusing.local_addr().unwrap().port(),
        working.local_addr().unwrap().port()
    ))
    .unwrap()
    .config;
    config.inbounds[0].listen.set_port(0);
    let server = Arc::new(Engine::new(config).unwrap())
        .start()
        .await
        .unwrap();
    let engine = server.engine();
    tokio::join!(answer_http(silent), answer_http(working), async {
        let mut peer = accept_socks(refusing, 1).await;
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
        respond_http(peer).await;
    });
    while engine.health().selected("auto").is_none() {
        tokio::task::yield_now().await;
    }
    // Require real probe successes, then remove loopback timing jitter from the ranking.
    for (name, delay) in HTTP_DELAYS {
        assert!(engine.delay(name).is_some(), "failed HTTP probe for {name}");
        engine.health().record(name, Some(delay));
    }
    engine.health().set_selected("auto", "silent");
    server
}

fn tun_flow(port: u16) -> UdpFlow {
    let source = ([127, 0, 0, 1], port).into();
    UdpFlow {
        client: source,
        target: Target::parse_authority("127.0.0.1:443").unwrap(),
        meta: ConnectionMeta {
            inbound: Arc::from("tun"),
            inbound_port: 7893,
            source,
            client_remote: None,
            process: None,
        },
    }
}

fn check_udp_route(engine: &Engine, flow: &UdpFlow, member: &str) {
    let tracked = engine.tracker().snapshot().connections;
    assert_eq!(tracked.len(), 1);
    let route = &tracked[0];
    assert_eq!(route.network.as_str(), "udp");
    assert_eq!(route.inbound_type, InboundType::Tun);
    assert_eq!(route.inbound, flow.meta.inbound.as_ref());
    assert_eq!(route.inbound_port, flow.meta.inbound_port);
    assert_eq!(route.source, flow.client);
    assert_eq!(route.destination, flow.target.authority());
    assert_eq!(route.destination_ip, flow.target.ip());
    assert_eq!(route.destination_port, flow.target.port);
    assert_eq!(route.host.as_deref(), Some("example.com"));
    assert_eq!(route.rule.as_deref(), Some("Domain,example.com"));
    assert_eq!(
        route.chains().collect::<Vec<_>>(),
        [member, "auto", "outer"]
    );
}

// VLESS response followed by an addressless XUDP KEEP for session zero.
async fn reply_ok(peer: &mut TcpStream) {
    peer.write_all(b"\0\0\0\x04\0\0\x02\x01\0\x02ok")
        .await
        .unwrap();
}

#[tokio::test]
async fn warm_url_test_keeps_udp_443_on_the_current_tcp_member_after_a_peer_reply() {
    time::timeout(Duration::from_secs(5), async {
        let previous = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refusing = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let current = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = start(&previous, &refusing, &current).await;
        let engine = server.engine();
        let roundtrip = async |port, member: &str| {
            let flow = tun_flow(port);
            let (packets, input) = mpsc::channel(1);
            let (output, mut replies) = mpsc::channel(1);
            let relay =
                engine.handle_udp_with_inbound_type(flow.clone(), input, output, InboundType::Tun);
            let (result, _peer) = tokio::join!(relay, async {
                packets.send(INITIAL.to_vec()).await.unwrap();
                let (dialed, mut peer) = tokio::select! {
                    peer = accept_vless(&previous, MUX) => ("silent", peer),
                    peer = accept_vless(&current, MUX) => ("working", peer),
                    _ = refusing.accept() => panic!("UDP/443 dialed the SOCKS peer"),
                };
                assert_eq!(dialed, member, "UDP/443 dial");
                read_initial(&mut peer, NEW, INITIAL).await;
                reply_ok(&mut peer).await;
                assert_eq!(replies.recv().await.unwrap(), b"ok");
                check_udp_route(&engine, &flow, member);
                drop(packets);
                peer // Keep the socket open until the relay sees the channel close.
            });
            result.unwrap();
        };

        roundtrip(45678, "silent").await;
        // Change the HTTP winner while the previous member's UDP reply is still fresh.
        engine.health().record("working", Some(1));
        engine.health().set_selected("auto", "working");
        check_tcp_route(&server, "working", &current).await;
        roundtrip(45679, "working").await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("working"));
        server.shutdown();
    })
    .await
    .expect("warm URL-test regression timed out");
}

// Skip only quiet intervals. Socket reads, including EOF, run with the clock ticking.
async fn skip_to(when: Instant) {
    time::pause();
    time::sleep_until(when).await;
    time::resume();
}

#[tokio::test]
async fn silent_vless_retry_preserves_the_sniffed_route_on_the_same_udp_flow() {
    time::timeout(Duration::from_secs(10), async {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refusing = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = start(&silent, &refusing, &working).await;
        check_http_route(&server, &silent).await;
        let engine = server.engine();

        let flow = tun_flow(45678);
        let (packets, input) = mpsc::channel(1);
        let (output, mut replies) = mpsc::channel(1);
        let handler = Arc::clone(&engine);
        let original = flow.clone();
        let mut relay = tokio::spawn(async move {
            handler
                .handle_udp_with_inbound_type(original, input, output, InboundType::Tun)
                .await
        });

        let (uploaded, downloaded) = engine.tracker().totals();
        let started = Instant::now();
        packets.send(INITIAL.to_vec()).await.unwrap();
        let mut peer = accept_vless(&silent, MUX).await;
        read_initial(&mut peer, NEW, INITIAL).await;
        let first = Instant::now();
        skip_to(first + Duration::from_millis(750)).await;
        packets.send(INITIAL.to_vec()).await.unwrap();
        read_initial(&mut peer, KEEP, INITIAL).await;
        check_udp_route(&engine, &flow, "silent");
        assert_eq!(
            engine.tracker().totals(),
            (uploaded + 2 * INITIAL.len() as u64, downloaded)
        );

        // Keep the version and both connection IDs. Without the original SNI this
        // distinct retry would fall through to MATCH,REJECT on a fresh rule lookup.
        let mut retry = INITIAL.to_vec();
        retry[INITIAL.len() / 2] ^= 1;
        assert!(parse_quic_initial(&retry).is_none());

        skip_to(first + Duration::from_millis(1900)).await;
        let mut extra = [0];
        let eof = time::timeout_at(first + Duration::from_millis(2250), peer.read(&mut extra))
            .await
            .expect("silent XUDP session outlived the first Initial deadline")
            .unwrap();
        assert_eq!(eof, 0, "unexpected extra datagram on the silent session");
        assert!(started.elapsed() >= Duration::from_secs(2));
        tokio::select! {
            biased;
            _ = refusing.accept() => panic!("dialed the backup before a client retry"),
            _ = working.accept() => panic!("skipped the backup before a client retry"),
            result = &mut relay => {
                panic!("closing the silent session ended the UDP handler: {result:?}")
            }
            _ = time::sleep(Duration::from_millis(25)) => {}
        }

        packets
            .send(retry.clone())
            .await
            .expect("original UDP input closed");
        let mut peer = accept_socks(&refusing, 3).await;
        check_udp_route(&engine, &flow, "refusing");
        peer.write_all(&[5, 7, 0, 1]).await.unwrap(); // UDP ASSOCIATE unsupported.
        assert_eq!(peer.read(&mut extra).await.unwrap(), 0);
        tokio::select! {
            biased;
            result = &mut relay => panic!("UDP refusal ended the handler: {result:?}"),
            _ = working.accept() => panic!("replayed the failed setup datagram"),
            _ = refusing.accept() => panic!("redialed without new traffic"),
            _ = time::sleep(Duration::from_millis(25)) => {}
        }
        check_udp_route(&engine, &flow, "refusing");
        assert_eq!(
            engine.tracker().totals(),
            (uploaded + 2 * INITIAL.len() as u64, downloaded)
        );
        engine.select_group("outer", "DIRECT").unwrap();
        retry[INITIAL.len() / 2] ^= 2;
        assert!(parse_quic_initial(&retry).is_none());
        packets.send(retry.clone()).await.unwrap();
        let mut peer = tokio::select! {
            peer = accept_vless(&working, MUX) => peer,
            _ = refusing.accept() => panic!("retry returned to the refusing peer"),
            _ = silent.accept() => panic!("retry returned to the stalled peer"),
            result = &mut relay => panic!("handler lost the sniffed route on retry: {result:?}"),
        };
        read_initial(&mut peer, NEW, &retry).await;
        reply_ok(&mut peer).await;
        assert_eq!(replies.recv().await.unwrap(), b"ok");
        check_udp_route(&engine, &flow, "working");
        assert_eq!(
            engine.tracker().totals(),
            (uploaded + 3 * INITIAL.len() as u64, downloaded + 2)
        );
        drop(packets);
        relay.await.unwrap().unwrap();
        assert_eq!(peer.read(&mut extra).await.unwrap(), 0, "replayed datagram");
        assert!(replies.recv().await.is_none());
        assert!(engine.tracker().snapshot().connections.is_empty());

        check_http_route(&server, &silent).await;
        server.shutdown();
    })
    .await
    .expect("VLESS UDP regression timed out");
}

struct SocksQuicFlow {
    control: TcpStream,
    socket: UdpSocket,
    response: [u8; 12],
    packets: mpsc::Sender<Vec<u8>>,
    replies: mpsc::Receiver<Vec<u8>>,
    task: JoinHandle<xudao_proxy::Result<()>>,
}

impl SocksQuicFlow {
    async fn reply(&mut self) {
        self.socket.send(&self.response).await.unwrap();
        assert_eq!(self.replies.recv().await.unwrap(), b"ok");
    }

    async fn send(&self, seq: u8) {
        let payload = [0x40, seq];
        self.packets.send(payload.to_vec()).await.unwrap();
        let mut buf = [0; 1500];
        let n = self.socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..10], &self.response[..10]);
        assert_eq!(&buf[10..n], payload, "replayed or reordered datagram");
    }

    async fn stall(flows: &mut [&mut Self]) {
        // Confirm sends at 0, 600 and 1200 ms, then cross the four-second deadline.
        for (seq, wait_ms) in [(1, 600), (2, 600), (3, 3000)] {
            for flow in flows.iter() {
                flow.send(seq).await;
            }
            skip_to(Instant::now() + Duration::from_millis(wait_ms)).await;
        }
        // A fresh datagram and a late reply still use each original association.
        for flow in flows {
            flow.send(4).await;
            flow.reply().await;
        }
    }

    async fn close(mut self) {
        drop(self.packets);
        self.task.await.unwrap().unwrap();
        assert_eq!(self.control.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            self.socket.try_recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn post_reply_quic_stalls_redirect_only_new_url_test_flows() {
    time::timeout(Duration::from_secs(15), async {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = parse_mihomo(&format!(
            r#"
mixed-port: 7890
proxies:
  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}
proxy-groups:
  - {{name: auto, type: url-test, proxies: [a, b]}}
rules: ['MATCH,auto']
"#,
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        ))
        .unwrap()
        .config;
        let engine = Arc::new(Engine::new(config).unwrap());
        engine.health().record("a", Some(5));
        engine.health().record("b", Some(50));
        engine.health().set_selected("auto", "a");
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));

        let accept = async |command, port: u16| {
            let (member, mut peer) = tokio::select! {
                peer = accept_socks(&a, command) => ("a", peer),
                peer = accept_socks(&b, command) => ("b", peer),
            };
            let [hi, lo] = port.to_be_bytes();
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                .await
                .unwrap();
            (member, peer)
        };
        let open = async |host: u8| {
            let mut flow = tun_flow(45000 + u16::from(host));
            flow.target = Target::parse_authority(&format!("127.0.0.{host}:443")).unwrap();
            let (packets, input) = mpsc::channel(1);
            let (output, replies) = mpsc::channel(1);
            let handler = Arc::clone(&engine);
            let task = tokio::spawn(async move { handler.handle_udp(flow, input, output).await });
            packets.send(INITIAL.to_vec()).await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (member, control) = accept(3, socket.local_addr().unwrap().port()).await;
            let mut buf = [0; 1500];
            let (n, source) = socket.recv_from(&mut buf).await.unwrap();
            let response = [0, 0, 0, 1, 127, 0, 0, host, 1, 187, b'o', b'k'];
            assert_eq!(&buf[..10], &response[..10]);
            assert_eq!(&buf[10..n], INITIAL);
            socket.connect(source).await.unwrap();
            let flow = SocksQuicFlow {
                control,
                socket,
                response,
                packets,
                replies,
                task,
            };
            (member, flow)
        };

        let new_flows = async |host| {
            let (udp_member, mut fresh) = open(host).await;
            fresh.reply().await;
            fresh.close().await;

            let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(inbound.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, source) = inbound.accept().await.unwrap();
            let target = Target::parse_authority("127.0.0.5:80").unwrap();
            let tcp = engine.handle_tcp(target, Box::new(stream), tun_flow(source.port()).meta);
            let (result, tcp_member) = tokio::join!(tcp, async {
                client
                    .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.5\r\n\r\n")
                    .await
                    .unwrap();
                client.shutdown().await.unwrap();
                let (member, peer) = accept(1, 1).await;
                respond_http(peer).await;
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 204"));
                member
            });
            result.unwrap();
            (udp_member, tcp_member)
        };

        let (one, mut first) = open(1).await;
        let (two, mut second) = open(2).await;
        assert_eq!((one, two), ("a", "a"));
        first.reply().await;
        SocksQuicFlow::stall(&mut [&mut first]).await;
        // A concurrent session's first reply must not erase the cooldown.
        second.reply().await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        let quality = engine.tracker().udp_quality_snapshot();
        let after_one = new_flows(3).await;

        // Only the second session can contribute a new stall.
        SocksQuicFlow::stall(&mut [&mut first, &mut second]).await;
        let after_two = new_flows(4).await;
        first.close().await;
        second.close().await;
        assert_eq!(
            after_one,
            ("b", "a"),
            "new (UDP, TCP) after one stall, {quality:?}"
        );
        assert_eq!((quality.first_replies, quality.quic_stalls), (2, 1));
        assert_eq!(after_two, ("b", "b"), "new (UDP, TCP) after two stalls");
        assert_eq!(
            engine.tracker().udp_quality_snapshot(),
            UdpQualitySnapshot {
                first_replies: 4,
                setup_failures: 0,
                unanswered_initials: 0,
                quic_stalls: 2,
                relay_failures: 0,
            }
        );
        assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
        for (member, delay) in [("a", 5), ("b", 50)] {
            let health = engine.health_entry(member).unwrap();
            assert!(health.alive);
            assert_eq!(health.delay, Some(delay));
            assert_eq!(health.history.len(), 1);
        }
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
    })
    .await
    .expect("post-reply QUIC routing regression timed out");
}
