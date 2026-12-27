mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;
use xudao_dns::{BoxedIo, DnsDatagramSession, DnsDialer, DnsError, Resolver, ResolverOptions};
use xudao_proxy::{
    ConnectionMeta, Dialer, Outbound, Protocols, ProxyError, Target, TargetHost, TrafficHandler,
    UdpFlow, UdpSession, serve, udp,
};

fn server(names: &[&str], alpn: &[u8]) -> (quinn::Endpoint, Arc<rustls::ClientConfig>) {
    let (tls, client_config) = support::tls_pair(names, alpn);
    let crypto = QuicServerConfig::try_from(tls).expect("QUIC server TLS");
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint =
        quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).expect("loopback QUIC server");
    (endpoint, client_config)
}

async fn accept(endpoint: &quinn::Endpoint) -> quinn::Connection {
    endpoint
        .accept()
        .await
        .expect("incoming connection")
        .await
        .expect("QUIC handshake")
}

async fn read_query(recv: &mut quinn::RecvStream) -> Vec<u8> {
    let frame = recv
        .read_to_end(u16::MAX as usize + 2)
        .await
        .expect("complete query stream");
    let body = &frame[2..];
    assert_eq!(
        u16::from_be_bytes([frame[0], frame[1]]) as usize,
        body.len()
    );
    assert_eq!(Message::from_vec(body).expect("DoQ query").metadata.id, 0);
    body.to_vec()
}

async fn write_response(send: &mut quinn::SendStream, query: &[u8], address: [u8; 4]) {
    let mut response =
        Message::from_vec(&support::response_bytes(query, address)).expect("response");
    response.queries = Message::from_vec(query).expect("query").queries;
    let response = response.to_vec().expect("response bytes");
    send.write_all(&(response.len() as u16).to_be_bytes())
        .await
        .expect("response length");
    send.write_all(&response).await.expect("response bytes");
}

async fn join(task: tokio::task::JoinHandle<()>) {
    timeout(Duration::from_secs(5), task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test]
async fn bootstraps_hostname_and_resolves_distinct_queries_over_doq() {
    let (endpoint, client_config) = server(&["doq.test"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let cases = [
        (&["first.test."][..], 0x1234, [192, 0, 2, 46]),
        (&["second.test."][..], 0x5678, [192, 0, 2, 47]),
        (
            &["first.test.", "second.test."][..],
            0x9abc,
            [192, 0, 2, 48],
        ),
    ];
    let server_task = tokio::spawn(async move {
        for (names, _, answer) in cases {
            let connection = accept(&endpoint).await;
            let (mut send, mut recv) = connection.accept_bi().await.expect("DoQ query stream");
            let request = read_query(&mut recv).await;
            let query = Message::from_vec(&request).expect("DoQ query");
            let question_names: Vec<_> = query
                .queries
                .iter()
                .map(|query| query.name().to_utf8())
                .collect();
            assert_eq!(question_names, names);
            write_response(&mut send, &request, answer).await;
            send.finish().expect("response FIN");
            assert!(
                matches!(connection.closed().await, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0u8.into())
            );
        }
    });

    let bootstrap = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bootstrap bind");
    let bootstrap_address = bootstrap.local_addr().expect("bootstrap address");
    let bootstrap_task = tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        let (length, peer) = bootstrap
            .recv_from(&mut buffer)
            .await
            .expect("bootstrap query");
        let query = Message::from_vec(&buffer[..length]).expect("bootstrap DNS message");
        assert_eq!(
            query.queries[0].name().to_utf8().trim_end_matches('.'),
            "doq.test"
        );
        assert_eq!(query.queries[0].query_type, RecordType::A);
        let response = support::response_bytes(&buffer[..length], [127, 0, 0, 1]);
        bootstrap
            .send_to(&response, peer)
            .await
            .expect("bootstrap answer");
    });

    let upstream = format!("quic://doq.test:{}", address.port());
    let mut options = ResolverOptions::new([upstream.clone()]);
    options.default_nameservers = vec![upstream, format!("udp://{bootstrap_address}")];
    options.tls_config = Some(client_config);
    let resolver = Resolver::new(options).expect("resolver");
    for (names, id, [a, b, c, d]) in cases {
        let request = support::query_bytes(names[0], RecordType::A, id);
        let mut request = Message::from_vec(&request).expect("query");
        for name in &names[1..] {
            request.add_query(Query::query(
                Name::from_ascii(name).expect("name"),
                RecordType::A,
            ));
        }
        let request = request.to_vec().expect("query bytes");
        let response = resolver.query(&request).await.expect("DoQ resolution");
        let reply = Message::from_vec(&response).expect("DoQ response");
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.answers[0].data, RData::A(A::new(a, b, c, d)));
    }

    join(bootstrap_task).await;
    join(server_task).await;
}

#[tokio::test]
async fn rejects_untrusted_certificates_wrong_names_and_wrong_alpn() {
    for (certificate, alpn, trust) in [
        ("127.0.0.1", b"doq", false),
        ("other.test", b"doq", true),
        ("127.0.0.1", b"dot", true),
    ] {
        let (endpoint, client_config) = server(&[certificate], alpn);
        let address = endpoint.local_addr().expect("QUIC address");
        let server_task = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("incoming connection");
            assert!(incoming.await.is_err(), "mismatched TLS policy must fail");
        });
        let mut options = ResolverOptions::new([format!("quic://{address}")]);
        options.tls_config = trust.then_some(client_config);
        let error = Resolver::new(options)
            .expect("resolver")
            .resolve("example.test.", RecordType::A)
            .await
            .expect_err("handshake must fail");
        assert!(
            matches!(error, DnsError::Upstream { context, temporary: false, .. } if context.contains("QUIC handshake"))
        );
        join(server_task).await;
    }
}

#[tokio::test]
async fn closes_with_protocol_error_for_a_nonzero_response_id() {
    let (endpoint, client_config) = server(&["127.0.0.1"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let server_task = tokio::spawn(async move {
        let connection = accept(&endpoint).await;
        let (mut send, mut recv) = connection.accept_bi().await.expect("DoQ query stream");
        let mut query = read_query(&mut recv).await;
        query[..2].copy_from_slice(&1u16.to_be_bytes());
        write_response(&mut send, &query, [192, 0, 2, 46]).await;
        send.finish().expect("response FIN");
        let error = connection.closed().await;
        assert!(
            matches!(&error, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 2u8.into()),
            "unexpected connection close: {error}"
        );
    });

    let mut options = ResolverOptions::new([format!("quic://{address}")]);
    options.tls_config = Some(client_config);
    let error = Resolver::new(options)
        .expect("resolver")
        .resolve("example.test.", RecordType::A)
        .await
        .expect_err("nonzero response ID");
    assert!(matches!(error, DnsError::Invalid(message) if message.contains("ID must be zero")));
    join(server_task).await;
}

#[tokio::test]
async fn times_out_if_the_peer_never_finishes_connecting() {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("silent UDP peer");
    let address = socket.local_addr().expect("peer address");
    let mut options = ResolverOptions::new([format!("quic://{address}")]);
    options.connect_timeout = Duration::from_millis(50);
    let error = Resolver::new(options)
        .expect("resolver")
        .resolve("example.test.", RecordType::A)
        .await
        .expect_err("QUIC connect timeout");
    assert!(
        matches!(error, DnsError::Unavailable(message) if message.contains("timeout connecting"))
    );
}

#[tokio::test]
async fn times_out_if_the_response_stream_has_no_fin() {
    let (endpoint, client_config) = server(&["127.0.0.1"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let server_task = tokio::spawn(async move {
        let connection = accept(&endpoint).await;
        let (mut send, mut recv) = connection.accept_bi().await.expect("DoQ query stream");
        let query = read_query(&mut recv).await;
        write_response(&mut send, &query, [192, 0, 2, 46]).await;
        connection.closed().await;
    });

    let mut options = ResolverOptions::new([format!("quic://{address}#DIRECT")]);
    options.tls_config = Some(client_config);
    options.read_timeout = Duration::from_millis(250);
    let error = Resolver::new(options)
        .expect("resolver")
        .resolve("example.test.", RecordType::A)
        .await
        .expect_err("response FIN timeout");
    assert!(
        matches!(error, DnsError::Unavailable(message) if message.contains("timeout reading DoQ response"))
    );
    join(server_task).await;
}

const PROXY_TARGET: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53));
const PROXY_NAME: &str = "socks-doq";

struct OutboundDialer(Outbound);

#[async_trait::async_trait]
impl DnsDialer for OutboundDialer {
    async fn dial(&self, _: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
        panic!("DoQ must use the UDP dialer");
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        assert_eq!(proxy, PROXY_NAME);
        let host = host.parse().expect("bootstrapped IP destination");
        let target = Target::new(TargetHost::Ip(host), port).expect("DoQ destination");
        let dialer = Dialer::new(None, None);
        let session = self
            .0
            .connect_udp(&target, &dialer)
            .await
            .map_err(|error| match error {
                ProxyError::Unsupported(message) => DnsError::Unsupported(message),
                error => DnsError::Resolve(error.to_string()),
            })?;
        Ok(Box::new(OutboundSession(session)))
    }
}

struct OutboundSession(Box<dyn UdpSession>);

#[async_trait::async_trait]
impl DnsDatagramSession for OutboundSession {
    async fn send(&mut self, message: &[u8]) -> Result<(), DnsError> {
        self.0
            .send(message)
            .await
            .map_err(|error| DnsError::Resolve(error.to_string()))
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        self.0
            .recv()
            .await
            .map_err(|error| DnsError::Resolve(error.to_string()))
    }
}

struct SocksRelay(SocketAddr);

#[async_trait::async_trait]
impl TrafficHandler for SocksRelay {
    async fn handle_tcp(
        &self,
        _: Target,
        _: xudao_proxy::BoxedPeekableStream,
        _: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        panic!("DoQ must use SOCKS5 UDP ASSOCIATE");
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> xudao_proxy::Result<()> {
        assert_eq!(flow.target.host, TargetHost::Ip(PROXY_TARGET));
        assert_eq!(flow.target.port, self.0.port());
        let upstream = Target::new(TargetHost::Ip(self.0.ip()), self.0.port())?;
        let dialer = Dialer::new(None, None);
        let session = Outbound::Direct.connect_udp(&upstream, &dialer).await?;
        udp::run(session, packets, replies, Duration::from_secs(5), None).await
    }
}

async fn bind_socks() -> (TcpListener, UdpSocket) {
    // The kernel can choose a TCP port that another test already uses for UDP.
    for _ in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("SOCKS5 bind");
        let address = listener.local_addr().expect("SOCKS5 address");
        match UdpSocket::bind(address).await {
            Ok(socket) => return (listener, socket),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("SOCKS5 UDP bind failed with {error}"),
        }
    }
    panic!("could not bind a shared SOCKS5 TCP and UDP port");
}

async fn socks_proxy(server: SocketAddr) -> (Arc<dyn DnsDialer>, tokio::task::JoinHandle<()>) {
    let (listener, udp) = bind_socks().await;
    let address = listener.local_addr().expect("SOCKS5 address");
    let task = tokio::spawn(async move {
        serve(
            listener,
            Some(udp),
            "doq-test".into(),
            Protocols {
                socks: true,
                http: false,
            },
            Arc::new(SocksRelay(server)),
        )
        .await
        .expect("SOCKS5 server");
    });
    let dialer = OutboundDialer(Outbound::Socks5 {
        server: address.ip().to_string(),
        port: address.port(),
        username: None,
        password: None,
    });
    (Arc::new(dialer), task)
}

#[tokio::test]
async fn proxied_doq_bootstraps_and_sends_quic_through_socks5() {
    let (endpoint, client_config) = server(&["doq.test"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let (dialer, proxy) = socks_proxy(address).await;
    let server_task = tokio::spawn(async move {
        for (index, name) in ["first.test.", "second.test."].into_iter().enumerate() {
            let connection = accept(&endpoint).await;
            let (mut send, mut recv) = connection.accept_bi().await.expect("DoQ query stream");
            let mut query = read_query(&mut recv).await;
            let parsed = Message::from_vec(&query).expect("DNS query");
            assert_eq!(parsed.queries[0].name().to_utf8(), name);
            let close_code = if index == 0 { 0u8 } else { 2u8 };
            if close_code == 2 {
                query[1] = 1;
            }
            write_response(&mut send, &query, [192, 0, 2, 46]).await;
            send.finish().expect("response FIN");
            let error = connection.closed().await;
            assert!(
                matches!(&error, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == close_code.into()),
                "unexpected close: {error}"
            );
        }
    });

    let (bootstrap, bootstrap_task) = support::udp_upstream([192, 0, 2, 53], 2).await;
    let upstream = format!("quic://doq.test:{}#{PROXY_NAME}", address.port());
    let mut options = ResolverOptions::new([upstream.clone()]);
    options.proxy_server_nameservers = vec![upstream.clone()];
    options.default_nameservers = vec![upstream, format!("udp://{bootstrap}")];
    options.dialer = Some(dialer);
    options.tls_config = Some(client_config);
    let resolver = Resolver::new(options).expect("resolver");

    let proxy_ips = resolver
        .resolve_proxy_server("proxy.test")
        .await
        .expect("proxy-server lookup skips proxied DoQ");
    assert_eq!(proxy_ips, [PROXY_TARGET]);

    let request = support::query_bytes("first.test.", RecordType::A, 0x1234);
    let response = resolver.query(&request).await.expect("proxied DoQ answer");
    let reply = Message::from_vec(&response).expect("DoQ reply");
    assert_eq!(reply.metadata.id, 0x1234);
    assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 46)));
    join(bootstrap_task).await;

    let error = resolver
        .resolve("second.test.", RecordType::A)
        .await
        .expect_err("nonzero DNS message ID");
    assert!(matches!(error, DnsError::Invalid(message) if message.contains("ID must be zero")));
    join(server_task).await;
    proxy.abort();
}

#[tokio::test]
async fn proxied_doq_requires_udp_support_and_only_tries_configured_fallback() {
    let (endpoint, client_config) = server(&["127.0.0.1"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let upstream = format!("quic://{address}#{PROXY_NAME}");
    let http: Arc<dyn DnsDialer> = Arc::new(OutboundDialer(Outbound::Http {
        server: "127.0.0.1".into(),
        port: 1,
        username: None,
        password: None,
    }));
    for dialer in [None, Some(Arc::clone(&http))] {
        let mut options = ResolverOptions::new([upstream.clone()]);
        options.tls_config = Some(Arc::clone(&client_config));
        options.dialer = dialer;
        let error = Resolver::new(options)
            .expect("resolver")
            .resolve("example.test.", RecordType::A)
            .await
            .expect_err("selected outbound cannot carry QUIC");
        assert_eq!(error.code(), "E_DNS_UNSUPPORTED");
    }

    let (fallback, fallback_task) = support::udp_upstream([192, 0, 2, 99], 1).await;
    let mut options = ResolverOptions::new([upstream]);
    options.fallback = vec![fallback.to_string()];
    options.dialer = Some(http);
    let addresses = Resolver::new(options)
        .expect("resolver")
        .resolve("example.test.", RecordType::A)
        .await
        .expect("explicit fallback");
    assert_eq!(addresses, [IpAddr::from([192, 0, 2, 99])]);
    join(fallback_task).await;
    assert!(
        timeout(Duration::from_millis(50), endpoint.accept())
            .await
            .is_err()
    );
}

#[derive(Clone, Default)]
struct StalledDialer {
    started: Arc<Notify>,
    dropped: Arc<Notify>,
    selected: Option<&'static str>,
    dials: Arc<Mutex<Vec<(String, IpAddr)>>>,
}

#[async_trait::async_trait]
impl DnsDialer for StalledDialer {
    async fn dial(&self, _: Option<&str>, _: &str, _: u16) -> Result<BoxedIo, DnsError> {
        panic!("DoQ must use the UDP dialer");
    }

    async fn dial_udp(
        &self,
        proxy: &str,
        host: &str,
        _: u16,
    ) -> Result<Box<dyn DnsDatagramSession>, DnsError> {
        self.dials
            .lock()
            .expect("dial log")
            .push((proxy.to_owned(), host.parse().expect("IP destination")));
        Ok(Box::new(StalledSession(self.clone())))
    }
}

struct StalledSession(StalledDialer);

#[async_trait::async_trait]
impl DnsDatagramSession for StalledSession {
    async fn send(&mut self, _: &[u8]) -> Result<(), DnsError> {
        self.0.started.notify_one();
        std::future::pending().await
    }

    async fn recv(&mut self) -> Result<Vec<u8>, DnsError> {
        std::future::pending().await
    }

    fn tcp_proxy(&self) -> Option<&str> {
        self.0.selected
    }
}

impl Drop for StalledSession {
    fn drop(&mut self) {
        self.0.dropped.notify_one();
    }
}

#[tokio::test]
async fn proxied_doq_drops_the_relay_on_handshake_timeout_and_cancellation() {
    let upstream = format!("quic://{PROXY_TARGET}#{PROXY_NAME}");
    for cancel in [false, true] {
        let mut options = ResolverOptions::new([upstream.clone()]);
        let dialer = StalledDialer::default();
        options.dialer = Some(Arc::new(dialer.clone()));
        options.connect_timeout = Duration::from_millis(if cancel { 5_000 } else { 100 });
        let resolver = Resolver::new(options).expect("resolver");
        let query =
            tokio::spawn(async move { resolver.resolve("example.test.", RecordType::A).await });
        timeout(Duration::from_secs(2), dialer.started.notified())
            .await
            .expect("relay sent a QUIC packet");
        if cancel {
            query.abort();
            assert!(query.await.expect_err("cancelled query").is_cancelled());
        } else {
            let error = timeout(Duration::from_secs(2), query)
                .await
                .expect("handshake deadline")
                .expect("query task")
                .expect_err("stalled proxy");
            assert!(
                matches!(error, DnsError::Unavailable(message) if message.contains("timeout connecting"))
            );
        }
        timeout(Duration::from_secs(2), dialer.dropped.notified())
            .await
            .expect("proxy session dropped");
    }
}

#[tokio::test]
async fn proxied_doq_retries_bootstrap_addresses_only_through_the_pinned_member() {
    let second_address = IpAddr::from([192, 0, 2, 54]);
    for selected in [Some("selected-member"), None] {
        let mut options = ResolverOptions::new([format!("quic://doq.test#{PROXY_NAME}")]);
        options.use_hosts = true;
        options.hosts = vec![("doq.test".into(), vec![PROXY_TARGET, second_address])];
        options.connect_timeout = Duration::from_millis(100);
        let dialer = StalledDialer {
            selected,
            ..StalledDialer::default()
        };
        options.dialer = Some(Arc::new(dialer.clone()));
        let error = Resolver::new(options)
            .expect("resolver")
            .resolve("example.test.", RecordType::A)
            .await
            .expect_err("stalled peer");
        assert!(
            matches!(error, DnsError::Unavailable(message) if message.contains("timeout connecting"))
        );
        let mut expected = vec![(PROXY_NAME.to_owned(), PROXY_TARGET)];
        if let Some(selected) = selected {
            expected.push((selected.to_owned(), second_address));
        }
        assert_eq!(*dialer.dials.lock().expect("dial log"), expected);
    }
}

#[tokio::test]
async fn proxied_doq_times_out_an_unfinished_stream() {
    let (endpoint, client_config) = server(&["192.0.2.53"], b"doq");
    let address = endpoint.local_addr().expect("QUIC address");
    let (dialer, proxy) = socks_proxy(address).await;
    let server_task = tokio::spawn(async move {
        let connection = accept(&endpoint).await;
        let (mut send, mut recv) = connection.accept_bi().await.expect("DoQ query stream");
        let query = read_query(&mut recv).await;
        write_response(&mut send, &query, [192, 0, 2, 46]).await;
        connection.closed().await;
    });
    let mut options = ResolverOptions::new([format!(
        "quic://{PROXY_TARGET}:{}#{PROXY_NAME}",
        address.port()
    )]);
    options.dialer = Some(dialer);
    options.tls_config = Some(client_config);
    options.read_timeout = Duration::from_millis(250);
    let error = Resolver::new(options)
        .expect("resolver")
        .resolve("example.test.", RecordType::A)
        .await
        .expect_err("response FIN timeout");
    assert!(
        matches!(error, DnsError::Unavailable(message) if message.contains("timeout reading DoQ response"))
    );
    join(server_task).await;
    proxy.abort();
}
