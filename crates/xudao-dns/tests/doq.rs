mod support;

use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use xudao_dns::{DnsError, Resolver, ResolverOptions};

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
        assert!(matches!(error, DnsError::Resolve(message) if message.contains("QUIC handshake")));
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
    assert!(matches!(error, DnsError::Resolve(message) if message.contains("timeout connecting")));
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
        matches!(error, DnsError::Resolve(message) if message.contains("timeout reading DoQ response"))
    );
    join(server_task).await;
}
