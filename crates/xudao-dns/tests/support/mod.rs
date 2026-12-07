#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

pub fn query_bytes(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(domain).expect("domain name"),
        qtype,
    ));
    message.to_vec().expect("query encode")
}

pub fn response_bytes(request: &[u8], address: [u8; 4]) -> Vec<u8> {
    let request = Message::from_vec(request).expect("request parse");
    let query = request.queries[0].clone();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    response.add_answer(Record::from_rdata(
        query.name().clone(),
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    ));
    response.to_vec().expect("response encode")
}

/// Bind a mock UDP DNS upstream that answers `expected` queries with `address`.
pub async fn udp_upstream(
    address: [u8; 4],
    expected: usize,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("mock upstream bind");
    let socket_address = socket.local_addr().expect("mock upstream address");
    let task = tokio::spawn(async move {
        for _ in 0..expected {
            let mut buffer = [0u8; 1500];
            let (length, peer) = socket
                .recv_from(&mut buffer)
                .await
                .expect("mock upstream receive");
            let response = response_bytes(&buffer[..length], address);
            socket
                .send_to(&response, peer)
                .await
                .expect("mock upstream send");
        }
    });
    (socket_address, task)
}

/// Generate a self-signed certificate and matching client/server TLS configs.
/// DNS names or IP literals are turned into subject alternative names.
pub fn tls_pair(names: &[&str], alpn: &[u8]) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
    let mut params = rcgen::CertificateParams::new(names).expect("certificate params");
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let cert_der = cert.der().clone();
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());

    let mut server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], PrivateKeyDer::Pkcs8(key_der))
        .expect("server certificate");
    server.alpn_protocols = vec![alpn.to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("trust the test certificate");
    let client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server), Arc::new(client))
}

/// Read one HTTP/1.1 request (headers plus Content-Length body).
pub async fn read_http_request<S>(stream: &mut S) -> (String, Vec<u8>)
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .expect("read header byte");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(head.len() < 16 * 1024, "HTTP request headers too large");
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .expect("Content-Length");
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body).await.expect("read body");
    (head, body)
}

pub async fn accept_tls(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("TLS accept timeout")
        .expect("TLS accept");
    tokio_rustls::TlsAcceptor::from(config)
        .accept(stream)
        .await
        .expect("TLS handshake")
}
