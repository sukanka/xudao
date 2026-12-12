//! Private HTTP/3 origin for tests/netns/http3.py. Only the public certificate
//! leaves the peer. Each response identifies the request and the observed client.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use tokio::time::timeout;

const NAME: &str = "origin.test";
type TestResult = Result<(), Box<dyn Error>>;

async fn serve(endpoint: &quinn::Endpoint) -> TestResult {
    let connection = endpoint.accept().await.ok_or("origin closed")?.await?;
    let handshake = connection
        .handshake_data()
        .ok_or("missing handshake data")?
        .downcast::<HandshakeData>()
        .map_err(|_| "unexpected handshake data")?;
    assert_eq!(handshake.server_name.as_deref(), Some(NAME));
    assert_eq!(handshake.protocol.as_deref(), Some(b"h3".as_slice()));

    let mut h3 = h3::server::builder()
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let (request, mut stream) = h3
        .accept()
        .await?
        .ok_or("missing HTTP/3 request")?
        .resolve_request()
        .await?;
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().host(), Some(NAME));
    let path = request.uri().path();
    let source = connection.remote_address().ip();
    println!("GET {path} from {source}");
    let body = format!("{path} {source}\n").repeat(512);
    stream
        .send_response(http::Response::builder().status(200).body(())?)
        .await?;
    stream.send_data(Bytes::from(body)).await?;
    stream.finish().await?;
    // Dropping the HTTP/3 driver early can close QUIC before the body arrives.
    connection.closed().await;
    Ok(())
}

#[tokio::test]
#[ignore = "launched inside the peer network namespace by tests/netns/http3.py"]
async fn http3_origin() -> TestResult {
    let Ok(namespace) = env::var("XUDAO_H3_NETNS") else {
        eprintln!("run tests/netns/http3.py to start the private HTTP/3 origin");
        return Ok(());
    };
    assert_eq!(
        fs::metadata("/proc/self/ns/net")?.ino(),
        namespace.parse::<u64>()?
    );
    let host: IpAddr = env::var("XUDAO_H3_HOST")?.parse()?;
    let requests: usize = env::var("XUDAO_H3_REQUESTS")?.parse()?;
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_string()])?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            cert.key_pair.serialize_der().try_into()?,
        )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = quinn::Endpoint::server(config, SocketAddr::new(host, 443))?;
    fs::write("origin.pem", cert.cert.pem())?;
    println!("HTTP/3 origin ready");
    for _ in 0..requests {
        timeout(Duration::from_secs(15), serve(&endpoint)).await??;
    }
    Ok(())
}
