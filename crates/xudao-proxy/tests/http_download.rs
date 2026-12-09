use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use url::Url;
use xudao_proxy::http_download::{DownloadError, get};
use xudao_proxy::{Dialer, Outbound};

async fn request_head(stream: &mut TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096, "request header size");
        bytes.push(stream.read_u8().await.expect("read request byte"));
    }
}

async fn serve_once(response: Vec<u8>) -> (Url, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let url = Url::parse(&format!(
        "http://{}/",
        listener.local_addr().expect("address")
    ))
    .expect("origin URL");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept origin");
        request_head(&mut stream).await;
        stream.write_all(&response).await.expect("write response");
    });
    (url, task)
}

#[tokio::test]
async fn bounds_length_delimited_and_chunked_bodies_and_rejects_truncation() {
    for (response, code) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
            "fetch-too-large",
        ),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n5\r\n56789\r\n0\r\n\r\n",
            "fetch-too-large",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n1234",
            "fetch-http",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n1234",
            "fetch-encoding",
        ),
    ] {
        let (url, peer) = serve_once(response.as_bytes().to_vec()).await;
        let error = get(
            &Outbound::Direct,
            &Dialer::default(),
            url,
            &HeaderMap::new(),
            8,
        )
        .await
        .expect_err("response rejected");
        assert_eq!(error.code(), code);
        peer.await.expect("origin task");
    }
}

#[tokio::test]
async fn rejects_cross_origin_redirect_before_sending_headers() {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect target");
    let target_address = target.local_addr().expect("target address");
    let redirect = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_address}/secret-query\r\nContent-Length: 0\r\n\r\n"
    );
    let (url, peer) = serve_once(redirect.into_bytes()).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        "Bearer secret-token".parse().expect("header value"),
    );
    let error = get(&Outbound::Direct, &Dialer::default(), url, &headers, 8)
        .await
        .expect_err("redirect rejected");
    assert!(matches!(error, DownloadError::Redirect));
    assert!(!error.to_string().contains("secret"));
    assert!(
        tokio::time::timeout(Duration::from_millis(25), target.accept())
            .await
            .is_err()
    );
    peer.await.expect("origin task");
}

#[tokio::test(start_paused = true)]
async fn deadline_bounds_body_read_after_successful_headers() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow origin");
    let url = Url::parse(&format!(
        "http://{}/",
        listener.local_addr().expect("address")
    ))
    .expect("origin URL");
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept origin");
        request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n1234")
            .await
            .expect("write partial body");
        let mut byte = [0];
        assert_eq!(
            stream.read(&mut byte).await.expect("client disconnected"),
            0
        );
    });
    let error = get(
        &Outbound::Direct,
        &Dialer::default(),
        url,
        &HeaderMap::new(),
        8,
    )
    .await
    .expect_err("body deadline expired");
    assert!(matches!(error, DownloadError::Timeout));
    peer.await.expect("origin task");
}

#[tokio::test]
#[allow(deprecated)]
async fn https_rejects_untrusted_origin_certificates() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TLS origin");
    let url = Url::parse(&format!(
        "https://{}/",
        listener.local_addr().expect("address")
    ))
    .expect("HTTPS URL");
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("test cert");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .expect("configure TLS peer");
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept origin");
        let result = TlsAcceptor::from(Arc::new(tls)).accept(stream).await;
        assert!(
            result.is_err(),
            "client must reject the self-signed certificate"
        );
    });
    let error = get(
        &Outbound::Direct,
        &Dialer::default(),
        url,
        &HeaderMap::new(),
        8,
    )
    .await
    .expect_err("TLS rejected");
    assert!(matches!(error, DownloadError::Tls));
    peer.await.expect("TLS origin task");
}
