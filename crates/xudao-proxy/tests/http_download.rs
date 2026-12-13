use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use url::Url;
use xudao_proxy::http_download::{DownloadError, get, get_geo, get_geo_via};
use xudao_proxy::{Dialer, Outbound, StreamTransport};

async fn request_head(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096, "request header size");
        bytes.push(stream.read_u8().await.expect("read request byte"));
    }
    String::from_utf8(bytes).expect("ASCII request")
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
        ("", "fetch-http"),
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

#[tokio::test]
async fn geo_cross_origin_redirect_keeps_the_selected_proxy_and_byte_limit() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let outbound = Outbound::Http {
        server: "127.0.0.1".into(),
        port: proxy.local_addr().expect("proxy address").port(),
        username: None,
        password: None,
    };
    let url = Url::parse("http://origin.invalid/geo").expect("geo URL");
    for limit in [4, 3] {
        let serve = async {
            for (host, path, response) in [
                (
                    "origin.invalid",
                    "/geo",
                    "HTTP/1.1 302 Found\r\nLocation: http://cdn.invalid/asset.dat?x=1\r\nContent-Length: 0\r\n\r\n",
                ),
                (
                    "cdn.invalid",
                    "/asset.dat?x=1",
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
                ),
            ] {
                let (mut stream, _) = proxy.accept().await.expect("accept proxy tunnel");
                let connect = request_head(&mut stream).await;
                assert!(connect.starts_with(&format!("CONNECT {host}:80 HTTP/1.1\r\n")));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                    .await
                    .expect("open tunnel");
                let request = request_head(&mut stream).await;
                assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                assert!(
                    request
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case(&format!("host: {host}")))
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("respond");
            }
        };
        let dialer = Dialer::default();
        let download = get_geo_via(&outbound, &dialer, url.clone(), limit);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(download, serve)
        })
        .await
        .expect("both geo requests through the proxy");
        if limit == 4 {
            assert_eq!(result.expect("complete body"), b"abcd");
        } else {
            assert!(matches!(result, Err(DownloadError::TooLarge)));
        }
    }
}

#[tokio::test]
async fn geo_reject_never_falls_back_to_direct() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let url = Url::parse(&format!(
        "http://{}/",
        listener.local_addr().expect("address")
    ))
    .expect("geo URL");
    let dialer = Dialer::default();
    tokio::select! {
        result = get_geo_via(&Outbound::Reject, &dialer, url, 8) => {
            assert!(matches!(result, Err(DownloadError::Dial)));
        }
        _ = listener.accept() => panic!("unexpected direct connection"),
    }
}

#[tokio::test]
async fn geo_defers_disconnects_before_http_response_or_during_tls() {
    for (scheme, reset) in [("http", false), ("http", true), ("https", true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let url = Url::parse(&format!(
            "{scheme}://{}/",
            listener.local_addr().expect("address")
        ))
        .expect("geo URL");
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept origin");
            if scheme == "https" {
                assert_eq!(stream.read_u8().await.expect("TLS record type"), 22);
            } else if !reset {
                request_head(&mut stream).await;
            }
            if reset {
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .expect("reset on close");
            }
        });
        let error = get_geo(&Dialer::default(), url, 8)
            .await
            .expect_err("disconnected");
        peer.await.expect("origin task");
        assert!(
            matches!(error, DownloadError::Transport),
            "{scheme} reset={reset}: {error:?}"
        );
        assert!(error.can_defer_geo());
    }
}

#[tokio::test]
async fn geo_rejects_malformed_or_truncated_http() {
    for response in [
        "invalid",
        "not HTTP\r\n\r\n",
        "HTTP/1.1 200 OK\r\nInvalid Header\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n1234",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
    ] {
        let (url, peer) = serve_once(response.as_bytes().to_vec()).await;
        let error = get_geo(&Dialer::default(), url, 8)
            .await
            .expect_err("invalid response");
        assert!(
            matches!(error, DownloadError::Http),
            "{response:?}: {error:?}"
        );
        assert!(!error.can_defer_geo());
        peer.await.expect("origin task");
    }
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
async fn https_rejects_untrusted_origin_and_geo_proxy_certificates() {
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
    let proxy = Outbound::Trojan {
        server: "127.0.0.1".into(),
        port: listener.local_addr().expect("proxy address").port(),
        password: "test".into(),
        sni: None,
        skip_cert_verify: false,
        transport: StreamTransport::Tcp,
        smux: None,
    };
    let peer = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.expect("accept origin");
            assert!(
                acceptor.accept(stream).await.is_err(),
                "client must reject the self-signed certificate"
            );
        }
    });
    let error = get(
        &Outbound::Direct,
        &Dialer::default(),
        url.clone(),
        &HeaderMap::new(),
        8,
    )
    .await
    .expect_err("TLS rejected");
    assert!(matches!(error, DownloadError::Tls));
    for outbound in [Outbound::Direct, proxy] {
        let error = get_geo_via(&outbound, &Dialer::default(), url.clone(), 8)
            .await
            .expect_err("geo TLS rejected");
        assert!(matches!(error, DownloadError::Tls));
        assert!(!error.can_defer_geo());
    }
    peer.await.expect("TLS origin task");
}
