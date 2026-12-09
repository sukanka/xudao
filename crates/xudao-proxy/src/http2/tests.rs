use std::future::poll_fn;
use std::sync::Arc;

use h2::server::SendResponse;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::transport::{StreamTransport, connect_transport};
use crate::{Dialer, GrpcOptions, H2Options, Outbound, Target, TargetHost};

const SNI: &str = "tls.example.invalid";
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[allow(deprecated)]
fn tls_config(alpn: Option<&[u8]>) -> Arc<rustls::ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec![SNI.to_string()]).expect("test cert");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        cert.key_pair
            .serialize_der()
            .try_into()
            .expect("key format"),
    )
    .expect("test TLS server");
    config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    Arc::new(config)
}

async fn serve<F, Fut>(tls: bool, window: u32, handle: F) -> (u16, JoinHandle<()>)
where
    F: FnOnce(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("listener address").port();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("TCP accept");
        let io: BoxedStream = if tls {
            let stream = TlsAcceptor::from(tls_config(Some(b"h2")))
                .accept(tcp)
                .await
                .expect("TLS accept");
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            assert_eq!(stream.get_ref().1.server_name(), Some(SNI));
            Box::new(stream)
        } else {
            Box::new(tcp)
        };
        let mut conn = h2::server::Builder::new()
            .initial_window_size(window)
            .handshake(io)
            .await
            .expect("HTTP/2 accept");
        let (request, respond) = conn
            .accept()
            .await
            .expect("HTTP/2 stream")
            .expect("HTTP/2 request");
        let script = handle(request, respond);
        tokio::pin!(script);
        tokio::select! {
            () = &mut script => {}
            _ = poll_fn(|cx| conn.poll_closed(cx)) => {
                // Closing the connection can make the last DATA and END_STREAM
                // available to the handler in the same poll.
                script.await;
                return;
            }
        }
        conn.graceful_shutdown();
        let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
    });
    (port, task)
}

async fn dial(port: u16, tls: bool, options: Http2Options) -> BoxedStream {
    connect_transport(
        ("127.0.0.1", port),
        tls,
        Some(SNI),
        true,
        &StreamTransport::Http2(options),
        &[],
        &Dialer::default(),
        false,
    )
    .await
    .expect("open HTTP/2 transport")
}

fn h2_options() -> Http2Options {
    Http2Options::H2(
        H2Options::new(
            vec!["web.example.invalid:8443".into()],
            Some("/stream?example=1"),
        )
        .expect("h2 options"),
    )
}

fn grpc_options() -> Http2Options {
    Http2Options::Grpc(
        GrpcOptions::new(Some("fixture.Service"), Some("test-agent")).expect("gRPC options"),
    )
}

fn grpc_response() -> http::response::Builder {
    Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "application/grpc+proto")
}

fn grpc_trailers(status: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("grpc-status", HeaderValue::from_static(status));
    headers
}

#[tokio::test]
async fn http_echoes_over_tls_with_flow_control_and_half_close() {
    timeout(TEST_TIMEOUT, async {
        let (port, server) = serve(true, 16 * 1024, |request, mut respond| async move {
            assert_eq!(request.method(), Method::PUT);
            assert_eq!(
                request.uri(),
                "https://web.example.invalid:8443/stream%3Fexample=1"
            );
            assert_eq!(request.headers()[ACCEPT_ENCODING], "identity");
            assert_eq!(request.headers()[USER_AGENT], "Go-http-client/2.0");
            let mut body = request.into_body();
            let first = body
                .data()
                .await
                .expect("proxy handshake DATA")
                .expect("valid DATA");
            assert!(!first.is_empty());
            let mut send = respond
                .send_response(Response::new(()), false)
                .expect("response");
            body.flow_control()
                .release_capacity(first.len())
                .expect("credit");
            send.send_data(first, false).expect("echo handshake");
            while let Some(data) = body.data().await {
                let data = data.expect("request DATA");
                body.flow_control()
                    .release_capacity(data.len())
                    .expect("credit");
                send.send_data(data, false).expect("echo DATA");
            }
            send.send_data(Bytes::from_static(b"!"), true)
                .expect("reply after half-close");
        })
        .await;
        let stream = dial(port, true, h2_options()).await;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let proxy_bytes: Vec<u8> = (0u8..=255).cycle().take(130_000).collect();
        let ((), output) = tokio::join!(
            async {
                writer
                    .write_all(&proxy_bytes)
                    .await
                    .expect("write proxy bytes");
                writer.shutdown().await.expect("send END_STREAM");
            },
            async {
                let mut output = Vec::new();
                reader.read_to_end(&mut output).await.expect("read echo");
                output
            }
        );
        assert_eq!(&output[..proxy_bytes.len()], &proxy_bytes);
        assert_eq!(&output[proxy_bytes.len()..], b"!");
        drop((reader, writer));
        server.await.expect("HTTP/2 server");
    })
    .await
    .expect("loopback timeout");
}

#[tokio::test]
async fn grpc_echoes_trojan_bytes_over_tls_with_fragmented_messages() {
    timeout(TEST_TIMEOUT, async {
        let (port, server) = serve(true, 65_535, |request, mut respond| async move {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(
                request.uri(),
                "https://tls.example.invalid/fixture.Service/Tun"
            );
            assert_eq!(request.headers()[CONTENT_TYPE], "application/grpc");
            assert_eq!(request.headers()[TE], "trailers");
            assert_eq!(request.headers()[USER_AGENT], "test-agent");
            let mut body = request.into_body();
            let mut wire = BytesMut::new();
            while let Some(data) = body.data().await {
                let data = data.expect("valid gRPC DATA");
                wire.extend_from_slice(&data);
            }
            assert_eq!(&wire[..7], &[0, 0, 0, 0, 70, 0x0a, 68]);
            // Trojan's 56-byte hash, CRLF, TCP command, IPv4 target and CRLF.
            assert_eq!(
                &wire[7 + 56..7 + 68],
                b"\r\n\x01\x01\x7f\x00\x00\x01\x01\xbb\r\n"
            );
            let expected = b"\0\xffproxy bytes\r\n";
            let payload = &wire[7 + 68..];
            assert_eq!(&payload[..7], &[0, 0, 0, 0, 17, 0x0a, 15]);
            assert_eq!(&payload[7..], expected);
            let mut send = respond
                .send_response(grpc_response().body(()).expect("response"), false)
                .expect("headers");
            send.send_data(Bytes::from_static(b"\x00\x00"), false)
                .expect("partial prefix");
            send.send_data(Bytes::from_static(b"\x00\x00\x07\x0a\x05\x00"), false)
                .expect("partial message");
            // Finish the first message and coalesce a second message with it.
            send.send_data(
                Bytes::from_static(b"\xffpro\x00\x00\x00\x00\x0c\x0a\x0axy bytes\r\n"),
                false,
            )
            .expect("remaining messages");
            send.send_trailers(grpc_trailers("0")).expect("gRPC status");
        })
        .await;
        let outbound = Outbound::Trojan {
            server: "127.0.0.1".into(),
            port,
            password: "loopback-test".into(),
            sni: Some(SNI.into()),
            skip_cert_verify: true,
            transport: StreamTransport::Http2(grpc_options()),
            smux: None,
        };
        let target = Target {
            host: TargetHost::Ip("127.0.0.1".parse().expect("loopback address")),
            port: 443,
        };
        let mut stream = outbound
            .connect(&target, &Dialer::default())
            .await
            .expect("Trojan over gRPC");
        let expected = b"\0\xffproxy bytes\r\n";
        stream
            .write_all(expected)
            .await
            .expect("write Trojan bytes");
        stream.shutdown().await.expect("end Trojan request");
        let mut output = Vec::new();
        stream
            .read_to_end(&mut output)
            .await
            .expect("read Trojan bytes");
        assert_eq!(output, expected);
        drop(stream);
        server.await.expect("gRPC server");
    })
    .await
    .expect("loopback timeout");
}

#[tokio::test]
async fn cleartext_grpc_works_with_small_send_windows() {
    timeout(TEST_TIMEOUT, async {
        let (port, server) = serve(false, 4, |request, mut respond| async move {
            assert_eq!(request.uri().scheme_str(), Some("https"));
            let mut body = request.into_body();
            let mut wire = BytesMut::new();
            while let Some(data) = body.data().await {
                let data = data.expect("request DATA");
                body.flow_control()
                    .release_capacity(data.len())
                    .expect("credit");
                wire.extend_from_slice(&data);
            }
            let mut wire = wire.freeze();
            let mut decoded = Vec::new();
            let mut decoder = GrpcDecoder::default();
            while !wire.is_empty() {
                let data = decoder
                    .decode(&mut wire)
                    .expect("valid frame")
                    .expect("complete frame");
                decoded.extend_from_slice(&data);
            }
            assert_eq!(decoded, b"small window");
            let mut send = respond
                .send_response(grpc_response().body(()).expect("response"), false)
                .expect("headers");
            send.send_data(encode_grpc_message(&decoded), true)
                .expect("Gun echo and END_STREAM");
        })
        .await;
        let mut stream = dial(port, false, grpc_options()).await;
        stream
            .write_all(b"small window")
            .await
            .expect("write gRPC bytes");
        stream.shutdown().await.expect("end request");
        let mut echo = Vec::new();
        stream.read_to_end(&mut echo).await.expect("read echo");
        assert_eq!(echo, b"small window");
        drop(stream);
        server.await.expect("gRPC server");
    })
    .await
    .expect("loopback timeout");
}

#[tokio::test]
async fn grpc_rejects_invalid_responses() {
    struct Case {
        response: Response<()>,
        data: &'static [u8],
        status: Option<&'static str>,
        error: &'static str,
    }
    let valid_headers = || grpc_response().body(()).expect("headers");
    let cases = [
        Case {
            response: Response::builder().status(403).body(()).expect("403"),
            data: b"",
            status: None,
            error: "status 403",
        },
        Case {
            response: Response::new(()),
            data: b"",
            status: None,
            error: "content-type",
        },
        Case {
            response: grpc_response()
                .header("grpc-encoding", "gzip")
                .body(())
                .expect("headers"),
            data: b"",
            status: None,
            error: "compression",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\0\0\x03\x0a\x01x\0\0",
            status: None,
            error: "truncated gRPC message",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\0\0\x04\x0a\x02x",
            status: None,
            error: "truncated gRPC message",
        },
        Case {
            response: valid_headers(),
            data: b"\x01\0\0\0\0",
            status: Some("0"),
            error: "message flag",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\x10\0\x01",
            status: Some("0"),
            error: "1 MiB limit",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\0\0\x03\x0a\x02x",
            status: Some("0"),
            error: "message length",
        },
        Case {
            response: valid_headers(),
            data: b"",
            status: None,
            error: "missing gRPC status",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\0\0\x03\x0a\x01x",
            status: Some("invalid"),
            error: "invalid gRPC status",
        },
        Case {
            response: valid_headers(),
            data: b"\0\0\0\0\x03\x0a\x01x",
            status: Some("13"),
            error: "gRPC peer returned status 13",
        },
    ];
    for case in cases {
        timeout(TEST_TIMEOUT, async {
            let expected = case.error;
            let (port, server) = serve(false, 65_535, move |_, mut respond| async move {
                let mut send = respond
                    .send_response(case.response, false)
                    .expect("response headers");
                send.send_data(Bytes::from_static(case.data), case.status.is_none())
                    .expect("response DATA");
                if let Some(status) = case.status {
                    send.send_trailers(grpc_trailers(status))
                        .expect("gRPC status");
                }
            })
            .await;
            let mut stream = dial(port, false, grpc_options()).await;
            stream.shutdown().await.expect("end request");
            let error = stream
                .read_to_end(&mut Vec::new())
                .await
                .expect_err("invalid response");
            assert!(
                error.to_string().contains(expected),
                "expected {expected}, got {error}"
            );
            drop(stream);
            server.await.expect("gRPC server");
        })
        .await
        .expect("loopback timeout");
    }
}

#[tokio::test]
async fn grpc_validates_trailers_only_status() {
    for (status, expected_error) in [("0", None), ("13", Some("gRPC peer returned status 13"))] {
        timeout(TEST_TIMEOUT, async {
            let (port, server) = serve(false, 65_535, move |_, mut respond| async move {
                let response = grpc_response()
                    .header("grpc-status", status)
                    .body(())
                    .expect("headers");
                respond
                    .send_response(response, true)
                    .expect("trailers-only response");
            })
            .await;
            let mut stream = dial(port, false, grpc_options()).await;
            stream.shutdown().await.expect("end request");
            let read = stream.read(&mut [0; 1]).await;
            match expected_error {
                Some(message) => assert_eq!(read.expect_err("peer error").to_string(), message),
                None => assert_eq!(read.expect("clean EOF"), 0),
            }
            drop(stream);
            server.await.expect("gRPC server");
        })
        .await
        .expect("loopback timeout");
    }
}

#[tokio::test]
async fn grpc_propagates_reset_after_complete_message() {
    timeout(TEST_TIMEOUT, async {
        let (received, wait) = oneshot::channel();
        let (port, server) = serve(false, 65_535, move |_, mut respond| async move {
            let mut send = respond
                .send_response(grpc_response().body(()).expect("response"), false)
                .expect("headers");
            send.send_data(encode_grpc_message(b"x"), false)
                .expect("DATA");
            wait.await.expect("client read message");
            send.send_reset(h2::Reason::INTERNAL_ERROR);
        })
        .await;
        let mut stream = dial(port, false, grpc_options()).await;
        stream.shutdown().await.expect("end request");
        assert_eq!(stream.read_u8().await.expect("payload"), b'x');
        received.send(()).expect("release server");
        let err = stream.read(&mut [0; 1]).await.expect_err("reset");
        let reset = err.get_ref().and_then(|e| e.downcast_ref::<h2::Error>());
        assert_eq!(
            reset.and_then(h2::Error::reason),
            Some(h2::Reason::INTERNAL_ERROR)
        );
        drop(stream);
        server.await.expect("gRPC server");
    })
    .await
    .expect("loopback timeout");
}

#[tokio::test]
async fn http2_requires_alpn_and_preserves_certificate_verification() {
    timeout(TEST_TIMEOUT, async {
        for (alpn, skip_verify, expected) in [
            (None, true, "ALPN h2"),
            (Some(b"h2".as_slice()), false, "UnknownIssuer"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let port = listener.local_addr().expect("local address").port();
            let peer = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept");
                let _ = TlsAcceptor::from(tls_config(alpn)).accept(tcp).await;
            });
            let connection = connect_transport(
                ("127.0.0.1", port),
                true,
                Some(SNI),
                skip_verify,
                &StreamTransport::Http2(h2_options()),
                &[],
                &Dialer::default(),
                false,
            )
            .await;
            let Err(error) = connection else {
                panic!("TLS should have failed");
            };
            assert!(error.to_string().contains(expected), "{error}");
            peer.await.expect("TLS peer");
        }
    })
    .await
    .expect("loopback timeout");
}

#[test]
fn grpc_frame_encoding_uses_the_protobuf_bytes_field() {
    let data = vec![42; 128];
    let wire = encode_grpc_message(&data);
    assert_eq!(&wire[..8], &[0, 0, 0, 0, 131, 0x0a, 0x80, 1]);
    let mut decoder = GrpcDecoder::default();
    let mut part = wire.slice(..7);
    assert!(decoder.decode(&mut part).expect("fragment").is_none());
    assert!(!decoder.is_idle());
    let mut rest = wire.slice(7..);
    assert_eq!(
        decoder
            .decode(&mut rest)
            .expect("message")
            .expect("complete frame"),
        data
    );
    assert!(decoder.is_idle());
}

#[tokio::test]
async fn http_can_send_after_peer_half_closes() {
    timeout(TEST_TIMEOUT, async {
        let (port, server) = serve(false, 65_535, |request, mut respond| async move {
            respond
                .send_response(Response::new(()), true)
                .expect("half-close response");
            let mut body = request.into_body();
            let mut received = BytesMut::new();
            while let Some(data) = body.data().await {
                let data = data.expect("request DATA after peer half-close");
                received.extend_from_slice(&data);
            }
            assert_eq!(&received[..], b"still writing");
        })
        .await;
        let mut stream = dial(port, false, h2_options()).await;
        assert_eq!(stream.read(&mut [0u8; 1]).await.expect("clean EOF"), 0);
        stream
            .write_all(b"still writing")
            .await
            .expect("write after peer half-close");
        stream.shutdown().await.expect("end request");
        drop(stream);
        server.await.expect("HTTP/2 server");
    })
    .await
    .expect("loopback timeout");
}
