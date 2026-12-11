use std::collections::BTreeMap;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::*;
use crate::http::read_head;
use crate::transport::{StreamTransport, connect_transport};
use crate::{Dialer, Outbound, Target, TargetHost};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const UUID: &str = "11111111-1111-4111-8111-111111111111";
const BYTES: &[u8] = b"\x00\xffproxy payload\r\n";

#[tokio::test]
async fn vless_camouflage_sends_first_write_in_get_and_post_body() {
    for method in [None, Some("POST")] {
        timeout(TEST_TIMEOUT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("loopback address").port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let head = read_head(&mut stream, 16 * 1024)
                    .await
                    .expect("read request head");
                let head = std::str::from_utf8(&head).expect("ASCII request head");
                let request = format!("{} /stream%3Fnode=1 HTTP/1.1", method.unwrap_or("GET"));
                assert_eq!(head.lines().next(), Some(request.as_str()));
                let headers: BTreeMap<_, _> = head
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(": "))
                    .map(|(name, value)| (name.to_ascii_lowercase(), value))
                    .collect();
                assert!(matches!(
                    headers["host"],
                    "first.example.invalid" | "second.example.invalid"
                ));
                assert!(matches!(headers["x-node"], "one" | "two"));
                assert_eq!(headers["connection"], "keep-alive");
                assert_eq!(headers["user-agent"], "Go-http-client/1.1");
                assert_eq!(headers["content-length"], "26");
                let mut handshake = [0; 26];
                stream
                    .read_exact(&mut handshake)
                    .await
                    .expect("read VLESS request in body");
                assert_eq!(
                    &handshake[1..17],
                    uuid::Uuid::parse_str(UUID).expect("UUID").as_bytes()
                );
                assert_eq!(&handshake[17..], b"\0\x01\x01\xbb\x01\x7f\0\0\x01");
                let mut payload = vec![0; BYTES.len()];
                stream
                    .read_exact(&mut payload)
                    .await
                    .expect("client tunnel bytes");
                assert_eq!(payload, BYTES);
                // Mihomo strips the head and does not apply HTTP body framing.
                stream
                    .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r")
                    .await
                    .expect("response head");
                stream
                    .write_all(&[b"\n\0\0", BYTES].concat())
                    .await
                    .expect("separator and raw VLESS response");
                stream.shutdown().await.expect("half-close response");
            });
            let options = HttpCamouflageOptions::new(
                method,
                vec!["/stream?node=1".into()],
                BTreeMap::from([
                    (
                        "Host".into(),
                        vec![
                            "first.example.invalid".into(),
                            "second.example.invalid".into(),
                        ],
                    ),
                    ("Connection".into(), vec!["keep-alive".into()]),
                    ("X-Node".into(), vec!["one".into(), "two".into()]),
                ]),
            )
            .expect("HTTP options");
            let outbound = Outbound::Vless {
                server: "127.0.0.1".into(),
                port,
                uuid: UUID.into(),
                tls: false,
                sni: None,
                skip_cert_verify: false,
                udp: crate::VlessUdpMode::Plain,
                tls_profile: crate::VlessTlsProfile::Default,
                transport: StreamTransport::HttpCamouflage(options),
                smux: None,
            };
            let target = Target {
                host: TargetHost::Ip("127.0.0.1".parse().expect("address")),
                port: 443,
            };
            let mut stream = outbound
                .connect(&target, &Dialer::default())
                .await
                .expect("VLESS HTTP camouflage");
            stream.write_all(BYTES).await.expect("write tunnel bytes");
            let mut output = vec![0; BYTES.len()];
            stream.read_exact(&mut output).await.expect("read raw echo");
            assert_eq!(output, BYTES);
            stream.shutdown().await.expect("half-close request");
            server.await.expect("HTTP camouflage peer");
        })
        .await
        .expect("loopback timeout");
    }
}

#[tokio::test]
async fn rejects_truncated_malformed_and_oversized_response_heads() {
    for (response, kind) in [
        (
            b"HTTP/1.1 200 OK\r\n".to_vec(),
            io::ErrorKind::UnexpectedEof,
        ),
        (
            b"Malformed response\r\n\r\n".to_vec(),
            io::ErrorKind::InvalidData,
        ),
        (
            b"HTTP/1.1 200 OK\r\nMissing colon\r\n\r\n".to_vec(),
            io::ErrorKind::InvalidData,
        ),
        (
            vec![b'x'; MAX_HEADER_LIST_BYTES as usize + 1],
            io::ErrorKind::InvalidData,
        ),
    ] {
        timeout(TEST_TIMEOUT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("loopback address").port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let _head = read_head(&mut stream, 16 * 1024)
                    .await
                    .expect("read request head");
                let mut handshake = [0; 4];
                stream
                    .read_exact(&mut handshake)
                    .await
                    .expect("read request body");
                assert_eq!(&handshake, b"init");
                stream.write_all(&response).await.expect("write response");
                stream.shutdown().await.expect("end response");
            });
            let mut stream = connect_transport(
                ("127.0.0.1", port),
                false,
                None,
                false,
                &StreamTransport::HttpCamouflage(
                    HttpCamouflageOptions::new(None, vec![], BTreeMap::new())
                        .expect("default options"),
                ),
                b"init",
                &Dialer::default(),
                false,
            )
            .await
            .expect("open camouflage transport");
            let error = stream
                .read(&mut [0; 64])
                .await
                .expect_err("invalid response head");
            assert_eq!(error.kind(), kind);
            server.await.expect("HTTP camouflage peer");
        })
        .await
        .expect("loopback timeout");
    }
}
