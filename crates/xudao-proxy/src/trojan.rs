use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, WriteHalf, split};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::address::{decode_socks_addr, encode_socks_addr};
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::transport::{ProxyTransport, StreamTransport, connect_transport};
use crate::udp::{UDP_CHANNEL_CAPACITY, UdpSession};
use crate::{BoxedStream, Http2Options};

const COMMAND_CONNECT: u8 = 0x01;
const COMMAND_UDP_ASSOCIATE: u8 = 0x03;
const CRLF: &[u8; 2] = b"\r\n";

/// mihomo's reference Trojan implementation caps one UDP frame at 8192 bytes
/// (`transport/trojan.maxLength`). Larger datagrams are rejected instead of
/// being split, because every frame is delivered as a separate datagram.
const MAX_TROJAN_UDP_PAYLOAD: usize = 8192;
const MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + 255 + 2;
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    transport: &StreamTransport,
    target: &Target,
    dialer: &Dialer,
    keepalive: bool,
) -> Result<ProxyTransport> {
    let request = build_request(password, target, COMMAND_CONNECT)?;
    let stream = connect_transport(
        (server, port),
        true,
        transport_sni(server, sni, transport)?,
        skip_cert_verify,
        transport,
        &request,
        dialer,
        keepalive,
    )
    .await?;
    Ok(ProxyTransport {
        io: stream,
        relay: None,
    })
}

/// Open a Trojan UDP association for one fixed flow target.
///
/// The association is carried over the same configured transport
/// as Trojan TCP. After the request header, each datagram uses the Trojan
/// format: SOCKS5 address, big-endian payload length, CRLF, and payload.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_udp(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    transport: &StreamTransport,
    target: &Target,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let request = build_request(password, target, COMMAND_UDP_ASSOCIATE)?;
    let stream = connect_transport(
        (server, port),
        true,
        transport_sni(server, sni, transport)?,
        skip_cert_verify,
        transport,
        &request,
        dialer,
        false,
    )
    .await?;

    Ok(spawn_udp_session(stream, target.clone()))
}

fn transport_sni<'a>(
    server: &'a str,
    sni: Option<&'a str>,
    transport: &StreamTransport,
) -> Result<Option<&'a str>> {
    match transport {
        // Mihomo uses Trojan's SNI, which defaults to the node host, for both
        // the TLS handshake and the gRPC authority.
        StreamTransport::Http2(Http2Options::Grpc(_)) => Ok(sni.or(Some(server))),
        StreamTransport::HttpCamouflage(_) | StreamTransport::Http2(Http2Options::H2(_)) => Err(
            ProxyError::Unsupported("Trojan does not support http or h2 transport".into()),
        ),
        _ => Ok(sni),
    }
}

fn spawn_udp_session(stream: BoxedStream, target: Target) -> Box<dyn UdpSession> {
    let (reader, writer) = split(stream);
    let (sender, incoming) = mpsc::channel(UDP_CHANNEL_CAPACITY);
    let task = tokio::spawn(read_udp_frames(reader, sender));
    Box::new(TrojanUdpSession {
        writer,
        target,
        incoming,
        task,
    })
}

struct TrojanUdpSession {
    writer: WriteHalf<BoxedStream>,
    target: Target,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    task: JoinHandle<()>,
}

#[async_trait]
impl UdpSession for TrojanUdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let frame = encode_udp_frame(&self.target, payload)?;
        timeout(UDP_WRITE_TIMEOUT, self.writer.write_all(&frame))
            .await
            .map_err(|_| ProxyError::Timeout("Trojan UDP write timed out".to_string()))??;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.incoming.recv().await {
            Some(result) => result,
            None => Err(ProxyError::Protocol(
                "Trojan UDP session closed".to_string(),
            )),
        }
    }
}

impl Drop for TrojanUdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_udp_frames<R>(mut reader: R, sender: mpsc::Sender<Result<Vec<u8>>>)
where
    R: AsyncRead + Unpin,
{
    loop {
        match read_udp_frame(&mut reader).await {
            Ok(payload) => {
                if sender.send(Ok(payload)).await.is_err() {
                    return;
                }
            }
            Err(ProxyError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return;
            }
            Err(error) => {
                let _ = sender.send(Err(error)).await;
                return;
            }
        }
    }
}

async fn read_udp_frame<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut address = Vec::with_capacity(MAX_SOCKS_ADDR_LEN);
    read_socks_addr(reader, &mut address).await?;
    let (_source, consumed) = decode_socks_addr(&address)?;
    if consumed != address.len() {
        return Err(ProxyError::Protocol(
            "Trailing bytes in Trojan UDP source address".to_string(),
        ));
    }

    let mut length = [0u8; 2];
    reader.read_exact(&mut length).await?;
    let length = u16::from_be_bytes(length) as usize;
    if length > MAX_TROJAN_UDP_PAYLOAD {
        return Err(ProxyError::Protocol(format!(
            "Trojan UDP frame payload is {length} bytes, maximum is {MAX_TROJAN_UDP_PAYLOAD}"
        )));
    }

    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if &crlf != CRLF {
        return Err(ProxyError::Protocol(
            "Trojan UDP frame is missing its CRLF delimiter".to_string(),
        ));
    }

    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn read_socks_addr<R>(reader: &mut R, address: &mut Vec<u8>) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    address.push(atyp[0]);

    match atyp[0] {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            address.extend_from_slice(&octets);
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            address.extend_from_slice(&octets);
        }
        0x03 => {
            let mut length = [0u8; 1];
            reader.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err(ProxyError::Protocol(
                    "Trojan UDP source address has an empty domain".to_string(),
                ));
            }
            address.push(length[0]);
            let mut domain = vec![0u8; length[0] as usize];
            reader.read_exact(&mut domain).await?;
            address.extend_from_slice(&domain);
        }
        other => {
            return Err(ProxyError::Unsupported(format!(
                "unsupported Trojan UDP source address type {other}"
            )));
        }
    }

    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    address.extend_from_slice(&port);
    Ok(())
}

fn encode_udp_frame(target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_TROJAN_UDP_PAYLOAD {
        return Err(ProxyError::Protocol(format!(
            "Trojan UDP payload is {} bytes, maximum is {MAX_TROJAN_UDP_PAYLOAD}",
            payload.len()
        )));
    }

    let length = u16::try_from(payload.len()).map_err(|_| {
        ProxyError::Protocol(format!(
            "Trojan UDP payload is {} bytes, maximum is {MAX_TROJAN_UDP_PAYLOAD}",
            payload.len()
        ))
    })?;

    let mut frame = Vec::with_capacity(MAX_SOCKS_ADDR_LEN + 2 + CRLF.len() + payload.len());
    encode_socks_addr(target, &mut frame)?;
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(CRLF);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn build_request(password: &str, target: &Target, command: u8) -> Result<Vec<u8>> {
    let password_hash = hex::encode(Sha224::digest(password.as_bytes()));
    let mut request = Vec::with_capacity(64);
    request.extend_from_slice(password_hash.as_bytes());
    request.extend_from_slice(CRLF);
    request.push(command);
    encode_socks_addr(target, &mut request)?;
    request.extend_from_slice(CRLF);
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetHost;

    fn sample_target() -> Target {
        Target::new(TargetHost::Domain("example.invalid".to_string()), 8443).expect("target")
    }

    #[test]
    fn encodes_trojan_connect_request() {
        let request =
            build_request("fixture-password", &sample_target(), COMMAND_CONNECT).expect("request");
        let hash = hex::encode(Sha224::digest(b"fixture-password"));
        assert_eq!(&request[..56], hash.as_bytes());
        assert_eq!(&request[56..58], b"\r\n");
        assert_eq!(request[58], COMMAND_CONNECT);
        assert_eq!(request[59], 0x03);
        assert_eq!(request[60], "example.invalid".len() as u8);
        assert_eq!(&request[61..76], b"example.invalid");
        assert_eq!(&request[76..78], &8443u16.to_be_bytes());
        assert_eq!(&request[78..80], b"\r\n");
    }

    #[test]
    fn encodes_trojan_udp_association_request() {
        let request = build_request("fixture-password", &sample_target(), COMMAND_UDP_ASSOCIATE)
            .expect("request");
        assert_eq!(request[58], COMMAND_UDP_ASSOCIATE);
        assert_eq!(request[59], 0x03);
        assert_eq!(&request[76..78], &8443u16.to_be_bytes());
        assert_eq!(&request[78..80], b"\r\n");
    }

    #[test]
    fn encodes_trojan_udp_frame() {
        let target = sample_target();
        let frame = encode_udp_frame(&target, b"ping").expect("frame");
        assert_eq!(frame[0], 0x03);
        assert_eq!(frame[1], "example.invalid".len() as u8);
        assert_eq!(&frame[2..17], b"example.invalid");
        assert_eq!(&frame[17..19], &8443u16.to_be_bytes());
        assert_eq!(&frame[19..21], &4u16.to_be_bytes());
        assert_eq!(&frame[21..23], b"\r\n");
        assert_eq!(&frame[23..], b"ping");
    }

    #[test]
    fn encodes_trojan_udp_frame_for_ip_targets() {
        let v4 = Target::new(TargetHost::Ip("127.0.0.1".parse().expect("ip")), 53).expect("target");
        let frame = encode_udp_frame(&v4, b"x").expect("frame");
        assert_eq!(&frame[..5], &[0x01, 127, 0, 0, 1]);
        assert_eq!(&frame[5..7], &53u16.to_be_bytes());

        let v6 =
            Target::new(TargetHost::Ip("2001:db8::1".parse().expect("ip")), 53).expect("target");
        let frame = encode_udp_frame(&v6, b"x").expect("frame");
        assert_eq!(frame[0], 0x04);
        assert_eq!(
            &frame[1..17],
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .expect("ip")
                .octets()
        );
    }

    #[test]
    fn trojan_udp_frame_allows_empty_and_maximum_payloads() {
        let target = sample_target();
        let empty = encode_udp_frame(&target, &[]).expect("empty frame");
        assert_eq!(&empty[empty.len() - 4..], &[0, 0, b'\r', b'\n']);

        let maximum = vec![0xaa; MAX_TROJAN_UDP_PAYLOAD];
        let frame = encode_udp_frame(&target, &maximum).expect("maximum frame");
        let length_at = frame.len() - MAX_TROJAN_UDP_PAYLOAD - CRLF.len() - 2;
        assert_eq!(
            &frame[length_at..length_at + 2],
            &(MAX_TROJAN_UDP_PAYLOAD as u16).to_be_bytes()
        );
    }

    #[test]
    fn trojan_udp_frame_rejects_oversized_payload() {
        let target = sample_target();
        let error = encode_udp_frame(&target, &vec![0; MAX_TROJAN_UDP_PAYLOAD + 1])
            .expect_err("oversized frame");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("maximum"));
    }

    #[tokio::test]
    async fn reads_trojan_udp_frame() {
        let frame = encode_udp_frame(&sample_target(), b"payload").expect("frame");
        let mut cursor = &frame[..];
        let payload = read_udp_frame(&mut cursor).await.expect("frame");
        assert_eq!(payload, b"payload");
        assert!(cursor.is_empty());
    }

    #[tokio::test]
    async fn reads_empty_trojan_udp_frame() {
        let frame = encode_udp_frame(&sample_target(), &[]).expect("frame");
        let mut cursor = &frame[..];
        let payload = read_udp_frame(&mut cursor).await.expect("frame");
        assert!(payload.is_empty());
        assert!(cursor.is_empty());
    }

    #[tokio::test]
    async fn rejects_malformed_trojan_udp_frames() {
        let target = sample_target();
        let frame = encode_udp_frame(&target, b"payload").expect("frame");

        let mut truncated = &frame[..frame.len() - 1];
        assert!(read_udp_frame(&mut truncated).await.is_err());

        let mut missing_address = &frame[1..];
        assert!(read_udp_frame(&mut missing_address).await.is_err());

        let mut bad_crlf = frame.clone();
        let crlf_at = bad_crlf.len() - b"payload".len() - 2;
        bad_crlf[crlf_at] = b'x';
        let mut bad_crlf = &bad_crlf[..];
        assert!(read_udp_frame(&mut bad_crlf).await.is_err());

        let oversized = [
            &[0x01, 127, 0, 0, 1, 0, 53][..],
            &(MAX_TROJAN_UDP_PAYLOAD as u16 + 1).to_be_bytes()[..],
            b"\r\n",
        ]
        .concat();
        let mut oversized = &oversized[..];
        let error = read_udp_frame(&mut oversized)
            .await
            .expect_err("oversized length");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("maximum"));

        let mut unknown_atyp = &[0x05u8, 0, 0][..];
        let error = read_udp_frame(&mut unknown_atyp)
            .await
            .expect_err("unknown atyp");
        assert!(matches!(error, ProxyError::Unsupported(_)), "{error:?}");

        let mut empty_domain = &[0x03u8, 0x00, 0, 0][..];
        let error = read_udp_frame(&mut empty_domain)
            .await
            .expect_err("empty domain");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    }

    #[tokio::test]
    async fn trojan_udp_session_echoes_datagrams() {
        let target = sample_target();
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut session = spawn_udp_session(Box::new(client), target.clone());

        let payloads: [&[u8]; 4] = [b"one", &[], b"three", &[0xaa; 1024]];
        let server_target = target.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..payloads.len() {
                let payload = read_udp_frame(&mut server).await.expect("request frame");
                let reply = encode_udp_frame(&server_target, &payload).expect("reply frame");
                server.write_all(&reply).await.expect("reply write");
            }
        });

        for payload in payloads {
            session.send(payload).await.expect("send");
            let reply = session.recv().await.expect("recv");
            assert_eq!(reply, payload);
        }

        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn trojan_udp_session_rejects_oversized_payloads() {
        let (client, _server) = tokio::io::duplex(1024);
        let mut session = spawn_udp_session(Box::new(client), sample_target());

        let error = session
            .send(&vec![0; MAX_TROJAN_UDP_PAYLOAD + 1])
            .await
            .expect_err("oversized payload");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("maximum"));
    }
}
