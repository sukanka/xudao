use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, split};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;
use xudao_common::vless::{VlessTlsProfile, VlessUdpMode};

use crate::BoxedStream;
use crate::address::encode_port_then_addr;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::profile_tls::{ProfileTlsStream, connect_profile};
use crate::target::{Target, TargetHost};
use crate::transport::relay::{self, DUPLEX_BUFFER, Lifetime};
use crate::transport::{
    ProxyTransport, StreamTransport, connect_transport_with_profile, write_handshake,
};
use crate::udp::{MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UdpSession};

mod vision;
mod xudp;
#[cfg(test)]
mod xudp_tests;

const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";
enum Command<'a> {
    Tcp(&'a Target),
    Udp(&'a Target),
    Mux,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    server: &str,
    port: u16,
    uuid: &str,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    tls_profile: &VlessTlsProfile,
    transport: &StreamTransport,
    target: &Target,
    dialer: &Dialer,
    pooled: bool,
) -> Result<ProxyTransport> {
    let uuid = parse_uuid(uuid)?;
    if tls_profile.vision() {
        let stream = connect_vision(
            (server, port),
            sni,
            skip_cert_verify,
            tls_profile,
            &uuid,
            Command::Tcp(target),
            dialer,
        )
        .await?;
        return Ok(ProxyTransport {
            io: Box::new(vision::relay(stream)),
            relay: None,
        });
    }

    let request = build_request(&uuid, Command::Tcp(target), &[])?;
    let stream = connect_transport_with_profile(
        (server, port),
        tls,
        sni,
        skip_cert_verify,
        transport,
        &request,
        dialer,
        pooled,
        tls_profile,
    )
    .await?;

    let owner = if pooled {
        relay::Owner::Pool
    } else {
        relay::Owner::Stream
    };
    Ok(relay::spawn(owner, |server_side, lifetime| async move {
        if let Err(error) = relay(server_side, stream, pooled, lifetime).await {
            tracing::debug!(%error, "VLESS stream closed with error");
        }
    }))
}

fn parse_uuid(uuid: &str) -> Result<Uuid> {
    Uuid::parse_str(uuid)
        .map_err(|error| ProxyError::Protocol(format!("invalid VLESS UUID: {error}")))
}

async fn connect_vision(
    (server, port): (&str, u16),
    sni: Option<&str>,
    skip_cert_verify: bool,
    profile: &VlessTlsProfile,
    uuid: &Uuid,
    command: Command<'_>,
    dialer: &Dialer,
) -> Result<vision::VisionStream<ProfileTlsStream>> {
    let mut request = build_request(uuid, command, VISION_ADDON)?;
    vision::append_initial_frame(&mut request, uuid.as_bytes());
    let tcp = dialer.connect_proxy_server(server, port).await?;
    let mut stream =
        connect_profile(tcp, sni.unwrap_or(server), profile, skip_cert_verify, false).await?;
    write_handshake(&mut stream, &request, true).await?;
    Ok(vision::VisionStream::new(stream, *uuid.as_bytes()))
}

fn build_request(uuid: &Uuid, command: Command<'_>, addons: &[u8]) -> Result<Vec<u8>> {
    let addons_len = u8::try_from(addons.len())
        .map_err(|_| ProxyError::Protocol("VLESS request addons too long".into()))?;
    let mut request = Vec::with_capacity(32 + addons.len());
    request.push(0x00); // version
    request.extend_from_slice(uuid.as_bytes());
    request.push(addons_len);
    request.extend_from_slice(addons);
    let (code, destination) = match command {
        Command::Tcp(target) => (1, Some(target)),
        Command::Udp(target) => (2, Some(target)),
        Command::Mux => (3, None),
    };
    request.push(code);
    if let Some(target) = destination {
        encode_port_then_addr(target, &mut request)?;
    }
    Ok(request)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_udp(
    server: &str,
    port: u16,
    uuid: &str,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    tls_profile: &VlessTlsProfile,
    udp: VlessUdpMode,
    transport: &StreamTransport,
    target: &Target,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let vision = tls_profile.vision();
    let uuid = parse_uuid(uuid)?;
    let (command, xudp) = match udp {
        VlessUdpMode::Disabled => {
            return Err(ProxyError::Unsupported(
                "VLESS UDP is disabled [vless-udp-disabled]".into(),
            ));
        }
        VlessUdpMode::Plain if vision => {
            return Err(ProxyError::Unsupported(
                "VLESS Vision requires XUDP [vless-vision-udp]".into(),
            ));
        }
        VlessUdpMode::Plain => (Command::Udp(target), None),
        VlessUdpMode::Xudp => {
            let peer = match &target.host {
                TargetHost::Ip(ip) => SocketAddr::new(*ip, target.port),
                TargetHost::Domain(name) => dialer.resolve_proxy_target(name, target.port).await?,
            };
            (Command::Mux, Some(xudp::Encoder::new(peer)?))
        }
    };
    if vision {
        let stream = connect_vision(
            (server, port),
            sni,
            skip_cert_verify,
            tls_profile,
            &uuid,
            command,
            dialer,
        )
        .await?;
        return start_udp_session(Box::new(stream), ResponseHeader::Vision, xudp).await;
    }
    let request = build_request(&uuid, command, &[])?;
    let stream = connect_transport_with_profile(
        (server, port),
        tls,
        sni,
        skip_cert_verify,
        transport,
        &request,
        dialer,
        false,
        tls_profile,
    )
    .await?;

    let response = if xudp.is_some() || !matches!(tls_profile, VlessTlsProfile::Default) {
        ResponseHeader::Deferred
    } else {
        ResponseHeader::Immediate
    };
    start_udp_session(stream, response, xudp).await
}

#[derive(Clone, Copy)]
enum ResponseHeader {
    Immediate,
    Deferred,
    /// The Vision stream consumes the VLESS response before removing padding.
    Vision,
}

async fn start_udp_session(
    mut stream: BoxedStream,
    response: ResponseHeader,
    xudp: Option<xudp::Encoder>,
) -> Result<Box<dyn UdpSession>> {
    if matches!(response, ResponseHeader::Immediate) {
        read_udp_response_header(&mut stream).await?;
    }

    let (reader, writer) = tokio::io::split(stream);
    let (sender, incoming) = mpsc::channel(UDP_CHANNEL_CAPACITY);
    let peer = xudp.as_ref().map(|encoder| encoder.peer);
    let task = tokio::spawn(async move {
        let mut reader = reader;
        let result = async {
            if matches!(response, ResponseHeader::Deferred) {
                read_udp_response_header(&mut reader).await?;
            }
            read_udp_frames(reader, &sender, peer).await
        }
        .await;
        if let Err(error) = result {
            let _ = sender.send(Err(error)).await;
        }
    });
    Ok(Box::new(VlessUdpSession {
        writer,
        incoming,
        task,
        xudp,
        frame: Vec::new(),
        write_failed: false,
    }))
}

struct VlessUdpSession {
    writer: tokio::io::WriteHalf<BoxedStream>,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    task: JoinHandle<()>,
    xudp: Option<xudp::Encoder>,
    frame: Vec<u8>,
    write_failed: bool,
}

#[async_trait]
impl UdpSession for VlessUdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let length = u16::try_from(payload.len()).map_err(|_| {
            ProxyError::Protocol(format!(
                "VLESS UDP payload is {} bytes, maximum is {}",
                payload.len(),
                u16::MAX
            ))
        })?;
        if self.write_failed {
            return Err(ProxyError::Protocol(
                "VLESS UDP stream has an incomplete write".into(),
            ));
        }
        self.frame.clear();
        if let Some(encoder) = &mut self.xudp {
            encoder.begin_datagram(&mut self.frame, length)?;
        }
        self.frame.extend_from_slice(&length.to_be_bytes());
        self.frame.extend_from_slice(payload);
        // A timeout or cancellation can leave a partial frame on the stream.
        self.write_failed = true;
        timeout(UDP_WRITE_TIMEOUT, async {
            self.writer.write_all(&self.frame).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| ProxyError::Timeout("VLESS UDP write timed out".to_string()))??;
        self.write_failed = false;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.incoming.recv().await {
            Some(result) => result,
            None => Err(ProxyError::Protocol("VLESS UDP session closed".to_string())),
        }
    }
}

impl Drop for VlessUdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_udp_frames(
    mut reader: impl AsyncRead + Unpin,
    sender: &mpsc::Sender<Result<Vec<u8>>>,
    peer: Option<SocketAddr>,
) -> Result<()> {
    loop {
        if let Some(peer) = peer
            && !xudp::read_metadata(&mut reader, peer).await?
        {
            continue;
        }
        let length = usize::from(reader.read_u16().await?);
        if length > MAX_UDP_DATAGRAM {
            return Err(ProxyError::Protocol(format!(
                "VLESS UDP reply exceeds {MAX_UDP_DATAGRAM} bytes"
            )));
        }
        let mut payload = vec![0; length];
        reader.read_exact(&mut payload).await?;
        if sender.send(Ok(payload)).await.is_err() {
            return Ok(());
        }
    }
}

async fn read_response_header<R>(reader: &mut R) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut version = [0u8; 1];
    reader.read_exact(&mut version).await?;
    if version[0] != 0x00 {
        return Err(ProxyError::Protocol(format!(
            "unexpected VLESS response version {}",
            version[0]
        )));
    }
    let mut addons_length = [0u8; 1];
    reader.read_exact(&mut addons_length).await?;
    let mut addons = vec![0u8; addons_length[0] as usize];
    reader.read_exact(&mut addons).await?;
    Ok(())
}

async fn read_udp_response_header(reader: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    timeout(RESPONSE_HEADER_TIMEOUT, read_response_header(reader))
        .await
        .map_err(|_| ProxyError::Connect("VLESS UDP handshake timed out".to_string()))?
}

async fn relay(
    server_side: tokio::io::DuplexStream,
    stream: BoxedStream,
    pooled: bool,
    lifetime: Lifetime,
) -> Result<()> {
    let (mut plain_read, mut plain_write) = split(server_side);
    let (mut remote_read, mut remote_write) = split(stream);

    let uplink = async {
        tokio::io::copy(&mut plain_read, &mut remote_write).await?;
        remote_write.shutdown().await?;
        Ok::<(), ProxyError>(())
    };

    let downlink = async {
        let response = read_response_header(&mut remote_read);
        if pooled {
            // The first logical stream to receive data triggers the outer
            // VLESS response, which can occur long after the pool is opened.
            response.await?;
        } else {
            timeout(RESPONSE_HEADER_TIMEOUT, response)
                .await
                .map_err(|_| {
                    ProxyError::Connect("VLESS response header timed out".to_string())
                })??;
        }
        tokio::io::copy(&mut remote_read, &mut plain_write).await?;
        plain_write.shutdown().await?;
        Ok::<(), ProxyError>(())
    };

    tokio::try_join!(uplink, lifetime.downlink(downlink))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetHost;

    #[tokio::test(start_paused = true)]
    async fn pooled_transport_accepts_a_delayed_response_header() {
        let (mut client, client_relay) = tokio::io::duplex(64);
        let (mut upstream, upstream_relay) = tokio::io::duplex(64);
        let relay = tokio::spawn(relay(
            client_relay,
            Box::new(upstream_relay),
            true,
            Lifetime::default(),
        ));

        tokio::time::sleep(RESPONSE_HEADER_TIMEOUT + Duration::from_secs(1)).await;
        upstream.write_all(b"\0\0reply").await.unwrap();
        let mut bytes = [0; 5];
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"reply");
        drop((client, upstream));
        relay.await.unwrap().unwrap();
    }

    #[test]
    fn encodes_vless_udp_request() {
        let target =
            Target::new(TargetHost::Domain("example.invalid".to_string()), 53).expect("target");
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let request = build_request(&parse_uuid(uuid).expect("uuid"), Command::Udp(&target), &[])
            .expect("request");
        assert_eq!(request[18], 0x02);
        assert_eq!(&request[19..21], &53u16.to_be_bytes());
        assert_eq!(request[21], 0x02);
    }

    #[test]
    fn encodes_vless_tcp_request() {
        let target =
            Target::new(TargetHost::Domain("example.invalid".to_string()), 443).expect("target");
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let request = build_request(&parse_uuid(uuid).expect("uuid"), Command::Tcp(&target), &[])
            .expect("request");
        assert_eq!(request[0], 0x00);
        assert_eq!(
            &request[1..17],
            Uuid::parse_str(uuid).expect("uuid").as_bytes()
        );
        assert_eq!(&request[17..19], &[0x00, 0x01]);
        assert_eq!(&request[19..21], &443u16.to_be_bytes());
        assert_eq!(request[21], 0x02);
        assert_eq!(request[22], "example.invalid".len() as u8);
        assert_eq!(&request[23..38], b"example.invalid");
    }

    #[test]
    fn encodes_vision_flow_addon_before_the_tcp_command() {
        let target = Target::parse_authority("127.0.0.1:443").unwrap();
        let request = build_request(&Uuid::nil(), Command::Tcp(&target), VISION_ADDON).unwrap();
        assert_eq!(&request[17..36], b"\x12\x0a\x10xtls-rprx-vision");
        assert_eq!(&request[36..], &[1, 1, 187, 1, 127, 0, 0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn profiled_udp_sends_before_a_delayed_response_header() {
        let (stream, mut peer) = tokio::io::duplex(16);
        let client = async {
            let mut session = start_udp_session(Box::new(stream), ResponseHeader::Deferred, None)
                .await
                .unwrap();
            session.send(b"ping").await.unwrap();
            assert_eq!(session.recv().await.unwrap(), b"pong");
        };
        let server = async {
            let mut bytes = [0; 6];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"\0\x04ping");
            peer.write_all(b"\0").await.unwrap();
            tokio::task::yield_now().await;
            peer.write_all(b"\0\0\x04pong").await.unwrap();
        };
        timeout(RESPONSE_HEADER_TIMEOUT, async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
    }
}
