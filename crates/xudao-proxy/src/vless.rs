use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, split};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

use crate::BoxedStream;
use crate::address::encode_port_then_addr;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::transport::{ProxyTransport, connect_transport};
use crate::udp::{MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UdpSession};
use crate::ws::WsOptions;

const DUPLEX_BUFFER: usize = 64 * 1024;
const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

// VLESS takes both the TLS switch and the verification override; grouping them
// would only add an allocation-free wrapper without improving clarity.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    server: &str,
    port: u16,
    uuid: &str,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    websocket: Option<&WsOptions>,
    target: &Target,
    dialer: &Dialer,
    pooled: bool,
) -> Result<ProxyTransport> {
    let request = build_request(uuid, target, 0x01)?;
    let mut stream = connect_transport(
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        websocket,
        dialer,
        pooled,
    )
    .await?;
    stream.write_all(&request).await?;

    let (plain, server_side) = tokio::io::duplex(DUPLEX_BUFFER);
    let relay = tokio::spawn(async move {
        if let Err(error) = relay(server_side, stream, pooled).await {
            tracing::debug!(%error, "VLESS stream closed with error");
        }
    });
    Ok(ProxyTransport {
        io: Box::new(plain),
        relay: Some(relay),
    })
}

fn build_request(uuid: &str, target: &Target, command: u8) -> Result<Vec<u8>> {
    let uuid = Uuid::parse_str(uuid)
        .map_err(|error| ProxyError::Protocol(format!("invalid VLESS UUID: {error}")))?;

    let mut request = Vec::with_capacity(32);
    request.push(0x00); // version
    request.extend_from_slice(uuid.as_bytes());
    request.push(0x00); // addons length
    request.push(command);
    encode_port_then_addr(target, &mut request)?;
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
    websocket: Option<&WsOptions>,
    target: &Target,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let request = build_request(uuid, target, 0x02)?;
    let mut stream = connect_transport(
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        websocket,
        dialer,
        false,
    )
    .await?;

    timeout(RESPONSE_HEADER_TIMEOUT, async {
        stream.write_all(&request).await?;
        read_response_header(&mut stream).await
    })
    .await
    .map_err(|_| ProxyError::Connect("VLESS UDP handshake timed out".to_string()))??;

    let (reader, writer) = tokio::io::split(stream);
    let (sender, incoming) = mpsc::channel(UDP_CHANNEL_CAPACITY);
    let task = tokio::spawn(read_udp_frames(reader, sender));
    Ok(Box::new(VlessUdpSession {
        writer,
        incoming,
        task,
    }))
}

struct VlessUdpSession {
    writer: tokio::io::WriteHalf<BoxedStream>,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    task: JoinHandle<()>,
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
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        timeout(UDP_WRITE_TIMEOUT, self.writer.write_all(&frame))
            .await
            .map_err(|_| ProxyError::Timeout("VLESS UDP write timed out".to_string()))??;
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

async fn read_udp_frames<R>(mut reader: R, sender: mpsc::Sender<Result<Vec<u8>>>)
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut length = [0u8; 2];
        match reader.read_exact(&mut length).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return,
            Err(error) => {
                let _ = sender.send(Err(error.into())).await;
                return;
            }
        }
        let length = u16::from_be_bytes(length) as usize;
        if length > MAX_UDP_DATAGRAM {
            let _ = sender
                .send(Err(ProxyError::Protocol(format!(
                    "VLESS UDP reply is {length} bytes, maximum is {MAX_UDP_DATAGRAM}"
                ))))
                .await;
            return;
        }
        let mut payload = vec![0u8; length];
        if let Err(error) = reader.read_exact(&mut payload).await {
            let _ = sender.send(Err(error.into())).await;
            return;
        }
        if sender.send(Ok(payload)).await.is_err() {
            return;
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

async fn relay(
    server_side: tokio::io::DuplexStream,
    stream: BoxedStream,
    pooled: bool,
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

    tokio::try_join!(uplink, downlink)?;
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
        let relay = tokio::spawn(relay(client_relay, Box::new(upstream_relay), true));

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
        let request = build_request(uuid, &target, 0x02).expect("request");
        assert_eq!(request[18], 0x02);
        assert_eq!(&request[19..21], &53u16.to_be_bytes());
        assert_eq!(request[21], 0x02);
    }

    #[test]
    fn encodes_vless_tcp_request() {
        let target =
            Target::new(TargetHost::Domain("example.invalid".to_string()), 443).expect("target");
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let request = build_request(uuid, &target, 0x01).expect("request");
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
}
