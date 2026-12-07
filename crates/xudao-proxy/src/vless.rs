use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, split};
use tokio::time::timeout;
use uuid::Uuid;

use crate::BoxedStream;
use crate::address::encode_port_then_addr;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::transport::connect_transport;
use crate::ws::WsOptions;

const DUPLEX_BUFFER: usize = 64 * 1024;
const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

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
) -> Result<BoxedStream> {
    let request = build_request(uuid, target)?;
    let mut stream =
        connect_transport(server, port, tls, sni, skip_cert_verify, websocket, dialer).await?;
    stream.write_all(&request).await?;

    let (plain, server_side) = tokio::io::duplex(DUPLEX_BUFFER);
    tokio::spawn(async move {
        if let Err(error) = relay(server_side, stream).await {
            tracing::debug!(%error, "VLESS stream closed with error");
        }
    });
    Ok(Box::new(plain))
}

fn build_request(uuid: &str, target: &Target) -> Result<Vec<u8>> {
    let uuid = Uuid::parse_str(uuid)
        .map_err(|error| ProxyError::Protocol(format!("invalid VLESS UUID: {error}")))?;

    let mut request = Vec::with_capacity(32);
    request.push(0x00); // version
    request.extend_from_slice(uuid.as_bytes());
    request.push(0x00); // addons length
    request.push(0x01); // TCP command
    encode_port_then_addr(target, &mut request)?;
    Ok(request)
}

async fn relay(server_side: tokio::io::DuplexStream, stream: BoxedStream) -> Result<()> {
    let (mut plain_read, mut plain_write) = split(server_side);
    let (mut remote_read, mut remote_write) = split(stream);

    let uplink = async {
        tokio::io::copy(&mut plain_read, &mut remote_write).await?;
        remote_write.shutdown().await?;
        Ok::<(), ProxyError>(())
    };

    let downlink = async {
        let response_header = timeout(RESPONSE_HEADER_TIMEOUT, async {
            let mut version = [0u8; 1];
            remote_read.read_exact(&mut version).await?;
            let mut addons_length = [0u8; 1];
            remote_read.read_exact(&mut addons_length).await?;
            let mut addons = vec![0u8; addons_length[0] as usize];
            remote_read.read_exact(&mut addons).await?;
            Ok::<u8, ProxyError>(version[0])
        })
        .await
        .map_err(|_| ProxyError::Connect("VLESS response header timed out".to_string()))??;
        if response_header != 0x00 {
            return Err(ProxyError::Protocol(format!(
                "unexpected VLESS response version {response_header}"
            )));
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

    #[test]
    fn encodes_vless_tcp_request() {
        let target =
            Target::new(TargetHost::Domain("example.invalid".to_string()), 443).expect("target");
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let request = build_request(uuid, &target).expect("request");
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
