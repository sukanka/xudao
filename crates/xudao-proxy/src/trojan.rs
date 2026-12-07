use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::BoxedStream;
use crate::address::encode_socks_addr;
use crate::dialer::Dialer;
use crate::error::Result;
use crate::target::Target;
use crate::transport::connect_transport;
use crate::ws::WsOptions;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    websocket: Option<&WsOptions>,
    target: &Target,
    dialer: &Dialer,
) -> Result<BoxedStream> {
    let request = build_request(password, target)?;
    let mut stream =
        connect_transport(server, port, true, sni, skip_cert_verify, websocket, dialer).await?;
    stream.write_all(&request).await?;
    Ok(stream)
}

fn build_request(password: &str, target: &Target) -> Result<Vec<u8>> {
    let password_hash = hex::encode(Sha224::digest(password.as_bytes()));
    let mut request = Vec::with_capacity(64);
    request.extend_from_slice(password_hash.as_bytes());
    request.extend_from_slice(b"\r\n");
    request.push(0x01); // CONNECT
    encode_socks_addr(target, &mut request)?;
    request.extend_from_slice(b"\r\n");
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetHost;

    #[test]
    fn encodes_trojan_connect_request() {
        let target =
            Target::new(TargetHost::Domain("example.invalid".to_string()), 8443).expect("target");
        let request = build_request("fixture-password", &target).expect("request");
        let hash = hex::encode(Sha224::digest(b"fixture-password"));
        assert_eq!(&request[..56], hash.as_bytes());
        assert_eq!(&request[56..58], b"\r\n");
        assert_eq!(request[58], 0x01);
        assert_eq!(request[59], 0x03);
        assert_eq!(request[60], "example.invalid".len() as u8);
        assert_eq!(&request[61..76], b"example.invalid");
        assert_eq!(&request[76..78], &8443u16.to_be_bytes());
        assert_eq!(&request[78..80], b"\r\n");
    }
}
