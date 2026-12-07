use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::BoxedStream;
use crate::address::encode_vless_addr;
use crate::error::{ProxyError, Result};
use crate::outbound::connect_host;
use crate::target::Target;
use crate::tls::wrap_tls;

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
    target: &Target,
    mark: Option<u32>,
) -> Result<BoxedStream> {
    let tcp = connect_host(server, port, mark).await?;
    let mut stream = if tls {
        wrap_tls(server, tcp, sni, skip_cert_verify).await?
    } else {
        Box::new(tcp)
    };

    let uuid = Uuid::parse_str(uuid)
        .map_err(|error| ProxyError::Protocol(format!("invalid VLESS UUID: {error}")))?;

    let mut request = Vec::with_capacity(32);
    request.push(0x01); // version
    request.extend_from_slice(uuid.as_bytes());
    request.push(0x00); // addons length
    request.push(0x01); // TCP command
    encode_vless_addr(target, &mut request)?;

    stream.write_all(&request).await?;
    Ok(stream)
}
