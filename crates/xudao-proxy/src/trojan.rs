use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::BoxedStream;
use crate::address::encode_socks_addr;
use crate::error::Result;
use crate::outbound::connect_host;
use crate::target::Target;
use crate::tls::wrap_tls;

pub(crate) async fn connect(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    target: &Target,
    mark: Option<u32>,
) -> Result<BoxedStream> {
    let tcp = connect_host(server, port, mark).await?;
    let mut stream = wrap_tls(server, tcp, sni, skip_cert_verify).await?;

    let password_hash = hex::encode(Sha224::digest(password.as_bytes()));
    let mut request = Vec::with_capacity(64);
    request.extend_from_slice(password_hash.as_bytes());
    request.extend_from_slice(b"\r\n");
    request.push(0x01); // CONNECT
    encode_socks_addr(target, &mut request)?;
    request.extend_from_slice(b"\r\n");

    stream.write_all(&request).await?;
    Ok(stream)
}
