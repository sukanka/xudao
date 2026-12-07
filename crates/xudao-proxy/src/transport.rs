use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::Result;
use crate::tls::wrap_tls;
use crate::ws::{self, WsOptions};

/// Build the TCP/TLS/WebSocket transport stack for an outbound.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_transport(
    server: &str,
    port: u16,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    websocket: Option<&WsOptions>,
    dialer: &Dialer,
) -> Result<BoxedStream> {
    let tcp = dialer.connect_proxy_server(server, port).await?;
    let mut stream: BoxedStream = if tls {
        let tls_name = ws::tls_server_name(sni, websocket);
        wrap_tls(server, tcp, tls_name, skip_cert_verify).await?
    } else {
        Box::new(tcp)
    };

    if let Some(options) = websocket {
        stream = Box::new(ws::connect(stream, options, server).await?);
    }
    Ok(stream)
}
