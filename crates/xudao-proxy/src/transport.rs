use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::task::JoinHandle;

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::Result;
use crate::tls::wrap_tls;
use crate::ws::{self, WsOptions};

/// A proxied TCP stream and, for protocols with a duplex codec, its relay.
pub(crate) struct ProxyTransport {
    pub io: BoxedStream,
    pub relay: Option<JoinHandle<()>>,
}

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
    keepalive: bool,
) -> Result<BoxedStream> {
    let tcp = dialer.connect_proxy_server(server, port).await?;
    if keepalive {
        let socket = SockRef::from(&tcp);
        socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(15))
                .with_interval(Duration::from_secs(10))
                .with_retries(3),
        )?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.set_tcp_user_timeout(Some(Duration::from_secs(45)))?;
    }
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
