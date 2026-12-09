use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::task::JoinHandle;

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::Result;
use crate::http2;
use crate::tls::wrap_tls;
use crate::ws::{self, WsOptions};
use xudao_common::http2::Http2Options;

/// A proxied TCP stream and, for protocols with a duplex codec, its relay.
pub(crate) struct ProxyTransport {
    pub io: BoxedStream,
    pub relay: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StreamTransport {
    #[default]
    Tcp,
    WebSocket(WsOptions),
    Http2(Http2Options),
}

/// Build the transport stack for an outbound.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_transport(
    server: &str,
    port: u16,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    transport: &StreamTransport,
    dialer: &Dialer,
    keepalive: bool,
) -> Result<BoxedStream> {
    let request = match transport {
        StreamTransport::Http2(options) => Some((
            http2::request(options, server, port, sni, tls)?,
            matches!(options, Http2Options::Grpc(_)),
        )),
        _ => None,
    };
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
    let stream: BoxedStream = if tls {
        let tls_name = match transport {
            StreamTransport::WebSocket(options) => ws::tls_server_name(sni, Some(options)),
            _ => sni,
        };
        wrap_tls(server, tcp, tls_name, skip_cert_verify, request.is_some()).await?
    } else {
        Box::new(tcp)
    };

    if let Some((request, grpc)) = request {
        return http2::connect(stream, request, grpc).await;
    }
    if let StreamTransport::WebSocket(options) = transport {
        return Ok(Box::new(ws::connect(stream, options, server).await?));
    }
    Ok(stream)
}
