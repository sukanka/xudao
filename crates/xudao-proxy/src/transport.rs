use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xudao_common::http_transport::{Http2Options, HttpCamouflageOptions};

use crate::BoxedStream;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::tls::wrap_tls;
use crate::ws::{self, WsOptions};
use crate::{http_camouflage, http2};

const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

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
    HttpCamouflage(HttpCamouflageOptions),
    Http2(Http2Options),
}

/// Build the transport stack and send the first proxy write.
/// HTTP camouflage puts that write in its HTTP/1.1 request body.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_transport(
    (server, port): (&str, u16),
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    transport: &StreamTransport,
    handshake: &[u8],
    dialer: &Dialer,
    keepalive: bool,
) -> Result<BoxedStream> {
    let request = match transport {
        StreamTransport::Http2(options) => Some((
            http2::request(options, server, port, sni)?,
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
    let mut stream: BoxedStream = match transport {
        StreamTransport::HttpCamouflage(options) => {
            return timeout(
                HANDSHAKE_WRITE_TIMEOUT,
                http_camouflage::connect(stream, options, server, handshake),
            )
            .await
            .map_err(|_| {
                ProxyError::Timeout("HTTP camouflage handshake write timed out".into())
            })?;
        }
        StreamTransport::WebSocket(options) => {
            Box::new(ws::connect(stream, options, server).await?)
        }
        _ => match request {
            Some((request, grpc)) => http2::connect(stream, request, grpc).await?,
            None => stream,
        },
    };
    if !handshake.is_empty() {
        timeout(HANDSHAKE_WRITE_TIMEOUT, stream.write_all(handshake))
            .await
            .map_err(|_| ProxyError::Timeout("proxy request header write timed out".into()))??;
    }
    Ok(stream)
}
