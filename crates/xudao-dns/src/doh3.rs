use std::future::poll_fn;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::header::{ACCEPT, CONTENT_TYPE};
use quinn::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig};

use crate::error::DnsError;

const DNS_HEADER_LEN: usize = 12;
const MAX_MESSAGE_LEN: usize = u16::MAX as usize;
/// DoH response body cap shared with the HTTP/1.1 transport.
pub(crate) const MAX_DOH_BODY_BYTES: usize = 64 * 1024;
/// The reference client keeps DoH response headers small.
const MAX_FIELD_SECTION_BYTES: u64 = 16 * 1024;
/// H3 needs the bidirectional request stream plus its unidirectional control
/// and QPACK streams. One query per connection mirrors DoQ.
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 1;
const MAX_CONCURRENT_UNI_STREAMS: u32 = 16;
const STREAM_RECEIVE_WINDOW: u32 = 128 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 256 * 1024;
const SEND_WINDOW: u64 = 128 * 1024;

/// Build the QUIC client configuration for HTTP/3 DoH.
pub(crate) fn client_config(
    tls: Arc<rustls::ClientConfig>,
) -> Result<quinn::ClientConfig, NoInitialCipherSuite> {
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_CONCURRENT_BIDI_STREAMS.into())
        .max_concurrent_uni_streams(MAX_CONCURRENT_UNI_STREAMS.into())
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .send_window(SEND_WINDOW)
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Exchange one DNS query over HTTP/3 on an established QUIC connection.
///
/// The caller owns the connection and its lifetime, matching the DoQ
/// transport: every uncached query opens one connection and one HTTP/3 request.
pub(crate) async fn exchange(
    connection: &quinn::Connection,
    authority: &str,
    path: &str,
    wire: &[u8],
) -> Result<Vec<u8>, DnsError> {
    if !(DNS_HEADER_LEN..=MAX_MESSAGE_LEN).contains(&wire.len()) {
        return Err(DnsError::Invalid(format!(
            "DoH3 request length must be between {DNS_HEADER_LEN} and {MAX_MESSAGE_LEN} bytes"
        )));
    }
    let uri = format!("https://{authority}{path}")
        .parse::<http::Uri>()
        .map_err(|error| DnsError::Invalid(format!("invalid DoH3 request URI: {error}")))?;
    let mut builder = h3::client::builder();
    builder.max_field_section_size(MAX_FIELD_SECTION_BYTES);
    let (mut driver, mut send_request) = builder
        .build(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|error| {
            // Negotiated `h3` but failed the HTTP/3 settings exchange: a
            // transport failure the HTTP/1.1 path may still serve.
            DnsError::Upstream {
                context: "opening the HTTP/3 connection failed".to_string(),
                source: Box::new(error),
                temporary: true,
            }
        })?;
    let exchange = async {
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(ACCEPT, "application/dns-message")
            .header(CONTENT_TYPE, "application/dns-message")
            .body(())
            .map_err(|error| {
                DnsError::Invalid(format!("building the DoH3 request failed: {error}"))
            })?;
        let mut stream =
            send_request
                .send_request(request)
                .await
                .map_err(|error| DnsError::Upstream {
                    context: "sending the DoH3 request failed".to_string(),
                    source: Box::new(error),
                    temporary: true,
                })?;
        stream
            .send_data(Bytes::copy_from_slice(wire))
            .await
            .map_err(|error| DnsError::Upstream {
                context: "writing the DoH3 query failed".to_string(),
                source: Box::new(error),
                temporary: true,
            })?;
        stream.finish().await.map_err(|error| DnsError::Upstream {
            context: "finishing the DoH3 query failed".to_string(),
            source: Box::new(error),
            temporary: true,
        })?;
        let response = stream
            .recv_response()
            .await
            .map_err(|error| DnsError::Upstream {
                context: "reading DoH3 response headers failed".to_string(),
                source: Box::new(error),
                temporary: true,
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(DnsError::Resolve(format!(
                "DoH3 server returned HTTP status {status}"
            )));
        }
        let mut body = Vec::new();
        while let Some(mut chunk) =
            stream
                .recv_data()
                .await
                .map_err(|error| DnsError::Upstream {
                    context: "reading the DoH3 response failed".to_string(),
                    source: Box::new(error),
                    temporary: true,
                })?
        {
            while chunk.has_remaining() {
                let bytes = chunk.chunk();
                if body.len() + bytes.len() > MAX_DOH_BODY_BYTES {
                    return Err(DnsError::Invalid(format!(
                        "DoH3 response body exceeds {MAX_DOH_BODY_BYTES} bytes"
                    )));
                }
                let len = bytes.len();
                body.extend_from_slice(bytes);
                chunk.advance(len);
            }
        }
        Ok(body)
    };
    // HTTP/3 control and QPACK state only advances while the connection
    // driver is polled, so drive it with the request and response.
    let drive = poll_fn(|cx| driver.poll_close(cx));
    tokio::pin!(exchange);
    tokio::pin!(drive);
    tokio::select! {
        biased;
        result = &mut exchange => result,
        _ = &mut drive => Err(DnsError::Unavailable(
            "the HTTP/3 connection closed before the DoH3 response completed".to_string(),
        )),
    }
}
