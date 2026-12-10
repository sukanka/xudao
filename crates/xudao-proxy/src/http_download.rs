//! Bounded HTTP/1.1 downloads over a selected outbound stream.

use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, HOST, HeaderMap, LOCATION, TRANSFER_ENCODING,
};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Body;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::task::JoinSet;
use url::{Host, Origin, Position, Url};

use crate::{Dialer, Outbound, Target, TargetHost, tls::wrap_tls};

const PROVIDER_DEADLINE: Duration = Duration::from_secs(10);
const GEO_DEADLINE: Duration = Duration::from_secs(180);
const GEO_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 10;
const MAX_URL_BYTES: usize = 8192;
const MAX_RESPONSE_HEAD_BYTES: usize = 32 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    #[error("E_PROTECT: provider downloads cannot protect their sockets")]
    Protect,
    #[error("invalid HTTP download URL or request")]
    Request,
    #[error("failed to connect through the selected outbound")]
    Dial,
    #[error("failed to establish verified HTTPS to the provider origin")]
    Tls,
    #[error("invalid or incomplete HTTP response")]
    Http,
    #[error("HTTP status {0}")]
    Status(StatusCode),
    #[error("HTTP response exceeded the download size limit")]
    TooLarge,
    #[error("HTTP response used an unsupported content encoding")]
    Encoding,
    #[error("HTTP redirect is invalid, exceeds the limit, or leaves the original origin")]
    Redirect,
    #[error("HTTP download exceeded the ten-second deadline")]
    Timeout,
    #[error("Geo download exceeded its time limit")]
    GeoTimeout,
}

impl DownloadError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protect => "E_PROTECT",
            Self::Request => "invalid-routed-request",
            Self::Dial => "fetch-dial",
            Self::Tls => "fetch-tls",
            Self::Http => "fetch-http",
            Self::Status(_) => "fetch-http-status",
            Self::TooLarge => "fetch-too-large",
            Self::Encoding => "fetch-encoding",
            Self::Redirect => "fetch-redirect",
            Self::Timeout | Self::GeoTimeout => "fetch-timeout",
        }
    }
}

/// Fetch through one outbound. Redirects keep that outbound and stay within the
/// original origin, so request headers cannot follow a redirect to another site.
pub async fn get(
    outbound: &Outbound,
    dialer: &Dialer,
    url: Url,
    headers: &HeaderMap,
    max_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let policy = DownloadPolicy::Provider(url.origin());
    download(outbound, dialer, url, headers, max_bytes, policy).await
}

/// Geo requests carry no configured headers and can follow release-asset
/// redirects across origins. Each HTTPS hop verifies its own origin.
pub async fn get_geo(dialer: &Dialer, url: Url, max_bytes: u64) -> Result<Vec<u8>, DownloadError> {
    download(
        &Outbound::Direct,
        dialer,
        url,
        &HeaderMap::new(),
        max_bytes,
        DownloadPolicy::Geo,
    )
    .await
}

enum DownloadPolicy {
    Provider(Origin),
    Geo,
}

async fn download(
    outbound: &Outbound,
    dialer: &Dialer,
    mut url: Url,
    headers: &HeaderMap,
    max_bytes: u64,
    policy: DownloadPolicy,
) -> Result<Vec<u8>, DownloadError> {
    if !dialer.permits(xudao_common::net::SocketPath::ProviderDownload) {
        return Err(DownloadError::Protect);
    }
    let (original_origin, deadline, io_timeout, timeout_error) = match &policy {
        DownloadPolicy::Provider(origin) => (
            Some(origin),
            PROVIDER_DEADLINE,
            None,
            DownloadError::Timeout,
        ),
        DownloadPolicy::Geo => (
            None,
            GEO_DEADLINE,
            Some(GEO_IO_TIMEOUT),
            DownloadError::GeoTimeout,
        ),
    };
    let download = async {
        for hop in 0..=MAX_REDIRECTS {
            match request(outbound, dialer, &url, headers, max_bytes, io_timeout).await? {
                Response::Body(bytes) => return Ok(bytes),
                Response::Redirect(location) => {
                    if hop == MAX_REDIRECTS {
                        return Err(DownloadError::Redirect);
                    }
                    url = redirect_target(&url, &location, original_origin)?;
                }
            }
        }
        Err(DownloadError::Redirect)
    };
    tokio::time::timeout(deadline, download)
        .await
        .map_err(|_| timeout_error)?
}

fn redirect_target(
    url: &Url,
    location: &str,
    original_origin: Option<&Origin>,
) -> Result<Url, DownloadError> {
    let next = url.join(location).map_err(|_| DownloadError::Redirect)?;
    if !valid_url(&next)
        || original_origin.is_some_and(|origin| next.origin() != *origin)
        || (url.scheme() == "https" && next.scheme() != "https")
    {
        return Err(DownloadError::Redirect);
    }
    Ok(next)
}

fn valid_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.port_or_known_default().is_some_and(|port| port != 0)
        && url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty()
        && url.as_str().len() <= MAX_URL_BYTES
}

enum Response {
    Redirect(String),
    Body(Vec<u8>),
}

async fn with_io_timeout<T>(
    timeout: Option<Duration>,
    operation: impl Future<Output = T>,
) -> Result<T, DownloadError> {
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, operation)
            .await
            .map_err(|_| DownloadError::GeoTimeout),
        None => Ok(operation.await),
    }
}

async fn request(
    outbound: &Outbound,
    dialer: &Dialer,
    url: &Url,
    headers: &HeaderMap,
    max_bytes: u64,
    io_timeout: Option<Duration>,
) -> Result<Response, DownloadError> {
    if !valid_url(url) {
        return Err(DownloadError::Request);
    }
    let host = match url.host().ok_or(DownloadError::Request)? {
        Host::Domain(domain) => TargetHost::Domain(domain.to_owned()),
        Host::Ipv4(ip) => TargetHost::Ip(ip.into()),
        Host::Ipv6(ip) => TargetHost::Ip(ip.into()),
    };
    let port = url.port_or_known_default().ok_or(DownloadError::Request)?;
    let target = Target::new(host, port).map_err(|_| DownloadError::Request)?;
    let mut builder = Request::get(&url[Position::BeforePath..Position::AfterQuery]);
    if let Some(request_headers) = builder.headers_mut() {
        request_headers.clone_from(headers);
    }
    let request = builder
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(CONNECTION, "close")
        .header(ACCEPT_ENCODING, "identity")
        .body(Empty::<Bytes>::new())
        .map_err(|_| DownloadError::Request)?;

    let stream = outbound
        .connect(&target, dialer)
        .await
        .map_err(|error| match error {
            crate::ProxyError::Protect(_) => DownloadError::Protect,
            _ => DownloadError::Dial,
        })?;
    let stream = if url.scheme() == "https" {
        with_io_timeout(
            io_timeout,
            wrap_tls(
                url.host_str()
                    .ok_or(DownloadError::Request)?
                    .trim_matches(['[', ']']),
                stream,
                None,
                false,
                false,
            ),
        )
        .await?
        .map_err(|_| DownloadError::Tls)?
    } else {
        stream
    };
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_RESPONSE_HEAD_BYTES)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| DownloadError::Http)?;
    // Dropping the connection driver on any exit cancels outstanding I/O.
    let mut connection_task = JoinSet::new();
    connection_task.spawn(connection);
    let response = with_io_timeout(io_timeout, sender.send_request(request))
        .await?
        .map_err(|_| DownloadError::Http)?;

    let status = response.status();
    if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .filter(|location| {
                !location.is_empty()
                    && location.len() <= MAX_URL_BYTES
                    && !location.contains('\\')
                    && !location.bytes().any(|byte| byte.is_ascii_control())
            })
            .ok_or(DownloadError::Redirect)?;
        return Ok(Response::Redirect(location.to_owned()));
    }
    if !status.is_success() || status == StatusCode::PARTIAL_CONTENT {
        return Err(DownloadError::Status(status));
    }
    for value in response.headers().get_all(CONTENT_ENCODING) {
        if !value.as_bytes().eq_ignore_ascii_case(b"identity") {
            return Err(DownloadError::Encoding);
        }
    }
    let transfer_encoding = response.headers().get_all(TRANSFER_ENCODING);
    let mut transfer_encoding = transfer_encoding.iter();
    if let Some(value) = transfer_encoding.next()
        && (!value.as_bytes().eq_ignore_ascii_case(b"chunked")
            || transfer_encoding.next().is_some())
    {
        return Err(DownloadError::Encoding);
    }
    let mut body = response.into_body();
    if body.size_hint().lower() > max_bytes {
        return Err(DownloadError::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(frame) = with_io_timeout(io_timeout, body.frame()).await? {
        if let Ok(data) = frame.map_err(|_| DownloadError::Http)?.into_data() {
            if data.len() as u64 > max_bytes.saturating_sub(bytes.len() as u64) {
                return Err(DownloadError::TooLarge);
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Response::Body(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn geo_io_allows_progress_after_ten_seconds_but_bounds_stalls() {
        let progress = tokio::time::sleep(Duration::from_secs(11));
        assert!(
            with_io_timeout(Some(GEO_IO_TIMEOUT), progress)
                .await
                .is_ok()
        );
        assert!(matches!(
            with_io_timeout(Some(GEO_IO_TIMEOUT), std::future::pending::<()>()).await,
            Err(DownloadError::GeoTimeout)
        ));
    }

    #[test]
    fn geo_redirects_can_change_origin_with_verified_https() {
        let origin = Url::parse("https://releases.invalid/a.dat").expect("valid origin");
        let cdn = "https://cdn.invalid/release/a.dat";
        assert!(redirect_target(&origin, cdn, None).is_ok());
        assert!(redirect_target(&origin, cdn, Some(&origin.origin())).is_err());
        for unsafe_target in [
            "http://releases.invalid/a.dat",
            "http://cdn.invalid/a.dat",
            "file:///a.dat",
            "https://user@cdn.invalid/a.dat",
        ] {
            assert!(redirect_target(&origin, unsafe_target, None).is_err());
        }
        assert!(redirect_target(&origin, "/b.dat", Some(&origin.origin())).is_ok());
    }
}
