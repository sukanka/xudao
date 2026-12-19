//! Bounded HTTP/1.1 downloads over a selected outbound stream.

use std::error::Error as _;
use std::io;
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
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use url::{Host, Origin, Position, Url};
use xudao_common::net::{IpFamily, is_transient_connection_error};
use xudao_common::subscription::{ProviderDownload, parse_subscription_userinfo};

use crate::{BoxedStream, Dialer, Outbound, ProxyError, Target, TargetHost, tls::wrap_tls};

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
    #[error("transport unavailable through the selected outbound")]
    Transport,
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
    /// Whether a cold managed geo download failed because the origin was unavailable.
    pub fn can_defer_geo(&self) -> bool {
        match self {
            Self::Dial | Self::Transport | Self::Timeout | Self::GeoTimeout => true,
            // A 206 is a successful response with an unusable partial database.
            Self::Status(status) => !status.is_success(),
            _ => false,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Protect => "E_PROTECT",
            Self::Request => "invalid-routed-request",
            Self::Dial => "fetch-dial",
            Self::Transport => "fetch-transport",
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
    get_provider(outbound, dialer, url, headers, max_bytes)
        .await
        .map(|download| download.body)
}

/// Fetch a provider through one outbound and keep subscription metadata from
/// the final response.
pub async fn get_provider(
    outbound: &Outbound,
    dialer: &Dialer,
    url: Url,
    headers: &HeaderMap,
    max_bytes: u64,
) -> Result<ProviderDownload, DownloadError> {
    let policy = DownloadPolicy::Provider(url.origin());
    download(outbound, dialer, url, headers, max_bytes, policy).await
}

/// Fetch a geo database directly using the supplied dialer.
pub async fn get_geo(dialer: &Dialer, url: Url, max_bytes: u64) -> Result<Vec<u8>, DownloadError> {
    get_geo_via(&Outbound::Direct, dialer, url, max_bytes).await
}

/// Fetch a geo database through the same outbound on every hop. Geo requests
/// carry no configured headers and can follow cross-origin release redirects.
/// Each HTTPS hop verifies its own origin.
pub async fn get_geo_via(
    outbound: &Outbound,
    dialer: &Dialer,
    url: Url,
    max_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    download(
        outbound,
        dialer,
        url,
        &HeaderMap::new(),
        max_bytes,
        DownloadPolicy::Geo,
    )
    .await
    .map(|download| download.body)
}

enum DownloadPolicy {
    Provider(Origin),
    Geo,
}

impl DownloadPolicy {
    fn io_timeout(&self) -> Option<Duration> {
        match self {
            Self::Provider(_) => None,
            Self::Geo => Some(GEO_IO_TIMEOUT),
        }
    }

    fn timeout_error(&self) -> DownloadError {
        match self {
            Self::Provider(_) => DownloadError::Timeout,
            Self::Geo => DownloadError::GeoTimeout,
        }
    }
}

async fn download(
    outbound: &Outbound,
    dialer: &Dialer,
    mut url: Url,
    headers: &HeaderMap,
    max_bytes: u64,
    policy: DownloadPolicy,
) -> Result<ProviderDownload, DownloadError> {
    if !dialer.permits(xudao_common::net::SocketPath::ProviderDownload) {
        return Err(DownloadError::Protect);
    }
    let (original_origin, budget) = match &policy {
        DownloadPolicy::Provider(origin) => (Some(origin), PROVIDER_DEADLINE),
        DownloadPolicy::Geo => (None, GEO_DEADLINE),
    };
    let deadline = Instant::now() + budget;
    for hop in 0..=MAX_REDIRECTS {
        if Instant::now() >= deadline {
            return Err(policy.timeout_error());
        }
        match request(
            outbound, dialer, &url, headers, max_bytes, &policy, deadline,
        )
        .await?
        {
            Response::Body(download) => return Ok(download),
            Response::Redirect(location) => {
                if hop == MAX_REDIRECTS {
                    return Err(DownloadError::Redirect);
                }
                url = redirect_target(&url, &location, original_origin)?;
            }
        }
    }
    Err(DownloadError::Redirect)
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
    Body(ProviderDownload),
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

fn dial_error(error: ProxyError) -> DownloadError {
    match error {
        ProxyError::Protect(_) => DownloadError::Protect,
        error if error.is_transient_transport() => DownloadError::Transport,
        _ => DownloadError::Dial,
    }
}

fn tls_error(error: ProxyError) -> DownloadError {
    match error {
        ProxyError::Protect(_) => DownloadError::Protect,
        error if error.is_transient_transport() => DownloadError::Transport,
        _ => DownloadError::Tls,
    }
}

fn http_error(error: hyper::Error, policy: &DownloadPolicy, before_headers: bool) -> DownloadError {
    let geo = matches!(policy, DownloadPolicy::Geo);
    if geo && error.is_parse() {
        return DownloadError::Http;
    }
    // A peer can close before sending a response. Once headers arrive, a
    // premature EOF can mean invalid body framing and must fail validation.
    if geo && before_headers && (error.is_incomplete_message() || error.is_closed()) {
        return DownloadError::Transport;
    }
    let mut cause = error.source();
    while let Some(source) = cause {
        if let Some(io) = source.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::TimedOut {
                return DownloadError::Timeout;
            }
            if geo
                && (is_transient_connection_error(io.kind())
                    || (before_headers && io.kind() == io::ErrorKind::UnexpectedEof))
            {
                return DownloadError::Transport;
            }
        }
        cause = source.source();
    }
    if error.is_timeout() {
        DownloadError::Timeout
    } else {
        DownloadError::Http
    }
}

async fn direct_https<F>(
    dialer: &Dialer,
    host: &str,
    port: u16,
    deadline: Instant,
    verify: impl Fn(TcpStream) -> F,
) -> Result<BoxedStream, DownloadError>
where
    F: Future<Output = crate::Result<BoxedStream>>,
{
    let verify = &verify;
    // Bound each attempt so a pending family cannot hide the completed result.
    let connect = |family| async move {
        timeout_at(deadline, async {
            let Some(stream) = dialer
                .connect_direct_family(host, port, family)
                .await
                .map_err(dial_error)?
            else {
                return Ok(None);
            };
            verify(stream).await.map(Some).map_err(tls_error)
        })
        .await
        .unwrap_or(Err(DownloadError::Timeout))
    };
    // A transparent listener may accept TCP before it can reach the origin.
    // Keep both families eligible until one verifies TLS. Only the winner sends HTTP.
    let ipv4 = connect(IpFamily::V4);
    let ipv6 = connect(IpFamily::V6);
    tokio::pin!(ipv4, ipv6);
    let (first, remaining) = tokio::select! {
        result = &mut ipv4 => (result, ipv6),
        result = &mut ipv6 => (result, ipv4),
    };
    match first {
        Ok(Some(stream)) => Ok(stream),
        Err(DownloadError::Protect) => Err(DownloadError::Protect),
        first => match remaining.await {
            Ok(Some(stream)) => Ok(stream),
            second => Err(family_error(first.err(), second.err())),
        },
    }
}

fn family_error(first: Option<DownloadError>, second: Option<DownloadError>) -> DownloadError {
    use DownloadError::*;
    match (first, second) {
        (_, Some(Protect)) | (Some(Protect), _) => Protect,
        (_, Some(Tls)) | (Some(Tls), _) => Tls,
        (_, Some(Dial)) | (Some(Dial), _) | (None, None) => Dial,
        (_, Some(Timeout)) | (Some(Timeout), _) => Timeout,
        (Some(error), _) | (_, Some(error)) => error,
    }
}

async fn request(
    outbound: &Outbound,
    dialer: &Dialer,
    url: &Url,
    headers: &HeaderMap,
    max_bytes: u64,
    policy: &DownloadPolicy,
    deadline: Instant,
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

    let stream = if let (DownloadPolicy::Provider(_), Outbound::Direct, "https", Some(host)) =
        (policy, outbound, url.scheme(), target.domain())
    {
        direct_https(dialer, host, port, deadline, |stream| {
            wrap_tls(host, stream, None, false, false)
        })
        .await?
    } else {
        timeout_at(deadline, async {
            let stream = outbound.connect(&target, dialer).await.map_err(|error| {
                match (policy, &error) {
                    (DownloadPolicy::Geo, ProxyError::Tls(..)) => tls_error(error),
                    _ => dial_error(error),
                }
            })?;
            if url.scheme() != "https" {
                return Ok(stream);
            }
            let host = url
                .host_str()
                .ok_or(DownloadError::Request)?
                .trim_matches(['[', ']']);
            with_io_timeout(
                policy.io_timeout(),
                wrap_tls(host, stream, None, false, false),
            )
            .await?
            .map_err(tls_error)
        })
        .await
        .map_err(|_| policy.timeout_error())??
    };

    if Instant::now() >= deadline {
        return Err(policy.timeout_error());
    }
    timeout_at(
        deadline,
        exchange_request(stream, request, max_bytes, policy),
    )
    .await
    .map_err(|_| policy.timeout_error())?
}

async fn exchange_request(
    stream: BoxedStream,
    request: Request<Empty<Bytes>>,
    max_bytes: u64,
    policy: &DownloadPolicy,
) -> Result<Response, DownloadError> {
    let io_timeout = policy.io_timeout();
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
        .map_err(|error| http_error(error, policy, true))?;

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
    let subscription_info = match policy {
        DownloadPolicy::Provider(_) => response
            .headers()
            .get("subscription-userinfo")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_subscription_userinfo),
        DownloadPolicy::Geo => None,
    };
    let mut body = response.into_body();
    if body.size_hint().lower() > max_bytes {
        return Err(DownloadError::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(frame) = with_io_timeout(io_timeout, body.frame()).await? {
        if let Ok(data) = frame
            .map_err(|error| http_error(error, policy, false))?
            .into_data()
        {
            if data.len() as u64 > max_bytes.saturating_sub(bytes.len() as u64) {
                return Err(DownloadError::TooLarge);
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Response::Body(ProviderDownload {
        body: bytes,
        subscription_info,
    }))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    #[test]
    fn only_geo_availability_failures_can_be_deferred() {
        use DownloadError::*;
        for error in [
            Dial,
            Transport,
            Timeout,
            GeoTimeout,
            Status(StatusCode::NOT_FOUND),
            Status(StatusCode::SERVICE_UNAVAILABLE),
        ] {
            assert!(error.can_defer_geo(), "{error:?}");
        }
        for error in [
            Protect,
            Request,
            Tls,
            Http,
            Status(StatusCode::PARTIAL_CONTENT),
            TooLarge,
            Encoding,
            Redirect,
        ] {
            assert!(!error.can_defer_geo(), "{error:?}");
        }
    }

    #[test]
    fn empty_direct_family_preserves_refusal_but_never_overrides_hard_errors() {
        use DownloadError::*;
        let refused = || dial_error(io::Error::from(io::ErrorKind::ConnectionRefused).into());
        assert!(matches!(family_error(None, Some(refused())), Transport));
        assert!(matches!(family_error(Some(refused()), None), Transport));
        assert!(matches!(family_error(Some(refused()), Some(Tls)), Tls));
        assert!(matches!(family_error(Some(Tls), Some(Timeout)), Tls));
        assert!(matches!(
            family_error(Some(refused()), Some(Protect)),
            Protect
        ));
        assert!(matches!(family_error(Some(Dial), Some(refused())), Dial));
        assert!(matches!(family_error(None, None), Dial));
        assert!(matches!(
            dial_error(ProxyError::Connect("DNS failure".into())),
            Dial
        ));
        assert!(matches!(
            dial_error(ProxyError::Protocol("handshake failure".into())),
            Dial
        ));
    }

    const HOST: &str = "subscription.test";

    struct Loopback {
        ipv6: bool,
        stall_ipv6: bool,
    }

    #[async_trait::async_trait]
    impl crate::HostResolver for Loopback {
        async fn resolve_proxy_server(&self, _: &str) -> crate::Result<Vec<IpAddr>> {
            panic!("a DIRECT origin must use direct DNS")
        }

        async fn resolve_direct(&self, host: &str) -> crate::Result<Vec<IpAddr>> {
            assert_eq!(host, HOST);
            let mut addresses = vec![Ipv4Addr::LOCALHOST.into()];
            addresses.extend(self.ipv6.then_some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
            Ok(addresses)
        }

        async fn resolve_direct_family(
            &self,
            host: &str,
            family: IpFamily,
        ) -> crate::Result<Vec<IpAddr>> {
            if self.stall_ipv6 && family == IpFamily::V6 {
                return std::future::pending().await;
            }
            let mut addresses = self.resolve_direct(host).await?;
            addresses.retain(|address| family.matches(*address));
            Ok(addresses)
        }
    }

    fn tls_peer() -> (TlsAcceptor, TlsConnector) {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).expect("certificate");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(cert.cert.der().clone())
            .expect("test trust anchor");
        let server = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                cert.key_pair.serialize_der().try_into().expect("key"),
            )
            .expect("server certificate");
        let client = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        (
            TlsAcceptor::from(Arc::new(server)),
            TlsConnector::from(Arc::new(client)),
        )
    }

    async fn verify_peer(connector: &TlsConnector, tcp: TcpStream) -> crate::Result<BoxedStream> {
        let name = HOST.try_into().expect("server name");
        Ok(Box::new(connector.connect(name, tcp).await?))
    }

    #[tokio::test]
    async fn direct_https_completes_on_ipv6_after_ipv4_accepts_and_stalls_at_tls() {
        let ipv4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("IPv4 listener");
        let port = ipv4.local_addr().expect("port").port();
        let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .expect("IPv6 listener");
        let (acceptor, connector) = tls_peer();
        let (hello_sent, hello_seen) = tokio::sync::oneshot::channel();
        let stalled = async {
            let (mut stream, _) = ipv4.accept().await.expect("IPv4 accept");
            assert_eq!(stream.read_u8().await.expect("TLS handshake record"), 22);
            hello_sent.send(()).expect("IPv6 still eligible");
            tokio::io::copy(&mut stream, &mut tokio::io::sink())
                .await
                .expect("losing socket closed");
        };
        let healthy = async {
            let (stream, _) = ipv6.accept().await.expect("IPv6 accept");
            hello_seen.await.expect("IPv4 started TLS first");
            let mut tls = acceptor.accept(stream).await.expect("IPv6 TLS");
            assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
            let mut method = [0; 3];
            tls.read_exact(&mut method)
                .await
                .expect("request on verified stream");
            assert_eq!(&method, b"GET");
        };
        let download = async {
            let dialer = Dialer::new(
                None,
                Some(Arc::new(Loopback {
                    ipv6: true,
                    stall_ipv6: false,
                })),
            );
            let mut stream = direct_https(
                &dialer,
                HOST,
                port,
                Instant::now() + PROVIDER_DEADLINE,
                |tcp| verify_peer(&connector, tcp),
            )
            .await
            .expect("verified IPv6 stream");
            stream
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("request");
            stream.flush().await.expect("flush request");
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(stalled, healthy, download)
        })
        .await
        .expect("stalled IPv4 must not consume the provider deadline");
    }

    #[tokio::test]
    async fn direct_https_verifies_the_family_with_addresses() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("IPv4 listener");
        let port = listener.local_addr().expect("port").port();
        let (acceptor, connector) = tls_peer();
        let dialer = Dialer::new(
            None,
            Some(Arc::new(Loopback {
                ipv6: false,
                stall_ipv6: false,
            })),
        );
        let serve = async {
            let (tcp, _) = listener.accept().await.expect("IPv4 TCP");
            let mut tls = acceptor.accept(tcp).await.expect("IPv4 TLS");
            assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
            assert_eq!(
                tls.read_u8().await.expect("request on verified stream"),
                b'G'
            );
        };
        let download = async {
            let mut stream = direct_https(
                &dialer,
                HOST,
                port,
                Instant::now() + PROVIDER_DEADLINE,
                |tcp| verify_peer(&connector, tcp),
            )
            .await
            .expect("verified IPv4 stream");
            stream
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("request");
            stream.flush().await.expect("flush");
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(serve, download)
        })
        .await
        .expect("IPv4 finished without an IPv6 address");
    }

    #[tokio::test]
    async fn direct_https_keeps_certificate_failure_when_other_family_reaches_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("IPv4 listener");
        let port = listener.local_addr().expect("port").port();
        let (acceptor, _) = tls_peer();
        let dialer = Dialer::new(
            None,
            Some(Arc::new(Loopback {
                ipv6: false,
                stall_ipv6: true,
            })),
        );
        let url = Url::parse(&format!("https://{HOST}:{port}/")).expect("HTTPS URL");
        let headers = HeaderMap::new();
        let outbound = Outbound::Direct;
        let download = get(&outbound, &dialer, url, &headers, 1024);
        tokio::pin!(download);
        let reject = async {
            let (tcp, _) = listener.accept().await.expect("IPv4 TCP");
            assert!(
                acceptor.accept(tcp).await.is_err(),
                "the origin certificate is untrusted"
            );
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                result = &mut download => panic!("download completed before alternate family deadline: {result:?}"),
                () = reject => {}
            }
        }).await.expect("observed TLS verification failure");
        tokio::time::pause();
        tokio::time::advance(PROVIDER_DEADLINE).await;
        assert!(matches!(download.await, Err(DownloadError::Tls)));
    }

    #[test]
    fn only_transport_tls_io_is_temporary() {
        let tls = |error| ProxyError::Tls("test TLS handshake".into(), Arc::new(error));
        assert!(matches!(
            tls_error(tls(io::ErrorKind::ConnectionReset.into())),
            DownloadError::Transport
        ));
        assert!(matches!(
            tls_error(tls(io::ErrorKind::UnexpectedEof.into())),
            DownloadError::Transport
        ));
        assert!(matches!(
            dial_error(ProxyError::Io(io::ErrorKind::UnexpectedEof.into())),
            DownloadError::Dial
        ));
        for error in [
            tls(io::Error::new(
                io::ErrorKind::ConnectionReset,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            )),
            tls(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                shaped_rustls::Error::InvalidCertificate(
                    shaped_rustls::CertificateError::ApplicationVerificationFailure,
                ),
            )),
            tls(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                rustls::Error::General("TLS protocol error".into()),
            )),
            tls(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated gRPC message",
            )),
            tls(io::ErrorKind::InvalidData.into()),
        ] {
            assert!(matches!(tls_error(error), DownloadError::Tls));
        }
        let mark = ProxyError::SocketMark(Arc::new(io::ErrorKind::TimedOut.into()));
        assert!(matches!(dial_error(mark), DownloadError::Dial));
        assert!(matches!(
            dial_error(ProxyError::Rejected),
            DownloadError::Dial
        ));
    }

    #[tokio::test]
    async fn https_peer_close_during_handshake_is_temporary() {
        let (client, mut peer) = tokio::io::duplex(4096);
        let close = async {
            assert_eq!(peer.read_u8().await.expect("TLS record type"), 22);
            peer.shutdown().await.expect("close during handshake");
        };
        let (result, ()) = tokio::join!(wrap_tls(HOST, client, None, false, false), close);
        let error = result.err().expect("TLS peer closed during handshake");
        assert!(matches!(
            &error,
            ProxyError::Tls(_, error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(tls_error(error), DownloadError::Transport));
    }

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
