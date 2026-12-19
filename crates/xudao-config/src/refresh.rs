use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use http::HeaderMap;
use url::Url;
use xudao_common::subscription::ProviderDownload;

use crate::fetch::{
    FetchError, MAX_PROVIDER_BYTES, fetch, read_bounded, routed_request, validate_headers,
    validate_http_url, write_atomic,
};

/// Minimum delay between automatic HTTP provider refreshes.
pub const MIN_PROVIDER_REFRESH_INTERVAL_SECS: u64 = 60;

/// Result of refreshing one provider cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCacheStatus {
    /// The cache did not exist or its content changed and was replaced.
    Changed,
    /// The fetched content matched the cached content exactly.
    Unchanged,
}

/// Failure to refresh a provider cache.
///
/// The error code is stable for logs and tests. Messages never include the
/// provider URL or its credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRefreshError {
    code: &'static str,
    message: String,
    temporary: bool,
}

impl ProviderRefreshError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            temporary: matches!(code, "fetch-transport" | "fetch-timeout"),
        }
    }

    /// A failed HTTP status, with only known temporary statuses eligible for deferral.
    pub fn http_status(status: u16) -> Self {
        let mut error = Self::new("fetch-http-status", format!("HTTP status {status}"));
        error.temporary = matches!(status, 408 | 429 | 502 | 503 | 504);
        error
    }

    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        self.code
    }

    pub(crate) fn is_temporary(&self) -> bool {
        self.temporary
    }
}

impl fmt::Display for ProviderRefreshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ProviderRefreshError {}

/// Validate and download a provider using the legacy direct HTTP client.
pub fn download_direct_provider(
    kind: &str,
    name: &str,
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<u8>, ProviderRefreshError> {
    download_direct_provider_response(kind, name, url, headers).map(|download| download.body)
}

/// Validate and download a provider plus any subscription metadata.
pub fn download_direct_provider_response(
    kind: &str,
    name: &str,
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<ProviderDownload, ProviderRefreshError> {
    validate_http_url(url, kind, name)
        .map_err(|error| ProviderRefreshError::new("invalid-url", error.to_string()))?;
    validate_headers(headers, kind, name)
        .map_err(|error| ProviderRefreshError::new("invalid-headers", error.to_string()))?;

    fetch(url, headers).map_err(direct_fetch_error)
}

fn direct_fetch_error(error: FetchError) -> ProviderRefreshError {
    match error {
        FetchError::HttpStatus(status) => ProviderRefreshError::http_status(status),
        error => {
            let mut diagnostic = ProviderRefreshError::new(error.code(), error.to_string());
            diagnostic.temporary =
                matches!(error, FetchError::Transport(_) | FetchError::BodyTimeout(_));
            diagnostic
        }
    }
}

/// Validate the origin and request headers before downloading through a selector.
pub fn routed_provider_request(
    kind: &str,
    name: &str,
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<(Url, HeaderMap), ProviderRefreshError> {
    routed_request(kind, name, url, headers)
        .map_err(|error| ProviderRefreshError::new("invalid-routed-request", error.to_string()))
}

/// Compare and atomically publish downloaded provider bytes.
pub(crate) fn store_provider_cache(
    kind: &str,
    name: &str,
    path: &Path,
    bytes: &[u8],
) -> Result<ProviderCacheStatus, ProviderRefreshError> {
    if bytes.len() as u64 > MAX_PROVIDER_BYTES {
        return Err(ProviderRefreshError::new(
            "fetch-too-large",
            "provider response exceeds the cache size limit",
        ));
    }
    if read_bounded(kind, name, path).is_ok_and(|current| current == bytes) {
        return Ok(ProviderCacheStatus::Unchanged);
    }

    write_atomic(path, bytes).map_err(|error| {
        ProviderRefreshError::new(
            "cache-write",
            format!("failed to write cache {}: {error}", path.display()),
        )
    })?;
    Ok(ProviderCacheStatus::Changed)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::*;

    #[test]
    fn direct_http_statuses_and_body_timeouts_keep_their_codes() {
        for (status, temporary) in [
            (408, true),
            (429, true),
            (502, true),
            (503, true),
            (504, true),
            (401, false),
            (403, false),
            (500, false),
            (206, false),
        ] {
            let error = direct_fetch_error(FetchError::HttpStatus(status));
            assert_eq!(error.code(), "fetch-http-status");
            assert_eq!(error.is_temporary(), temporary, "{status}");
        }
        for (kind, temporary) in [
            (std::io::ErrorKind::TimedOut, true),
            (std::io::ErrorKind::UnexpectedEof, false),
        ] {
            let error = direct_fetch_error(crate::fetch::body_error(std::io::Error::from(kind)));
            assert_eq!(error.code(), "fetch-body");
            assert_eq!(error.is_temporary(), temporary);
        }
    }

    fn fetch_and_store(
        kind: &str,
        name: &str,
        url: &str,
        path: &Path,
        headers: &BTreeMap<String, Vec<String>>,
    ) -> Result<ProviderCacheStatus, ProviderRefreshError> {
        let bytes = download_direct_provider(kind, name, url, headers)?;
        store_provider_cache(kind, name, path, &bytes)
    }

    /// Serve one HTTP response, then close the connection.
    fn serve(status: u16, body: &'static [u8]) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let address = listener.local_addr().expect("mock server address");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let mut request = [0u8; 2048];
            let read = stream.read(&mut request).expect("read request");
            assert!(read > 0);
            let reason = if status == 200 { "OK" } else { "Error" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write headers");
            stream.write_all(body).expect("write body");
        });
        (format!("http://{address}/rules.yaml"), handle)
    }

    /// Accept one connection and close it without a response.
    fn serve_disconnect() -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let address = listener.local_addr().expect("mock server address");
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept request");
            drop(stream);
        });
        (format!("http://{address}/rules.yaml"), handle)
    }

    #[test]
    fn rejects_a_non_http_url_without_touching_the_cache() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, b"old").expect("write cache");

        let error = fetch_and_store(
            "proxy provider",
            "test",
            "file:///tmp/provider",
            &path,
            &BTreeMap::new(),
        )
        .expect_err("file URL must be rejected");

        assert_eq!(error.code(), "invalid-url");
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }

    #[test]
    fn rejects_unsafe_headers_without_touching_the_cache() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, b"old").expect("write cache");
        let mut headers = BTreeMap::new();
        headers.insert(
            "X-Test".to_string(),
            vec!["ok\r\nInjected: yes".to_string()],
        );

        let error = fetch_and_store(
            "proxy provider",
            "test",
            "http://127.0.0.1:1/provider",
            &path,
            &headers,
        )
        .expect_err("line breaks must be rejected");

        assert_eq!(error.code(), "invalid-headers");
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }

    #[test]
    fn rule_provider_refresh_replaces_changed_content_atomically() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"old\n").expect("write cache");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set mode");
        }

        let (url, server) = serve(200, b"new\n");
        let status = fetch_and_store("rule provider", "rules", &url, &path, &BTreeMap::new())
            .expect("refresh cache");
        server.join().expect("mock server");

        assert_eq!(status, ProviderCacheStatus::Changed);
        assert_eq!(fs::read(&path).expect("read cache"), b"new\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn rule_provider_refresh_detects_unchanged_content() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"same\n").expect("write cache");

        let (url, server) = serve(200, b"same\n");
        let status = fetch_and_store("rule provider", "rules", &url, &path, &BTreeMap::new())
            .expect("refresh cache");
        server.join().expect("mock server");

        assert_eq!(status, ProviderCacheStatus::Unchanged);
        assert_eq!(fs::read(&path).expect("read cache"), b"same\n");
    }

    #[test]
    fn rule_provider_refresh_keeps_the_last_good_cache_on_failure() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"old\n").expect("write cache");

        let (url, server) = serve(500, b"failure");
        let error = fetch_and_store("rule provider", "rules", &url, &path, &BTreeMap::new())
            .expect_err("status must fail the refresh");
        server.join().expect("mock server");

        assert_eq!(error.code(), "fetch-http-status");
        assert_eq!(fs::read(&path).expect("read cache"), b"old\n");
    }

    #[test]
    fn rule_provider_refresh_rejects_a_non_http_url_without_touching_the_cache() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"old").expect("write cache");

        let error = fetch_and_store(
            "rule provider",
            "rules",
            "file:///tmp/rules",
            &path,
            &BTreeMap::new(),
        )
        .expect_err("file URL must be rejected");

        assert_eq!(error.code(), "invalid-url");
        assert!(error.to_string().contains("rule provider `rules`"));
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }

    #[test]
    fn rule_provider_refresh_rejects_unsafe_headers_without_touching_the_cache() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"old").expect("write cache");
        let mut headers = BTreeMap::new();
        headers.insert(
            "X-Test".to_string(),
            vec!["ok\r\nInjected: yes".to_string()],
        );

        let error = fetch_and_store(
            "rule provider",
            "rules",
            "http://127.0.0.1:1/rules",
            &path,
            &headers,
        )
        .expect_err("line breaks must be rejected");

        assert_eq!(error.code(), "invalid-headers");
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }

    #[test]
    fn rule_provider_refresh_errors_do_not_leak_url_credentials() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, b"old").expect("write cache");

        let token = "fixture-credential";
        let (url, server) = serve_disconnect();
        let url = url.replacen("http://", &format!("http://user:{}@", token), 1);
        let error = fetch_and_store("rule provider", "rules", &url, &path, &BTreeMap::new())
            .expect_err("closed connection must fail the refresh");
        server.join().expect("mock server");

        assert_eq!(error.code(), "fetch-transport");
        assert!(!error.to_string().contains(token));
        assert!(!error.to_string().contains("user"));
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }
}
