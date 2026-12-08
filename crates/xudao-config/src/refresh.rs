use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::fetch::{fetch, read_bounded, validate_headers, validate_http_url, write_atomic};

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
}

impl ProviderRefreshError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for ProviderRefreshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ProviderRefreshError {}

/// Fetch an HTTP provider and atomically replace its cache when content changed.
///
/// The existing cache is left untouched on any failure, so the last good copy
/// always survives. Headers, redirects, timeouts, the size limit, and the
/// `0600` cache mode are shared with startup loading.
pub fn refresh_provider_cache(
    name: &str,
    url: &str,
    path: &Path,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<ProviderCacheStatus, ProviderRefreshError> {
    validate_http_url(url, "provider", name)
        .map_err(|error| ProviderRefreshError::new("invalid-url", error.to_string()))?;
    validate_headers(headers, "provider", name)
        .map_err(|error| ProviderRefreshError::new("invalid-headers", error.to_string()))?;

    let bytes = fetch(url, headers)
        .map_err(|error| ProviderRefreshError::new(error.code(), error.to_string()))?;

    if let Ok(current) = read_bounded("provider", name, path) {
        if current == bytes {
            return Ok(ProviderCacheStatus::Unchanged);
        }
    }

    write_atomic(path, &bytes).map_err(|error| {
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

    use super::*;

    #[test]
    fn rejects_a_non_http_url_without_touching_the_cache() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, b"old").expect("write cache");

        let error = refresh_provider_cache("test", "file:///tmp/provider", &path, &BTreeMap::new())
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

        let error = refresh_provider_cache("test", "http://127.0.0.1:1/provider", &path, &headers)
            .expect_err("line breaks must be rejected");

        assert_eq!(error.code(), "invalid-headers");
        assert_eq!(fs::read(&path).expect("read cache"), b"old");
    }
}
