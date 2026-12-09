use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

use crate::error::ConfigError;
use crate::model::ProxyProviderKind;
use crate::provider_routes::validate_selector;

/// Hard limit for a single provider file, cached or fetched.
pub const MAX_PROVIDER_BYTES: u64 = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: u32 = 10;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FetchError {
    #[error("HTTP status {0}")]
    HttpStatus(u16),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("response is too large (limit is {MAX_PROVIDER_BYTES} bytes)")]
    TooLarge,
    #[error("failed to read response body: {0}")]
    Body(String),
}

impl FetchError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::HttpStatus(_) => "fetch-http-status",
            Self::Transport(_) => "fetch-transport",
            Self::TooLarge => "fetch-too-large",
            Self::Body(_) => "fetch-body",
        }
    }
}

pub(crate) fn resolve_path(base: Option<&Path>, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match base {
        Some(base) => base.join(path),
        None => path.to_path_buf(),
    }
}

pub(crate) fn read_bounded(kind: &str, name: &str, path: &Path) -> Result<Vec<u8>, ConfigError> {
    let metadata = fs::metadata(path).map_err(|error| {
        ConfigError::Invalid(format!(
            "{kind} `{name}`: failed to read {}: {error}",
            path.display()
        ))
    })?;
    if metadata.len() > MAX_PROVIDER_BYTES {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` file {} is too large ({} bytes, limit is {MAX_PROVIDER_BYTES})",
            path.display(),
            metadata.len()
        )));
    }

    let file = File::open(path).map_err(|error| {
        ConfigError::Invalid(format!(
            "{kind} `{name}`: failed to read {}: {error}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PROVIDER_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ConfigError::Invalid(format!(
                "{kind} `{name}`: failed to read {}: {error}",
                path.display()
            ))
        })?;
    if bytes.len() as u64 > MAX_PROVIDER_BYTES {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` file {} is too large (limit is {MAX_PROVIDER_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(crate) fn read_text(kind: &str, name: &str, path: &Path) -> Result<String, ConfigError> {
    let bytes = read_bounded(kind, name, path)?;
    String::from_utf8(bytes).map_err(|error| {
        ConfigError::Invalid(format!(
            "{kind} `{name}` file {} is not valid UTF-8: {error}",
            path.display()
        ))
    })
}

/// Make sure a cached file for an HTTP provider exists, fetching it when
/// missing. `path` must already be resolved against the data directory.
///
/// A cache hit never touches the network. If a fetch is attempted and fails
/// while a cache appeared concurrently, the cache is used with a warning.
pub(crate) fn ensure_cached(
    kind: &str,
    name: &str,
    url: Option<&str>,
    path: &Path,
    headers: &BTreeMap<String, Vec<String>>,
    warnings: &mut Vec<String>,
) -> Result<PathBuf, ConfigError> {
    if path.exists() {
        return Ok(path.to_path_buf());
    }

    let url = url.ok_or_else(|| {
        ConfigError::Invalid(format!(
            "{kind} `{name}` has no cached file and does not define a url"
        ))
    })?;
    validate_http_url(url, kind, name)?;
    validate_headers(headers, kind, name)?;

    match fetch(url, headers) {
        Ok(bytes) => {
            write_atomic(path, &bytes).map_err(|error| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` failed to write cache {}: {error}",
                    path.display()
                ))
            })?;
            Ok(path.to_path_buf())
        }
        Err(reason) => {
            if path.exists() {
                warnings.push(format!(
                    "{kind} `{name}` refresh from {} failed ({reason}); using cached file {}",
                    redact_url(url),
                    path.display()
                ));
                Ok(path.to_path_buf())
            } else {
                Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` failed to fetch {}: {reason}",
                    redact_url(url)
                )))
            }
        }
    }
}

/// Check explicitly routed requests even when starting from an offline cache.
pub(crate) fn ensure_routed_cache(
    kind: &str,
    name: &str,
    selector: &str,
    url: &str,
    path: &Path,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<(), ConfigError> {
    validate_selector(kind, name, ProxyProviderKind::Http, Some(selector))?;
    routed_request(kind, name, url, headers)?;
    match path.try_exists() {
        Ok(true) => Ok(()),
        Ok(false) => Err(ConfigError::Invalid(format!(
            "{kind} `{name}` uses download selector `{selector}` and needs a seed cache at {} [provider-route-cache-required]",
            path.display()
        ))),
        Err(error) => Err(ConfigError::Invalid(format!(
            "{kind} `{name}` could not check cache {}: {error}",
            path.display()
        ))),
    }
}

pub(crate) fn routed_request(
    kind: &str,
    name: &str,
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<(Url, HeaderMap), ConfigError> {
    let raw = url.trim();
    validate_http_url(raw, kind, name)?;
    let url = Url::parse(raw).ok().filter(|url| {
        url.host().is_some() && url.port_or_known_default().is_some_and(|port| port != 0)
    });
    let authority = raw
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next());
    let Some(url) = url.filter(|url| {
        url.as_str().len() <= 8192
            && authority.is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
            && url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty()
            && !raw.contains('\\')
            && !raw
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    }) else {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` has an invalid routed HTTP URL [provider-route-url]"
        )));
    };

    let mut result = HeaderMap::new();
    let mut bytes = 0usize;
    for (header, values) in headers {
        let header = HeaderName::from_bytes(header.as_bytes()).map_err(|_| {
            ConfigError::Invalid(format!("{kind} `{name}` has an invalid header name"))
        })?;
        if matches!(
            header.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "trailer"
                | "te"
                | "expect"
                | "keep-alive"
                | "accept-encoding"
        ) {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` sets reserved request header `{header}` [provider-route-header]"
            )));
        }
        for value in values {
            bytes = bytes.saturating_add(header.as_str().len() + value.len() + 4);
            if bytes > 16 * 1024 || result.len() == 64 {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` exceeds routed request header limits [provider-route-header]"
                )));
            }
            let value = HeaderValue::from_str(value).map_err(|_| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` has an invalid value for header `{header}`"
                ))
            })?;
            result.append(&header, value);
        }
    }
    Ok((url, result))
}

pub(crate) fn validate_http_url(url: &str, kind: &str, name: &str) -> Result<(), ConfigError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` url must not be empty"
        )));
    }
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` url must use http:// or https://"
        )));
    }
    Ok(())
}

pub(crate) fn validate_headers(
    headers: &BTreeMap<String, Vec<String>>,
    kind: &str,
    name: &str,
) -> Result<(), ConfigError> {
    for (header, values) in headers {
        if header.is_empty()
            || !header
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` has an invalid header name"
            )));
        }
        for value in values {
            if value.bytes().any(|byte| byte == b'\r' || byte == b'\n') {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` header `{header}` contains a line break"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn fetch(
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<u8>, FetchError> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .timeout_write(READ_TIMEOUT)
        .redirects(MAX_REDIRECTS)
        .build();

    let mut request = agent.get(url);
    for (header, values) in headers {
        for value in values {
            request = request.set(header, value);
        }
    }

    match request.call() {
        Ok(response) => {
            if let Some(length) = response
                .header("Content-Length")
                .and_then(|value| value.parse::<u64>().ok())
            {
                if length > MAX_PROVIDER_BYTES {
                    return Err(FetchError::TooLarge);
                }
            }
            let mut reader = response.into_reader().take(MAX_PROVIDER_BYTES + 1);
            let mut bytes = Vec::new();
            reader
                .read_to_end(&mut bytes)
                .map_err(|error| FetchError::Body(error.to_string()))?;
            if bytes.len() as u64 > MAX_PROVIDER_BYTES {
                return Err(FetchError::TooLarge);
            }
            Ok(bytes)
        }
        Err(ureq::Error::Status(code, _)) => Err(FetchError::HttpStatus(code)),
        Err(ureq::Error::Transport(error)) => {
            Err(FetchError::Transport(format!("{:?}", error.kind())))
        }
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("provider");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(".{file_name}.tmp.{}.{counter}", std::process::id()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Render a URL for diagnostics without userinfo, path, or query string.
pub(crate) fn redact_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return "<redacted>".to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() {
        return format!("{}://<redacted>", scheme.to_ascii_lowercase());
    }
    format!("{}://{}", scheme.to_ascii_lowercase(), host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_userinfo_path_and_query() {
        assert_eq!(
            redact_url("https://user@example.com:8443/path?query=1"),
            "https://example.com:8443"
        );
        assert_eq!(
            redact_url("https://example.invalid/"),
            "https://example.invalid"
        );
        assert_eq!(redact_url("not a url"), "<redacted>");
    }

    #[test]
    fn writes_cache_with_restrictive_permissions() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("nested/provider.yaml");
        write_atomic(&path, b"proxies: []\n").expect("write");
        assert_eq!(fs::read(&path).expect("read"), b"proxies: []\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn rejects_unsafe_headers() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Test".to_string(), vec!["ok".to_string()]);
        assert!(validate_headers(&headers, "provider", "test").is_ok());

        headers.insert(
            "X-Bad".to_string(),
            vec!["value\r\nInjected: yes".to_string()],
        );
        assert!(validate_headers(&headers, "provider", "test").is_err());
    }
}
