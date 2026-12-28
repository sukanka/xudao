use std::collections::BTreeMap;
use std::error::Error as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use md5::{Digest, Md5};
use url::Url;
use xudao_common::subscription::{ProviderDownload, parse_subscription_userinfo};

use crate::error::ConfigError;

/// Hard limit for a single provider file, cached or fetched.
pub const MAX_PROVIDER_BYTES: u64 = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: u32 = 10;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FetchError {
    #[cfg(unix)]
    #[error("E_PROTECT: provider downloads cannot protect their sockets")]
    Protect,
    #[error("HTTP status {0}")]
    HttpStatus(u16),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("HTTP request failed: {0}")]
    Request(String),
    #[error("response is too large (limit is {MAX_PROVIDER_BYTES} bytes)")]
    TooLarge,
    #[error("failed to read response body: {0}")]
    Body(String),
    #[error("timed out reading response body: {0}")]
    BodyTimeout(String),
}

impl FetchError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Protect => "E_PROTECT",
            Self::HttpStatus(_) => "fetch-http-status",
            Self::Transport(_) | Self::Request(_) => "fetch-transport",
            Self::TooLarge => "fetch-too-large",
            Self::Body(_) | Self::BodyTimeout(_) => "fetch-body",
        }
    }
}

pub(crate) fn body_error(error: io::Error) -> FetchError {
    if error.kind() == io::ErrorKind::TimedOut {
        FetchError::BodyTimeout(error.to_string())
    } else {
        FetchError::Body(error.to_string())
    }
}

fn is_temporary_transport(kind: ureq::ErrorKind, io: Option<io::ErrorKind>) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Io | ureq::ErrorKind::Dns
    ) && matches!(
        io,
        Some(
            ConnectionRefused
                | ConnectionReset
                | ConnectionAborted
                | NetworkUnreachable
                | HostUnreachable
                | NetworkDown
                | TimedOut
                | BrokenPipe
        )
    )
}

/// Packaged Linux configuration directory. The systemd unit mounts it read-only.
#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_CONFIG_DIR: &str = "/etc/xudao";
/// Packaged Linux state directory (`StateDirectory=xudao`).
#[cfg(target_os = "linux")]
const SYSTEM_STATE_DIR: &str = "/var/lib/xudao";

/// Resolve an input path (configuration, file provider, or geo database) against
/// the data directory. Absolute paths are preserved.
pub(crate) fn resolve_path(base: Option<&Path>, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match base {
        Some(base) => base.join(path),
        None => path.to_path_buf(),
    }
}

/// Resolve the cache path of an HTTP provider.
///
/// The packaged Linux service passes `--directory /etc/xudao`, which the unit
/// mounts read-only under `ProtectSystem=strict`. A relative cache path in that
/// layout is placed below the writable state directory instead, preserving its
/// subdirectories. Custom data directories, a missing data directory, and
/// explicit absolute paths keep mihomo's behavior. Relative traversal that
/// would escape the state directory (for example `../etc`) is rejected.
pub(crate) fn resolve_http_cache_path(
    base: Option<&Path>,
    path: &Path,
) -> Result<PathBuf, ConfigError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    #[cfg(target_os = "linux")]
    {
        if base == Some(Path::new(SYSTEM_CONFIG_DIR)) {
            let relative = normalize_cache_relative(path)?;
            return Ok(Path::new(SYSTEM_STATE_DIR).join(relative));
        }
    }
    Ok(resolve_path(base, path))
}

/// Directory used for a mihomo HTTP provider cache without an explicit path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpCacheKind {
    Proxy,
    Rule,
}

impl HttpCacheKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Proxy => "proxies",
            Self::Rule => "rules",
        }
    }

    fn provider_label(self) -> &'static str {
        match self {
            Self::Proxy => "proxy provider",
            Self::Rule => "rule provider",
        }
    }
}

/// mihomo's default cache path for an HTTP provider: the raw URL bytes are
/// hashed with lowercase MD5 and placed below `proxies/` or `rules/` with no
/// extension. The URL itself never becomes part of the path.
pub(crate) fn default_http_cache_relative(kind: HttpCacheKind, url: &str) -> PathBuf {
    Path::new(kind.directory()).join(hex::encode(Md5::digest(url.as_bytes())))
}

/// Resolve an HTTP provider cache path. An omitted or exactly empty path uses
/// mihomo's default, while whitespace-only paths remain invalid. Explicit
/// paths keep the existing state-directory and traversal rules.
pub(crate) fn http_provider_cache_path(
    base: Option<&Path>,
    kind: HttpCacheKind,
    path: Option<&str>,
    url: Option<&str>,
    name: &str,
) -> Result<PathBuf, ConfigError> {
    let url = url.ok_or_else(|| {
        ConfigError::Invalid(format!("{} `{name}` is missing url", kind.provider_label()))
    })?;
    validate_http_url(url, kind.provider_label(), name)?;
    let relative = match path {
        None | Some("") => default_http_cache_relative(kind, url),
        Some(value) if value.trim().is_empty() => {
            return Err(ConfigError::Invalid(format!(
                "{} `{name}` path must not be empty",
                kind.provider_label()
            )));
        }
        Some(value) => PathBuf::from(value),
    };
    resolve_http_cache_path(base, &relative)
}

/// Confine a relative cache path below the state directory, resolving `.` and
/// interior `..` components and rejecting any escape.
#[cfg(target_os = "linux")]
fn normalize_cache_relative(path: &Path) -> Result<PathBuf, ConfigError> {
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => relative.push(name),
            Component::CurDir => {}
            Component::ParentDir => {
                if !relative.pop() {
                    return Err(ConfigError::Invalid(format!(
                        "relative HTTP provider cache path `{}` escapes `{SYSTEM_STATE_DIR}` [provider-cache-path]",
                        path.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ConfigError::Invalid(format!(
                    "relative HTTP provider cache path `{}` must stay below `{SYSTEM_STATE_DIR}` [provider-cache-path]",
                    path.display()
                )));
            }
        }
    }
    if relative.as_os_str().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "relative HTTP provider cache path `{}` names no file below `{SYSTEM_STATE_DIR}` [provider-cache-path]",
            path.display()
        )));
    }
    Ok(relative)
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
    if url.contains('\\')
        || url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || !url.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| !authority.is_empty())
        })
        || !Url::parse(url).is_ok_and(|parsed| {
            parsed.host().is_some() && parsed.port_or_known_default().is_some_and(|port| port != 0)
        })
    {
        return Err(ConfigError::Invalid(format!(
            "{kind} `{name}` has an invalid HTTP URL"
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
            if HeaderValue::from_str(value).is_err() {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` has an invalid value for header `{header}`"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn fetch(
    url: &str,
    headers: &BTreeMap<String, Vec<String>>,
) -> Result<ProviderDownload, FetchError> {
    #[cfg(unix)]
    if !xudao_common::net::OutboundSockets::default()
        .permits(xudao_common::net::SocketPath::ProviderDownload)
    {
        return Err(FetchError::Protect);
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .timeout_write(READ_TIMEOUT)
        .redirects(MAX_REDIRECTS)
        .build();

    let mut request = agent.get(url.trim());
    for (header, values) in headers {
        for value in values {
            request = request.set(header, value);
        }
    }

    match request.call() {
        Ok(response) => {
            let status = response.status();
            if !(200..300).contains(&status) || status == 206 {
                return Err(FetchError::HttpStatus(status));
            }
            if let Some(length) = response
                .header("Content-Length")
                .and_then(|value| value.parse::<u64>().ok())
                && length > MAX_PROVIDER_BYTES
            {
                return Err(FetchError::TooLarge);
            }
            let subscription_info = response
                .header("Subscription-Userinfo")
                .and_then(parse_subscription_userinfo);
            let mut reader = response.into_reader().take(MAX_PROVIDER_BYTES + 1);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map_err(body_error)?;
            if bytes.len() as u64 > MAX_PROVIDER_BYTES {
                return Err(FetchError::TooLarge);
            }
            Ok(ProviderDownload {
                body: bytes,
                subscription_info,
            })
        }
        Err(ureq::Error::Status(code, _)) => Err(FetchError::HttpStatus(code)),
        Err(ureq::Error::Transport(error)) => {
            let kind = error.kind();
            let io = error
                .source()
                .and_then(|source| source.downcast_ref::<io::Error>())
                .map(io::Error::kind);
            let label = format!("{kind:?}");
            if is_temporary_transport(kind, io) {
                Err(FetchError::Transport(label))
            } else {
                Err(FetchError::Request(label))
            }
        }
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    publish_atomic(path, bytes, false)
}

pub(crate) fn seed_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    publish_atomic(path, bytes, true)
}

fn publish_atomic(path: &Path, bytes: &[u8], seed: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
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
        if seed {
            match fs::hard_link(&temp, path) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Concurrent initial loads may publish an identical seed.
                    if read_bounded("provider", "seed", path).is_ok_and(|current| current == bytes)
                    {
                        Ok(())
                    } else {
                        Err(error)
                    }
                }
                result => result,
            }
        } else {
            fs::rename(&temp, path)
        }
    })();
    if seed || result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_recognized_io_failures_are_temporary() {
        use io::ErrorKind::*;
        use ureq::ErrorKind::{ConnectionFailed, Dns, InvalidUrl, Io};

        assert!(is_temporary_transport(
            ConnectionFailed,
            Some(ConnectionRefused)
        ));
        assert!(is_temporary_transport(Io, Some(TimedOut)));
        assert!(is_temporary_transport(Dns, Some(NetworkUnreachable)));
        assert!(!is_temporary_transport(Dns, None));
        assert!(!is_temporary_transport(Dns, Some(Other)));
        assert!(!is_temporary_transport(ConnectionFailed, Some(InvalidData)));
        assert!(!is_temporary_transport(
            ConnectionFailed,
            Some(PermissionDenied)
        ));
        assert!(!is_temporary_transport(InvalidUrl, Some(TimedOut)));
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
    fn keeps_input_paths_below_the_data_directory() {
        assert_eq!(
            resolve_path(Some(Path::new("/etc/xudao")), Path::new("rules/local.yaml")),
            PathBuf::from("/etc/xudao/rules/local.yaml")
        );
        assert_eq!(
            resolve_path(Some(Path::new("/etc/xudao")), Path::new("/opt/rules.yaml")),
            PathBuf::from("/opt/rules.yaml")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn redirects_system_cache_paths_below_the_state_directory() {
        let base = Path::new("/etc/xudao");
        assert_eq!(
            resolve_http_cache_path(Some(base), Path::new("./rules/ads.yaml")).expect("resolve"),
            PathBuf::from("/var/lib/xudao/rules/ads.yaml")
        );
        assert_eq!(
            resolve_http_cache_path(Some(base), Path::new("providers/nested/sub.yaml"))
                .expect("resolve"),
            PathBuf::from("/var/lib/xudao/providers/nested/sub.yaml")
        );
        assert_eq!(
            resolve_http_cache_path(Some(base), Path::new("rules/../providers/ads.yaml"))
                .expect("resolve"),
            PathBuf::from("/var/lib/xudao/providers/ads.yaml")
        );
        assert_eq!(
            resolve_http_cache_path(Some(Path::new("/etc/xudao/")), Path::new("ads.yaml"))
                .expect("resolve"),
            PathBuf::from("/var/lib/xudao/ads.yaml")
        );
    }

    #[test]
    fn derives_mihomo_default_http_cache_paths() {
        let url = "https://example.invalid/feed.yaml?x=1";
        assert_eq!(
            default_http_cache_relative(HttpCacheKind::Proxy, url),
            PathBuf::from("proxies/be4f0bdb7a46e06ccb7b0e21c3aa9710")
        );
        let rule =
            default_http_cache_relative(HttpCacheKind::Rule, "https://example.invalid/rules.yaml");
        assert_eq!(
            rule,
            PathBuf::from("rules/5d606798ff54efae1f162b68771c8268")
        );
        assert_eq!(rule.extension(), None);
        #[cfg(target_os = "linux")]
        assert_eq!(
            resolve_http_cache_path(Some(Path::new("/etc/xudao")), &rule).expect("resolve"),
            PathBuf::from("/var/lib/xudao/rules/5d606798ff54efae1f162b68771c8268")
        );
    }

    #[test]
    fn http_provider_cache_path_prefers_explicit_and_rejects_blank_paths() {
        let base = Path::new("/var/lib/xudao");
        let url = "https://example.invalid/feed";
        assert_eq!(
            http_provider_cache_path(
                Some(base),
                HttpCacheKind::Proxy,
                Some("custom.yaml"),
                Some(url),
                "feed"
            )
            .expect("explicit"),
            PathBuf::from("/var/lib/xudao/custom.yaml")
        );
        assert!(
            http_provider_cache_path(
                Some(base),
                HttpCacheKind::Proxy,
                Some("   "),
                Some(url),
                "feed"
            )
            .is_err()
        );
        assert!(
            http_provider_cache_path(Some(base), HttpCacheKind::Proxy, None, None, "feed").is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keeps_explicit_system_cache_paths_and_rejects_escapes() {
        let base = Path::new("/etc/xudao");
        assert_eq!(
            resolve_http_cache_path(Some(base), Path::new("/var/lib/xudao/custom.yaml"))
                .expect("resolve"),
            PathBuf::from("/var/lib/xudao/custom.yaml")
        );
        assert!(resolve_http_cache_path(Some(base), Path::new("../etc/passwd")).is_err());
        assert!(resolve_http_cache_path(Some(base), Path::new("rules/../../etc/passwd")).is_err());
        assert!(resolve_http_cache_path(Some(base), Path::new(".")).is_err());
        assert!(resolve_http_cache_path(Some(base), Path::new("rules/..")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keeps_legacy_cache_paths_for_custom_data_directories() {
        let base = Path::new("/var/lib/mihomo");
        assert_eq!(
            resolve_http_cache_path(Some(base), Path::new("rules/ads.yaml")).expect("resolve"),
            PathBuf::from("/var/lib/mihomo/rules/ads.yaml")
        );
        assert_eq!(
            resolve_http_cache_path(None, Path::new("rules/ads.yaml")).expect("resolve"),
            PathBuf::from("rules/ads.yaml")
        );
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
