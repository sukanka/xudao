//! Validated HTTP/2 request options shared by configuration and the dialer.

use std::collections::BTreeMap;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery};

pub const MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
const MAX_CUSTOM_HEADER_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 32;
const MAX_PATHS: usize = 32;
const MAX_PATH_BYTES: usize = 4096;
const MAX_AUTHORITY_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http2Options {
    Http(Http2RequestOptions),
    Grpc(GrpcOptions),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2RequestOptions {
    paths: Vec<PathAndQuery>,
    authority: Option<Authority>,
    headers: HeaderMap,
}

impl Http2RequestOptions {
    pub fn new(
        mut paths: Vec<String>,
        host: Option<String>,
        mut headers: BTreeMap<String, Vec<String>>,
        method: Option<&str>,
    ) -> Result<Self, String> {
        if method.is_some_and(|method| !method.eq_ignore_ascii_case("POST")) {
            return Err("HTTP/2 tunnel requires the POST method".into());
        }
        if paths.len() > MAX_PATHS {
            return Err(format!("HTTP/2 allows at most {MAX_PATHS} paths"));
        }
        if paths.is_empty() {
            paths.push("/".into());
        }
        let paths = paths
            .iter()
            .map(|path| parse_path(path))
            .collect::<Result<_, _>>()?;

        let mut host = host;
        let mut invalid_host = false;
        headers.retain(|name, values| {
            if !name.eq_ignore_ascii_case("host") {
                return true;
            }
            match (host.as_ref(), values.as_slice()) {
                (None, [value]) => host = Some(value.clone()),
                _ => invalid_host = true,
            }
            false
        });
        if invalid_host {
            return Err(
                "HTTP/2 authority must be specified by a single host or Host header".into(),
            );
        }
        Ok(Self {
            paths,
            authority: host.as_deref().map(parse_authority).transpose()?,
            headers: parse_headers(headers)?,
        })
    }

    pub fn paths(&self) -> &[PathAndQuery] {
        &self.paths
    }

    pub fn authority(&self) -> Option<&Authority> {
        self.authority.as_ref()
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcOptions {
    path: PathAndQuery,
    user_agent: HeaderValue,
}

impl GrpcOptions {
    pub fn new(service_name: Option<&str>, user_agent: Option<&str>) -> Result<Self, String> {
        let service_name = service_name
            .filter(|name| !name.is_empty())
            .unwrap_or("GunService");
        if service_name.len() > MAX_PATH_BYTES {
            return Err("gRPC service name is too long".into());
        }
        let path = if service_name.starts_with('/') {
            parse_path(service_name)?
        } else {
            if !service_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                return Err("gRPC service name contains invalid characters".into());
            }
            parse_path(&format!("/{service_name}/Tun"))?
        };
        let user_agent = user_agent
            .filter(|agent| !agent.is_empty())
            .unwrap_or("grpc-go/1.36.0");
        if user_agent.len() > MAX_CUSTOM_HEADER_BYTES {
            return Err("gRPC user-agent is too long".into());
        }
        let user_agent =
            HeaderValue::from_str(user_agent).map_err(|_| "invalid gRPC user-agent")?;
        Ok(Self { path, user_agent })
    }

    pub fn path(&self) -> &PathAndQuery {
        &self.path
    }

    pub fn user_agent(&self) -> &HeaderValue {
        &self.user_agent
    }
}

fn parse_path(path: &str) -> Result<PathAndQuery, String> {
    if path.len() > MAX_PATH_BYTES
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'#')
    {
        return Err(
            "HTTP/2 path must start with '/' and contain at most 4096 valid URI bytes".into(),
        );
    }
    path.parse().map_err(|_| "invalid HTTP/2 path".into())
}

pub fn parse_authority(authority: &str) -> Result<Authority, String> {
    if authority.len() > MAX_AUTHORITY_BYTES || authority.contains('@') {
        return Err("invalid HTTP/2 authority".into());
    }
    let authority: Authority = authority.parse().map_err(|_| "invalid HTTP/2 authority")?;
    let host = authority.host();
    if host.is_empty() || (host.len() != authority.as_str().len() && authority.port_u16().is_none())
    {
        return Err("invalid HTTP/2 authority".into());
    }
    Ok(authority)
}

fn parse_headers(input: BTreeMap<String, Vec<String>>) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    let mut size = 0;
    for (name, values) in input {
        if name.len() > 128 {
            return Err("HTTP/2 header name is too long".into());
        }
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid HTTP/2 header name")?;
        if matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "te"
                | "trailer"
        ) {
            return Err(format!(
                "HTTP/2 header `{name}` is managed by the transport or forbidden"
            ));
        }
        for value in values {
            size += 32 + name.as_str().len() + value.len();
            if headers.len() == MAX_HEADERS || size > MAX_CUSTOM_HEADER_BYTES {
                return Err("HTTP/2 custom headers exceed the count or size limit".into());
            }
            let value = HeaderValue::from_str(&value).map_err(|_| "invalid HTTP/2 header value")?;
            headers.append(&name, value);
        }
    }
    Ok(headers)
}
