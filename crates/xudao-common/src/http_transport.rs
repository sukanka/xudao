//! Validated HTTP transport options shared by configuration and the dialer.

use std::collections::BTreeMap;

use http::Method;
use http::header::{CONTENT_LENGTH, HOST, HeaderName, HeaderValue, TRAILER, TRANSFER_ENCODING};
use http::uri::{Authority, PathAndQuery};

pub const MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
const MAX_CUSTOM_HEADER_BYTES: usize = 8 * 1024;
const MAX_CHOICES: usize = 32;
const MAX_PATH_BYTES: usize = 4096;
const MAX_AUTHORITY_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http2Options {
    H2(H2Options),
    Grpc(GrpcOptions),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Options {
    hosts: Vec<Authority>,
    path: PathAndQuery,
}

impl H2Options {
    pub fn new(mut hosts: Vec<String>, path: Option<&str>) -> Result<Self, String> {
        if hosts.len() > MAX_CHOICES {
            return Err(format!("HTTP/2 allows at most {MAX_CHOICES} hosts"));
        }
        if hosts.is_empty() {
            hosts.push("www.example.com".into());
        }
        Ok(Self {
            hosts: hosts
                .iter()
                .map(|host| parse_authority(host))
                .collect::<Result<_, _>>()?,
            path: escape_path(path.unwrap_or_default())?,
        })
    }

    pub fn hosts(&self) -> &[Authority] {
        &self.hosts
    }

    pub fn path(&self) -> &PathAndQuery {
        &self.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCamouflageOptions {
    method: Method,
    paths: Vec<PathAndQuery>,
    hosts: Vec<Authority>,
    headers: Vec<(HeaderName, Vec<HeaderValue>)>,
}

impl HttpCamouflageOptions {
    pub fn new(
        method: Option<&str>,
        mut paths: Vec<String>,
        headers: BTreeMap<String, Vec<String>>,
    ) -> Result<Self, String> {
        let method = match method.unwrap_or_default() {
            "" | "GET" => Method::GET,
            "POST" => Method::POST,
            _ => return Err("HTTP camouflage supports GET and POST".into()),
        };
        if paths.len() > MAX_CHOICES {
            return Err(format!(
                "HTTP camouflage allows at most {MAX_CHOICES} paths"
            ));
        }
        if paths.is_empty() {
            paths.push("/".into());
        }
        let paths = paths
            .iter()
            .map(|path| escape_path(path))
            .collect::<Result<_, _>>()?;
        if headers.len() > MAX_CHOICES {
            return Err(format!(
                "HTTP camouflage allows at most {MAX_CHOICES} headers"
            ));
        }
        let mut hosts = Vec::new();
        let mut parsed = BTreeMap::new();
        let mut size = 0;
        for (name, values) in headers {
            if name.len() > 128 || values.len() > MAX_CHOICES {
                return Err("HTTP camouflage header name or list exceeds its limit".into());
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| "invalid HTTP camouflage header name")?;
            if matches!(name, CONTENT_LENGTH | TRANSFER_ENCODING | TRAILER) {
                return Err(format!(
                    "HTTP camouflage header `{name}` is managed by the transport"
                ));
            }
            for value in &values {
                size += 32 + name.as_str().len() + value.len();
                if size > MAX_CUSTOM_HEADER_BYTES {
                    return Err("HTTP camouflage custom headers exceed the size limit".into());
                }
            }
            if name == HOST {
                if !hosts.is_empty() {
                    return Err("duplicate HTTP camouflage Host header".into());
                }
                hosts = values
                    .iter()
                    .map(|host| parse_authority(host))
                    .collect::<Result<_, _>>()?;
            } else if !values.is_empty() {
                let values = values
                    .iter()
                    .map(|value| {
                        HeaderValue::from_str(value.trim_matches([' ', '\t']))
                            .map_err(|_| "invalid HTTP camouflage header value")
                    })
                    .collect::<Result<_, _>>()?;
                if parsed
                    .insert(name.as_str().to_string(), (name, values))
                    .is_some()
                {
                    return Err("duplicate HTTP camouflage header".into());
                }
            }
        }
        Ok(Self {
            method,
            paths,
            hosts,
            headers: parsed.into_values().collect(),
        })
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn paths(&self) -> &[PathAndQuery] {
        &self.paths
    }

    pub fn hosts(&self) -> &[Authority] {
        &self.hosts
    }

    pub fn headers(&self) -> impl Iterator<Item = (&HeaderName, &[HeaderValue])> {
        self.headers
            .iter()
            .map(|(name, values)| (name, values.as_slice()))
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

// Mihomo puts these options in url.URL.Path, so reserved query and fragment
// delimiters are escaped as path bytes. gRPC custom paths keep their own syntax.
fn escape_path(path: &str) -> Result<PathAndQuery, String> {
    if path.is_empty() {
        return Ok(PathAndQuery::from_static("/"));
    }
    if path.len() > MAX_PATH_BYTES || !path.starts_with('/') {
        return Err("HTTP transport path must start with '/' and fit in 4096 bytes".into());
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push('%');
            escaped.push(char::from(HEX[usize::from(byte >> 4)]));
            escaped.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    parse_path(&escaped)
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
        return Err("invalid HTTP authority".into());
    }
    let authority: Authority = authority.parse().map_err(|_| "invalid HTTP authority")?;
    let host = authority.host();
    if host.is_empty() || (host.len() != authority.as_str().len() && authority.port_u16().is_none())
    {
        return Err("invalid HTTP authority".into());
    }
    Ok(authority)
}
