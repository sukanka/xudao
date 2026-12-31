use std::net::IpAddr;

use crate::error::{ProxyError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetHost {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: TargetHost,
    pub port: u16,
}

impl Target {
    pub fn new(mut host: TargetHost, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(ProxyError::Protocol(
                "target port must not be zero".to_string(),
            ));
        }
        // The optional root dot must not change exact domain routing.
        if let TargetHost::Domain(domain) = &mut host
            && domain.len() > 1
            && domain.ends_with('.')
            && !domain.ends_with("..")
        {
            domain.pop();
        }
        let host = match host {
            TargetHost::Domain(domain) if !domain.is_ascii() => {
                // SOCKS and CONNECT can supply a UTF-8 name directly. Route
                // and dial the same DNS labels a browser would have sent.
                let ascii = idna::domain_to_ascii_strict(&domain)
                    .map_err(|_| ProxyError::Protocol("invalid internationalized domain".into()))?;
                match ascii.parse() {
                    Ok(ip) => TargetHost::Ip(ip),
                    Err(_) => TargetHost::Domain(ascii),
                }
            }
            host => host,
        };
        Ok(Self { host, port })
    }

    pub fn parse_authority(authority: &str) -> Result<Self> {
        let authority = authority.trim();
        if authority.is_empty() {
            return Err(ProxyError::Protocol("empty target authority".to_string()));
        }

        if let Some(rest) = authority.strip_prefix('[') {
            let (host, rest) = rest.split_once(']').ok_or_else(|| {
                ProxyError::Protocol(format!("invalid IPv6 authority: {authority}"))
            })?;
            let port = rest.strip_prefix(':').ok_or_else(|| {
                ProxyError::Protocol(format!("missing port in authority: {authority}"))
            })?;
            let ip = host.parse::<IpAddr>().map_err(|error| {
                ProxyError::Protocol(format!("invalid IPv6 address `{host}`: {error}"))
            })?;
            return Self::new(TargetHost::Ip(ip), parse_port(port)?);
        }

        let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
            ProxyError::Protocol(format!("missing port in authority: {authority}"))
        })?;
        if host.is_empty() {
            return Err(ProxyError::Protocol(
                "target host must not be empty".to_string(),
            ));
        }
        if host.contains(':') {
            return Err(ProxyError::Protocol(format!(
                "IPv6 target must be bracketed: {authority}"
            )));
        }

        let host = match host.parse::<IpAddr>() {
            Ok(ip) => TargetHost::Ip(ip),
            Err(_) => TargetHost::Domain(host.to_string()),
        };
        Self::new(host, parse_port(port)?)
    }

    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            TargetHost::Domain(domain) => Some(domain),
            TargetHost::Ip(_) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match &self.host {
            TargetHost::Ip(ip) => Some(*ip),
            TargetHost::Domain(_) => None,
        }
    }

    pub fn authority(&self) -> String {
        match &self.host {
            TargetHost::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
            TargetHost::Ip(ip) => format!("{ip}:{}", self.port),
            TargetHost::Domain(domain) => format!("{domain}:{}", self.port),
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.authority())
    }
}

pub(crate) fn parse_port(value: &str) -> Result<u16> {
    if value.is_empty() {
        return Err(ProxyError::Protocol("target port is empty".to_string()));
    }
    let port = value
        .parse::<u16>()
        .map_err(|error| ProxyError::Protocol(format!("invalid target port `{value}`: {error}")))?;
    if port == 0 {
        return Err(ProxyError::Protocol(
            "target port must not be zero".to_string(),
        ));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_domain_and_ipv6() {
        let v4 = Target::parse_authority("127.0.0.1:443").expect("v4");
        assert_eq!(v4.ip(), Some("127.0.0.1".parse().expect("ip")));
        let domain = Target::parse_authority("example.com:443").expect("domain");
        assert_eq!(domain.domain(), Some("example.com"));
        let v6 = Target::parse_authority("[2001:db8::1]:443").expect("v6");
        assert_eq!(v6.authority(), "[2001:db8::1]:443");
    }

    #[test]
    fn rejects_missing_port() {
        assert!(Target::parse_authority("example.com").is_err());
        assert!(Target::parse_authority("[2001:db8::1]").is_err());
    }
}
