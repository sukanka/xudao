use crate::error::{ProxyError, Result};
use crate::target::{Target, TargetHost};

pub(crate) fn encode_socks_addr(target: &Target, out: &mut Vec<u8>) -> Result<()> {
    match &target.host {
        TargetHost::Ip(std::net::IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(std::net::IpAddr::V6(ip)) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(domain) => {
            if domain.len() > 255 {
                return Err(ProxyError::Protocol(
                    "target domain is longer than 255 bytes".to_string(),
                ));
            }
            out.push(0x03);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

/// Decode a SOCKS-style address followed by a port.
///
/// Returns the target and the number of bytes consumed. Datagram relays use
/// this to strip reply headers without trusting lengths from the network.
pub(crate) fn decode_socks_addr(input: &[u8]) -> Result<(Target, usize)> {
    let atyp = *input
        .first()
        .ok_or_else(|| ProxyError::Protocol("empty SOCKS address".to_string()))?;
    let (host, mut offset) = match atyp {
        0x01 => {
            let end = 1 + 4;
            let octets: [u8; 4] = input
                .get(1..end)
                .ok_or_else(|| ProxyError::Protocol("truncated SOCKS IPv4 address".to_string()))?
                .try_into()
                .map_err(|_| ProxyError::Protocol("truncated SOCKS IPv4 address".to_string()))?;
            (TargetHost::Ip(std::net::Ipv4Addr::from(octets).into()), end)
        }
        0x04 => {
            let end = 1 + 16;
            let octets: [u8; 16] = input
                .get(1..end)
                .ok_or_else(|| ProxyError::Protocol("truncated SOCKS IPv6 address".to_string()))?
                .try_into()
                .map_err(|_| ProxyError::Protocol("truncated SOCKS IPv6 address".to_string()))?;
            (TargetHost::Ip(std::net::Ipv6Addr::from(octets).into()), end)
        }
        0x03 => {
            let length = *input
                .get(1)
                .ok_or_else(|| ProxyError::Protocol("truncated SOCKS domain".to_string()))?
                as usize;
            if length == 0 {
                return Err(ProxyError::Protocol("empty SOCKS domain name".to_string()));
            }
            let end = 2 + length;
            let name = input
                .get(2..end)
                .ok_or_else(|| ProxyError::Protocol("truncated SOCKS domain".to_string()))?;
            let domain = std::str::from_utf8(name)
                .map_err(|_| ProxyError::Protocol("SOCKS domain is not valid UTF-8".to_string()))?
                .to_string();
            (TargetHost::Domain(domain), end)
        }
        other => {
            return Err(ProxyError::Unsupported(format!(
                "unsupported SOCKS address type {other}"
            )));
        }
    };

    let port_end = offset + 2;
    let port = input
        .get(offset..port_end)
        .ok_or_else(|| ProxyError::Protocol("truncated SOCKS port".to_string()))?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    offset = port_end;
    Ok((Target::new(host, port)?, offset))
}

/// Encode a port-then-address destination, as used by VMess and VLESS.
pub(crate) fn encode_port_then_addr(target: &Target, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&target.port.to_be_bytes());
    match &target.host {
        TargetHost::Ip(std::net::IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(std::net::IpAddr::V6(ip)) => {
            out.push(0x03);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(domain) => {
            if domain.len() > 255 {
                return Err(ProxyError::Protocol(
                    "target domain is longer than 255 bytes".to_string(),
                ));
            }
            out.push(0x02);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}
