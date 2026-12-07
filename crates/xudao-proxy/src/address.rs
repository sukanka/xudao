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
