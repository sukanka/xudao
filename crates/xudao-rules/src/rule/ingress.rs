use std::fmt;

use super::{IntRanges, Rule, RuleParseError};

/// Observed ingress values for one admitted flow. Absence never implies zero.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct IngressFacts<'a> {
    pub inbound_type: Option<&'a str>,
    pub in_user: Option<&'a str>,
    pub dscp: Option<u8>,
    pub mac: Option<[u8; 6]>,
}

impl fmt::Debug for IngressFacts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngressFacts")
            .field("inbound_type", &self.inbound_type)
            .field("authenticated", &self.in_user.is_some())
            .field("dscp", &self.dscp)
            .field("mac_observed", &self.mac.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct InboundUsers(pub(super) String);

impl fmt::Debug for InboundUsers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Rule {
    pub fn in_type(value: &str, target: String) -> Result<Self, RuleParseError> {
        let value = value.to_ascii_uppercase();
        if !value.split('/').all(|item| {
            matches!(
                item.trim(),
                "HTTP"
                    | "HTTPS"
                    | "SOCKS"
                    | "SOCKS4"
                    | "SOCKS5"
                    | "SHADOWSOCKS"
                    | "SNELL"
                    | "VMESS"
                    | "VLESS"
                    | "REDIR"
                    | "TPROXY"
                    | "TROJAN"
                    | "TUNNEL"
                    | "TUN"
                    | "TUIC"
                    | "HYSTERIA2"
                    | "ANYTLS"
                    | "MIERU"
                    | "SUDOKU"
                    | "TRUSTTUNNEL"
                    | "NAIVE"
                    | "SHADOWQUIC"
                    | "INNER"
            )
        }) {
            return Err(RuleParseError::Invalid("invalid inbound type".into()));
        }
        Ok(Self::InType { value, target })
    }

    pub fn in_user(value: &str, target: String) -> Result<Self, RuleParseError> {
        if value.split('/').any(|item| item.trim().is_empty()) {
            return Err(RuleParseError::Invalid("empty inbound user".into()));
        }
        Ok(Self::InUser {
            value: InboundUsers(value.to_owned()),
            target,
        })
    }

    pub fn dscp(value: &str, target: String) -> Result<Self, RuleParseError> {
        let value = IntRanges::parse(
            value,
            |v| v.parse::<u8>().ok().filter(|n| *n <= 63),
            |_| RuleParseError::Invalid("DSCP requires ranges within 0..=63".into()),
        )?;
        Ok(Self::Dscp { value, target })
    }

    pub fn src_mac(value: &str, target: String) -> Result<Self, RuleParseError> {
        let invalid = || RuleParseError::Invalid("expected six hexadecimal MAC octets".into());
        let delimiter = if value.contains(':') { ':' } else { '-' };
        let mut parts = value.split(delimiter);
        let mut mac = [0u8; 6];
        for octet in &mut mac {
            let text = parts
                .next()
                .filter(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(invalid)?;
            *octet = u8::from_str_radix(text, 16).map_err(|_| invalid())?;
        }
        if parts.next().is_some() {
            return Err(invalid());
        }
        Ok(Self::SrcMac { value: mac, target })
    }
}
