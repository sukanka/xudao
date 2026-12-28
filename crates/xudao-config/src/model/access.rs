//! Canonical per-inbound access policy shared by the engine snapshot.
//!
//! Addresses are canonicalized once (including IPv4-mapped IPv6 prefixes).
//! Credentials never appear in `Debug` output or diagnostics and are compared
//! with `subtle`'s constant-time equality.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net};
use subtle::ConstantTimeEq;
use xudao_common::inbound::{InboundAccess, InboundAuthenticator};

use crate::{Config, ConfigError};

/// Bound on configured users and CIDR entries per policy.
const MAX_USERS: usize = 256;
const MAX_CIDRS: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    user: String,
    pass: String,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Credential(<redacted>)")
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PolicyVerifier {
    users: Arc<Vec<Credential>>,
}

impl InboundAuthenticator for PolicyVerifier {
    fn verify(&self, user: &[u8], password: &[u8]) -> bool {
        let mut matched = false;
        for credential in self.users.iter() {
            let user_ok = credential.user.as_bytes().ct_eq(user);
            let pass_ok = credential.pass.as_bytes().ct_eq(password);
            matched |= (user_ok & pass_ok).unwrap_u8() == 1;
        }
        matched
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct InboundAccessPolicy {
    allowed: Vec<IpNet>,
    disallowed: Vec<IpNet>,
    skip_auth: Vec<IpNet>,
    verifier: Arc<PolicyVerifier>,
    udp: bool,
}

impl fmt::Debug for InboundAccessPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InboundAccessPolicy")
            .field("allowed", &self.allowed.len())
            .field("disallowed", &self.disallowed.len())
            .field("skip_auth", &self.skip_auth.len())
            .field("users", &self.verifier.users.len())
            .field("udp", &self.udp)
            .finish()
    }
}

fn invalid_cidr(field: &str, index: usize) -> ConfigError {
    ConfigError::Invalid(format!(
        "inbound access {field} entry {index} is not a valid CIDR"
    ))
}

/// Parse one CIDR, folding mapped IPv6 prefixes of /96 or longer to IPv4 and
/// truncating host bits so equal networks compare equal.
fn canonical_cidr(value: &str, field: &str, index: usize) -> Result<IpNet, ConfigError> {
    let net: IpNet = value
        .trim()
        .parse()
        .map_err(|_| invalid_cidr(field, index))?;
    let net = match net {
        IpNet::V6(v6) => {
            if let Some(v4) = v6.addr().to_ipv4_mapped() {
                let prefix = v6.prefix_len();
                if prefix < 96 {
                    return Err(invalid_cidr(field, index));
                }
                IpNet::V4(Ipv4Net::new(v4, prefix - 96).map_err(|_| invalid_cidr(field, index))?)
            } else {
                IpNet::V6(v6)
            }
        }
        v4 => v4,
    };
    Ok(net.trunc())
}

fn parse_cidrs(values: &[&str], field: &str) -> Result<Vec<IpNet>, ConfigError> {
    if values.len() > MAX_CIDRS {
        return Err(ConfigError::Invalid(format!(
            "inbound access {field} has more than {MAX_CIDRS} entries"
        )));
    }
    values
        .iter()
        .enumerate()
        .map(|(index, value)| canonical_cidr(value, field, index))
        .collect()
}

fn is_control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

fn valid_credential(user: &str, pass: &str) -> bool {
    !user.is_empty()
        && user.len() <= 255
        && !user.contains(':')
        && !user.bytes().any(is_control)
        && !pass.is_empty()
        && pass.len() <= 255
        && !pass.bytes().any(is_control)
}

impl Config {
    /// Install or replace one canonical inbound access policy.
    ///
    /// Empty CIDR lists mean "allow all"; a disallowed match always wins.
    /// Users are required for authentication; an empty list leaves the policy
    /// active but credential-free (proxy-exempt behavior).
    #[allow(clippy::too_many_arguments)]
    pub fn set_inbound_access(
        &mut self,
        inbound: &str,
        allowed: &[&str],
        disallowed: &[&str],
        skip_auth: &[&str],
        users: &[(&str, &str)],
        udp: bool,
    ) -> Result<(), ConfigError> {
        if inbound.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "inbound access policy name is empty".to_string(),
            ));
        }
        if users.len() > MAX_USERS {
            return Err(ConfigError::Invalid(format!(
                "inbound access policy has more than {MAX_USERS} users"
            )));
        }
        let mut credentials = Vec::with_capacity(users.len());
        for (index, (user, pass)) in users.iter().enumerate() {
            if !valid_credential(user, pass) {
                return Err(ConfigError::Invalid(format!(
                    "inbound access user {index} must be 1-255 bytes without control characters or a colon in the name"
                )));
            }
            credentials.push(Credential {
                user: (*user).to_string(),
                pass: (*pass).to_string(),
            });
        }
        let verifier = Arc::new(PolicyVerifier {
            users: Arc::new(credentials),
        });
        self.inbound_access.insert(
            inbound.to_string(),
            InboundAccessPolicy {
                allowed: parse_cidrs(allowed, "allowed CIDR")?,
                disallowed: parse_cidrs(disallowed, "disallowed CIDR")?,
                skip_auth: parse_cidrs(skip_auth, "skip-auth CIDR")?,
                verifier,
                udp,
            },
        );
        Ok(())
    }

    /// Resolve the policy decision for one accepted connection.
    ///
    /// Any configured policy makes unlisted inbounds deny by default. No
    /// configured policy keeps the legacy `Allow` path.
    pub fn resolve_inbound_access(&self, inbound: &str, source: IpAddr) -> InboundAccess {
        if self.inbound_access.is_empty() {
            return InboundAccess::Allow;
        }
        let Some(policy) = self.inbound_access.get(inbound) else {
            return InboundAccess::Deny;
        };
        let source = source.to_canonical();
        if policy.disallowed.iter().any(|cidr| cidr.contains(&source))
            || (!policy.allowed.is_empty()
                && !policy.allowed.iter().any(|cidr| cidr.contains(&source)))
        {
            return InboundAccess::Deny;
        }
        if policy.skip_auth.iter().any(|cidr| cidr.contains(&source)) {
            return InboundAccess::Exempt;
        }
        if policy.verifier.users.is_empty() {
            return InboundAccess::Exempt;
        }
        let concrete = Arc::clone(&policy.verifier);
        let verifier: Arc<dyn InboundAuthenticator> = concrete;
        InboundAccess::Authenticate(verifier)
    }

    /// Whether a SOCKS UDP socket is bound for this explicit listener.
    ///
    /// A listener unknown to an active policy map is denied and gets no UDP.
    pub fn inbound_udp_enabled(&self, inbound: &str) -> bool {
        match self.inbound_access.get(inbound) {
            Some(policy) => policy.udp,
            None => self.inbound_access.is_empty(),
        }
    }

    /// Whether the live access policy map is unchanged for reload purposes.
    pub fn inbound_access_unchanged(&self, other: &Config) -> bool {
        self.inbound_access == other.inbound_access
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_config() -> Config {
        let mut config = Config::default();
        config
            .set_inbound_access(
                "mixed",
                &["::ffff:192.0.2.0/120", "2001:db8::/32"],
                &["::ffff:192.0.2.66/128"],
                &["192.0.2.0/28"],
                &[("alice", "secret")],
                true,
            )
            .expect("policy");
        config
    }

    #[test]
    fn no_policy_keeps_allow_and_unknown_is_denied_once_active() {
        assert!(matches!(
            Config::default().resolve_inbound_access("mixed", "192.0.2.1".parse().unwrap()),
            InboundAccess::Allow
        ));
        let config = policy_config();
        assert!(matches!(
            config.resolve_inbound_access("unknown", "192.0.2.1".parse().unwrap()),
            InboundAccess::Deny
        ));
    }

    #[test]
    fn mapped_v6_deny_and_allow_cover_ipv4_sources() {
        let config = policy_config();
        assert!(matches!(
            config.resolve_inbound_access("mixed", "192.0.2.66".parse().unwrap()),
            InboundAccess::Deny
        ));
        assert!(matches!(
            config.resolve_inbound_access("mixed", "192.0.2.20".parse().unwrap()),
            InboundAccess::Authenticate(_)
        ));
        assert!(matches!(
            config.resolve_inbound_access("mixed", "198.51.100.1".parse().unwrap()),
            InboundAccess::Deny
        ));
    }

    #[test]
    fn skip_auth_is_exempt_and_users_authenticate() {
        let config = policy_config();
        assert!(matches!(
            config.resolve_inbound_access("mixed", "192.0.2.7".parse().unwrap()),
            InboundAccess::Exempt
        ));
        let InboundAccess::Authenticate(verifier) =
            config.resolve_inbound_access("mixed", "192.0.2.20".parse().unwrap())
        else {
            panic!("expected authentication");
        };
        assert!(verifier.verify(b"alice", b"secret"));
        assert!(!verifier.verify(b"alice", b"wrong"));
        assert!(!verifier.verify(b"bob", b"secret"));
    }

    #[test]
    fn mapped_ipv4_source_is_canonicalized() {
        let config = policy_config();
        let mapped: IpAddr = "::ffff:192.0.2.20".parse().unwrap();
        assert!(matches!(
            config.resolve_inbound_access("mixed", mapped),
            InboundAccess::Authenticate(_)
        ));
    }

    #[test]
    fn plain_v6_and_mapped_zero_prefix_keep_family_semantics() {
        let mut six = Config::default();
        six.set_inbound_access("six", &["::/0"], &[], &[], &[], true)
            .expect("v6 default");
        assert!(matches!(
            six.resolve_inbound_access("six", "2001:db8::1".parse().unwrap()),
            InboundAccess::Exempt
        ));
        assert!(matches!(
            six.resolve_inbound_access("six", "192.0.2.1".parse().unwrap()),
            InboundAccess::Deny
        ));

        let mut mapped_zero = Config::default();
        mapped_zero
            .set_inbound_access("v4", &["::ffff:0:0/96"], &[], &[], &[], true)
            .expect("mapped v4 default");
        assert!(matches!(
            mapped_zero.resolve_inbound_access("v4", "198.51.100.1".parse().unwrap()),
            InboundAccess::Exempt
        ));
        assert!(matches!(
            mapped_zero.resolve_inbound_access("v4", "2001:db8::1".parse().unwrap()),
            InboundAccess::Deny
        ));
    }

    #[test]
    fn ambiguous_mapped_prefix_is_rejected_without_echoing_input() {
        let mut config = Config::default();
        let error = config
            .set_inbound_access("mixed", &["::ffff:192.0.2.0/95"], &[], &[], &[], true)
            .expect_err("ambiguous mapped prefix");
        let message = error.to_string();
        assert!(!message.contains("192.0.2"), "{message}");
        assert!(!message.contains("/95"), "{message}");

        let error = config
            .set_inbound_access("mixed", &["not-a-cidr"], &[], &[], &[], true)
            .expect_err("invalid CIDR");
        let message = error.to_string();
        assert!(!message.contains("not-a-cidr"), "{message}");
    }

    #[test]
    fn credentials_reject_controls_and_colons_without_echoing_values() {
        let mut config = Config::default();
        let error = config
            .set_inbound_access("mixed", &[], &[], &[], &[("user:name", "pass")], true)
            .expect_err("colon in username");
        assert!(!error.to_string().contains("user:name"), "{error}");
        let error = config
            .set_inbound_access("mixed", &[], &[], &[], &[("user", "pass\nword")], true)
            .expect_err("control in password");
        assert!(!error.to_string().contains("pass\nword"), "{error}");
    }

    #[test]
    fn truncated_networks_compare_equal_and_udp_defaults_fail_closed() {
        let mut left = Config::default();
        left.set_inbound_access("mixed", &["192.0.2.5/24"], &[], &[], &[], true)
            .expect("left");
        let mut right = Config::default();
        right
            .set_inbound_access("mixed", &["192.0.2.0/24"], &[], &[], &[], true)
            .expect("right");
        assert!(left.inbound_access_unchanged(&right));

        let mut other = left.clone();
        assert!(left.inbound_access_unchanged(&other));
        other
            .set_inbound_access("mixed", &[], &[], &[], &[], false)
            .expect("replacement");
        assert!(!left.inbound_access_unchanged(&other));
        assert!(!other.inbound_udp_enabled("mixed"));
        assert!(!other.inbound_udp_enabled("unknown"));
        assert!(!left.inbound_udp_enabled("unknown"));
        assert!(Config::default().inbound_udp_enabled("unknown"));
    }

    #[test]
    fn debug_output_never_contains_credentials_or_cidrs() {
        let debug = format!("{:?}", policy_config());
        assert!(!debug.contains("alice"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
        assert!(!debug.contains("192.0.2"), "{debug}");
        assert!(debug.contains("users: 1"), "{debug}");
        assert!(debug.contains("allowed: 1"), "{debug}");
    }
}
