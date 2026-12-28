//! Inbound access policy shared by the proxy and the engine.
//!
//! The proxy consults [`InboundAccess`] before it parses any client bytes. The
//! engine implements [`InboundAuthenticator`] over its published snapshot, so
//! policy data and credentials never enter the proxy crate.

use std::fmt;
use std::sync::Arc;

/// Verifies one username/password pair for a restricted inbound.
///
/// Implementations must compare credentials without logging them. The proxy
/// passes the raw bytes from the protocol handshake and discards them without
/// formatting.
pub trait InboundAuthenticator: Send + Sync {
    /// Return whether `user` and `password` are accepted.
    fn verify(&self, user: &[u8], password: &[u8]) -> bool;
}

/// Access decision for a new connection accepted by an inbound listener.
#[derive(Clone, Default)]
pub enum InboundAccess {
    /// No configured policy; parse the handshake exactly as before.
    #[default]
    Allow,
    /// A policy exempts this source (skip-auth) but still restricts it: the
    /// proxy sanitizes one plain HTTP request and never requires credentials.
    Exempt,
    /// Close the connection before reading any client bytes.
    Deny,
    /// Require the supplied verifier at the protocol handshake.
    Authenticate(Arc<dyn InboundAuthenticator>),
}

// The verifier is opaque: Debug never exposes users, passwords, or the
// engine's policy snapshot.
impl fmt::Debug for InboundAccess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => formatter.write_str("Allow"),
            Self::Exempt => formatter.write_str("Exempt"),
            Self::Deny => formatter.write_str("Deny"),
            Self::Authenticate(_) => formatter.write_str("Authenticate"),
        }
    }
}
