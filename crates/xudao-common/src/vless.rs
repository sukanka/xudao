use std::fmt;

/// Browser ClientHello profiles available to VLESS TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFingerprint {
    Chrome,
    Safari,
    Ios,
}

/// Datagram framing and availability for a VLESS outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessUdpMode {
    Disabled,
    /// One fixed target in the command 2 request, followed by length-prefixed datagrams.
    Plain,
    /// One command 3 connection carrying addressed XUDP frames for a fixed flow.
    Xudp,
}

/// The TLS path selected by a VLESS outbound.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum VlessTlsProfile {
    #[default]
    Default,
    Browser(ClientFingerprint),
    RealityVision {
        fingerprint: ClientFingerprint,
        public_key: [u8; 32],
        /// Decoded short ID with zero padding on the right.
        short_id: [u8; 8],
    },
}

impl fmt::Debug for VlessTlsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("Default"),
            Self::Browser(fingerprint) => f.debug_tuple("Browser").field(fingerprint).finish(),
            Self::RealityVision { fingerprint, .. } => f
                .debug_struct("RealityVision")
                .field("fingerprint", fingerprint)
                .finish_non_exhaustive(),
        }
    }
}
