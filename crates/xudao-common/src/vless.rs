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
    /// Ordinary TLS carrying the XTLS Vision flow, optionally with a browser profile.
    Vision(Option<ClientFingerprint>),
    /// REALITY peer authentication without the XTLS Vision flow.
    Reality {
        fingerprint: ClientFingerprint,
        public_key: [u8; 32],
        /// Decoded short ID with zero padding on the right.
        short_id: [u8; 8],
    },
    RealityVision {
        fingerprint: ClientFingerprint,
        public_key: [u8; 32],
        /// Decoded short ID with zero padding on the right.
        short_id: [u8; 8],
    },
}

impl VlessTlsProfile {
    /// Whether the outbound selects the XTLS Vision flow.
    pub fn vision(self) -> bool {
        matches!(self, Self::Vision(_) | Self::RealityVision { .. })
    }
}

impl fmt::Debug for VlessTlsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("Default"),
            Self::Browser(fingerprint) => f.debug_tuple("Browser").field(fingerprint).finish(),
            Self::Vision(fingerprint) => f.debug_tuple("Vision").field(fingerprint).finish(),
            Self::Reality { fingerprint, .. } => f
                .debug_struct("Reality")
                .field("fingerprint", fingerprint)
                .finish_non_exhaustive(),
            Self::RealityVision { fingerprint, .. } => f
                .debug_struct("RealityVision")
                .field("fingerprint", fingerprint)
                .finish_non_exhaustive(),
        }
    }
}
