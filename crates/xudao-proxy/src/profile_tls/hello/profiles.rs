// Profile tables adapted from github.com/metacubex/utls v1.9.0-alpha.1.
// Copyright 2017 Google Inc. All rights reserved.
// See third_party/utls/LICENSE and third_party/utls/README.md.

use shaped_rustls::{
    CertificateCompressionAlgorithm, NamedGroup, ProtocolVersion, SignatureScheme,
};

const SERVER_NAME: u16 = 0;
const STATUS_REQUEST: u16 = 5;
const SUPPORTED_GROUPS: u16 = 10;
const EC_POINT_FORMATS: u16 = 11;
pub(super) const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;
pub(super) const PADDING: u16 = 21;
const EXTENDED_MASTER_SECRET: u16 = 23;
pub(super) const COMPRESS_CERTIFICATE: u16 = 27;
pub(super) const SESSION_TICKET: u16 = 35;
const SUPPORTED_VERSIONS: u16 = 43;
pub(super) const COOKIE: u16 = 44;
const PSK_KEY_EXCHANGE_MODES: u16 = 45;
const KEY_SHARE: u16 = 51;
pub(super) const APPLICATION_SETTINGS: u16 = 17613;
pub(super) const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const RENEGOTIATION_INFO: u16 = 0xff01;

const TLS_1_3_AND_1_2: &[ProtocolVersion] = &[ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2];
const HYBRID_KEY_SHARES: &[NamedGroup] = &[NamedGroup::X25519MLKEM768, NamedGroup::X25519];

pub(super) struct BrowserProfile {
    pub(super) ciphers: &'static [u16],
    pub(super) groups: &'static [NamedGroup],
    pub(super) key_shares: &'static [NamedGroup],
    pub(super) signatures: &'static [SignatureScheme],
    pub(super) versions: &'static [ProtocolVersion],
    pub(super) extensions: &'static [u16],
    pub(super) certificate_compression: Option<CertificateCompressionAlgorithm>,
}

// GREASE slots are inserted by the plan. Extension IDs here are in uTLS preset order.
pub(super) const CHROME: BrowserProfile = BrowserProfile {
    ciphers: &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    groups: &[
        NamedGroup::X25519MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ],
    key_shares: HYBRID_KEY_SHARES,
    signatures: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA512,
    ],
    versions: TLS_1_3_AND_1_2,
    extensions: &[
        SERVER_NAME,
        EXTENDED_MASTER_SECRET,
        RENEGOTIATION_INFO,
        SUPPORTED_GROUPS,
        EC_POINT_FORMATS,
        SESSION_TICKET,
        ALPN,
        STATUS_REQUEST,
        SIGNATURE_ALGORITHMS,
        SIGNED_CERTIFICATE_TIMESTAMP,
        KEY_SHARE,
        PSK_KEY_EXCHANGE_MODES,
        SUPPORTED_VERSIONS,
        COMPRESS_CERTIFICATE,
        APPLICATION_SETTINGS,
        ENCRYPTED_CLIENT_HELLO,
    ],
    certificate_compression: Some(CertificateCompressionAlgorithm::Brotli),
};

pub(super) const SAFARI: BrowserProfile = BrowserProfile {
    ciphers: &[
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    groups: &[
        NamedGroup::X25519MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
        NamedGroup::secp521r1,
    ],
    key_shares: HYBRID_KEY_SHARES,
    signatures: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA1,
    ],
    versions: TLS_1_3_AND_1_2,
    extensions: &[
        SERVER_NAME,
        EXTENDED_MASTER_SECRET,
        RENEGOTIATION_INFO,
        SUPPORTED_GROUPS,
        EC_POINT_FORMATS,
        ALPN,
        STATUS_REQUEST,
        SIGNATURE_ALGORITHMS,
        SIGNED_CERTIFICATE_TIMESTAMP,
        KEY_SHARE,
        PSK_KEY_EXCHANGE_MODES,
        SUPPORTED_VERSIONS,
        COMPRESS_CERTIFICATE,
    ],
    certificate_compression: Some(CertificateCompressionAlgorithm::Zlib),
};

pub(super) const IOS: BrowserProfile = BrowserProfile {
    ciphers: &[
        0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023,
        0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035,
        0x002f, 0xc008, 0xc012, 0x000a,
    ],
    groups: &[
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
        NamedGroup::secp521r1,
    ],
    key_shares: &[NamedGroup::X25519],
    signatures: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_SHA1_Legacy,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA1,
    ],
    versions: &[
        ProtocolVersion::TLSv1_3,
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_1,
        ProtocolVersion::TLSv1_0,
    ],
    extensions: &[
        SERVER_NAME,
        EXTENDED_MASTER_SECRET,
        RENEGOTIATION_INFO,
        SUPPORTED_GROUPS,
        EC_POINT_FORMATS,
        ALPN,
        STATUS_REQUEST,
        SIGNATURE_ALGORITHMS,
        SIGNED_CERTIFICATE_TIMESTAMP,
        KEY_SHARE,
        PSK_KEY_EXCHANGE_MODES,
        SUPPORTED_VERSIONS,
        PADDING,
    ],
    certificate_compression: None,
};
