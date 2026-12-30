use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use uuid::Uuid;
use xudao_common::vless::{ClientFingerprint, VlessTlsProfile};

use crate::{ConfigError, StreamTransport, VlessOutbound};

#[derive(Deserialize)]
struct RealityOptions {
    #[serde(alias = "public-key")]
    public_key: String,
    #[serde(default, alias = "short-id")]
    short_id: String,
    #[serde(default, alias = "support-x25519mlkem768")]
    support_x25519mlkem768: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

pub(crate) fn validate_profile<'de, D: Deserializer<'de>>(
    outbound: &VlessOutbound,
    name: &str,
    client_fingerprint: Option<&str>,
    flow: Option<&str>,
    reality: Option<D>,
) -> Result<VlessTlsProfile, ConfigError> {
    let flow = flow
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"));
    let vision = match flow {
        Some("xtls-rprx-vision") => true,
        Some(_) => return Err(unsupported("flow must be xtls-rprx-vision")),
        None => false,
    };
    if vision {
        if !outbound.tls || !matches!(outbound.transport, StreamTransport::Tcp) {
            return Err(unsupported("Vision requires TLS on raw TCP"));
        }
        if outbound.smux.is_some() {
            return Err(unsupported("Vision cannot use smux"));
        }
    }
    let has_reality = reality.is_some();
    if has_reality {
        if !outbound.tls || !matches!(outbound.transport, StreamTransport::Tcp) {
            return Err(unsupported("REALITY requires TLS on raw TCP"));
        }
        if outbound.smux.is_some() {
            return Err(unsupported("REALITY cannot use smux"));
        }
    }

    let client_fingerprint = client_fingerprint
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"));
    let fingerprint = match client_fingerprint {
        Some(value) if value.eq_ignore_ascii_case("chrome") => Some(ClientFingerprint::Chrome),
        Some(value) if value.eq_ignore_ascii_case("safari") => Some(ClientFingerprint::Safari),
        Some(value) if value.eq_ignore_ascii_case("ios") => Some(ClientFingerprint::Ios),
        None => None,
        _ => {
            return Err(unsupported(
                "client fingerprint must be chrome, safari, or ios",
            ));
        }
    };
    if fingerprint.is_some()
        && (!outbound.tls
            || !matches!(
                outbound.transport,
                StreamTransport::Tcp | StreamTransport::WebSocket(_)
            ))
    {
        return Err(unsupported(
            "browser fingerprints require TLS on TCP or WebSocket",
        ));
    }
    if has_reality && fingerprint.is_none() {
        return Err(unsupported(
            "REALITY requires a chrome, safari, or ios fingerprint",
        ));
    }
    // Ordinary unprofiled VLESS keeps the legacy path: no TLS server name or
    // profile validation, so an empty SNI stays accepted for plaintext nodes.
    if !has_reality && !vision && fingerprint.is_none() {
        return Ok(VlessTlsProfile::Default);
    }

    if Uuid::parse_str(&outbound.uuid).is_err() {
        return Err(invalid(name, "uuid must be a valid UUID"));
    }
    let server_name = outbound.sni.as_deref().unwrap_or(&outbound.server);
    let Some(reality) = reality else {
        if ServerName::try_from(server_name).is_err() {
            return Err(invalid(
                name,
                "TLS requires a valid server name or IP address",
            ));
        }
        return Ok(match (vision, fingerprint) {
            (true, fingerprint) => VlessTlsProfile::Vision(fingerprint),
            (false, Some(fingerprint)) => VlessTlsProfile::Browser(fingerprint),
            (false, None) => VlessTlsProfile::Default,
        });
    };
    let Some(fingerprint) = fingerprint else {
        return Err(unsupported(
            "REALITY requires a chrome, safari, or ios fingerprint",
        ));
    };
    if server_name.contains('_')
        || !matches!(
            ServerName::try_from(server_name),
            Ok(ServerName::DnsName(_))
        )
    {
        return Err(invalid(
            name,
            "REALITY requires a valid DNS name in SNI or, when omitted, in server",
        ));
    }

    let options = RealityOptions::deserialize(reality).map_err(|_| {
        invalid(
            name,
            "REALITY requires a public key and an optional string short ID",
        )
    })?;
    if options.support_x25519mlkem768 {
        return Err(unsupported("REALITY support-x25519mlkem768 is unsupported"));
    }
    if !options.extra.is_empty() {
        return Err(unsupported(
            "REALITY options beyond X25519 public key and short ID",
        ));
    }
    let public_key = match options.public_key.len() {
        43 => URL_SAFE_NO_PAD.decode(options.public_key),
        44 => URL_SAFE.decode(options.public_key),
        _ => return Err(invalid_public_key(name)),
    }
    .ok()
    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    .filter(|key| *key != [0; 32])
    .ok_or_else(|| invalid_public_key(name))?;

    let mut short_id = [0; 8];
    let len = options.short_id.len();
    if len > 16
        || !len.is_multiple_of(2)
        || hex::decode_to_slice(options.short_id, &mut short_id[..len / 2]).is_err()
    {
        return Err(invalid(
            name,
            "REALITY short ID must be even-length hexadecimal up to 8 bytes",
        ));
    }
    Ok(if vision {
        VlessTlsProfile::RealityVision {
            fingerprint,
            public_key,
            short_id,
        }
    } else {
        VlessTlsProfile::Reality {
            fingerprint,
            public_key,
            short_id,
        }
    })
}

pub(crate) fn invalid(name: &str, reason: &str) -> ConfigError {
    ConfigError::Invalid(format!(
        "VLESS outbound `{name}` {reason} [vless-invalid-option]"
    ))
}

fn invalid_public_key(name: &str) -> ConfigError {
    invalid(
        name,
        "REALITY public key must be a nonzero 32-byte URL-safe base64 X25519 key",
    )
}

fn unsupported(reason: &str) -> ConfigError {
    ConfigError::Unsupported(format!("VLESS {reason} [vless-unsupported-option]"))
}

pub(crate) fn unsupported_extra(field: &str) -> bool {
    matches!(
        field.replace('_', "-").as_str(),
        "ca" | "ca-str"
            | "certificate"
            | "certificate-fingerprint"
            | "client-cert"
            | "client-key"
            | "disable-sni"
            | "ech"
            | "ech-opts"
            | "global-client-fingerprint"
            | "insecure"
            | "mux"
            | "name-cert-verify"
            | "pinned-peer-cert-sha256"
            | "private-key"
            | "public-key"
            | "short-id"
            | "security"
            | "support-x25519mlkem768"
            | "tls-profile"
            | "transport"
    )
}

pub(crate) fn requires_vless_encryption(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && !value.eq_ignore_ascii_case("none")
}

pub(crate) fn unsupported_option(field: &str) -> String {
    format!("VLESS option `{field}` is unsupported [vless-unsupported-option]")
}
