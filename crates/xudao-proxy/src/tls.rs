use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::time::{Duration, timeout};
use tokio_rustls::TlsConnector;

use crate::error::{ProxyError, Result};
use crate::{AsyncStream, BoxedStream};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Cache immutable configurations by verification mode and ALPN.
type CachedConfig = OnceLock<std::result::Result<Arc<ClientConfig>, String>>;
static VERIFIED_CONFIG: CachedConfig = OnceLock::new();
static SKIP_VERIFY_CONFIG: CachedConfig = OnceLock::new();
static H2_VERIFIED_CONFIG: CachedConfig = OnceLock::new();
static H2_SKIP_VERIFY_CONFIG: CachedConfig = OnceLock::new();

fn client_config(skip_cert_verify: bool, h2: bool) -> Result<Arc<ClientConfig>> {
    let cached = match (skip_cert_verify, h2) {
        (false, false) => &VERIFIED_CONFIG,
        (true, false) => &SKIP_VERIFY_CONFIG,
        (false, true) => &H2_VERIFIED_CONFIG,
        (true, true) => &H2_SKIP_VERIFY_CONFIG,
    };

    // Construction failure is deterministic (the provider and protocol
    // versions are fixed), so caching the error keeps OnceLock semantics while
    // every caller still receives a contextual error.
    cached
        .get_or_init(|| build_client_config(skip_cert_verify, h2))
        .clone()
        .map_err(ProxyError::Protocol)
}

#[allow(
    deprecated,
    reason = "The workspace selects ring for proxy TLS and Quinn"
)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_client_config(
    skip_cert_verify: bool,
    h2: bool,
) -> std::result::Result<Arc<ClientConfig>, String> {
    let provider = ring_provider();
    let supported_algorithms = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("failed to build TLS config: {error}"))?;

    let mut config = if skip_cert_verify {
        // The custom verifier never consults a trust anchor, so skip building
        // the unused webpki root store.
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification {
                supported: supported_algorithms,
            }))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if h2 {
        config.alpn_protocols.push(b"h2".to_vec());
    }
    Ok(Arc::new(config))
}

pub(crate) async fn wrap_tls<S>(
    server: &str,
    stream: S,
    sni: Option<&str>,
    skip_cert_verify: bool,
    h2: bool,
) -> Result<BoxedStream>
where
    S: AsyncStream + 'static,
{
    let config = client_config(skip_cert_verify, h2)?;

    let name = sni.unwrap_or(server);
    let server_name = match name.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(name.to_string()).map_err(|error| {
            ProxyError::Protocol(format!("invalid TLS server name `{name}`: {error}"))
        })?,
    };

    let handshake = TlsConnector::from(Arc::clone(&config)).connect(server_name, stream);
    match timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(stream)) => {
            if h2 && stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(ProxyError::Connect(
                    "TLS peer did not negotiate ALPN h2".to_string(),
                ));
            }
            Ok(Box::new(stream))
        }
        Ok(Err(error)) => Err(ProxyError::Tls(
            format!("TLS handshake with {name} failed"),
            Arc::new(error),
        )),
        Err(_) => Err(ProxyError::Timeout(format!(
            "TLS handshake with {name} timed out"
        ))),
    }
}

/// Certificate verifier used only when `skip-cert-verify` is enabled.
///
/// Handshake signatures are still checked against the presented certificate;
/// the chain of trust and hostname are not. This mirrors mihomo's behavior and
/// is opt-in per proxy through configuration.
struct NoCertificateVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for NoCertificateVerification {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NoCertificateVerification")
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_config_is_cached() {
        let first = client_config(false, false).expect("verified TLS config");
        let second = client_config(false, false).expect("verified TLS config");

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn skip_verify_config_is_cached_and_distinct_from_verified() {
        let verified = client_config(false, false).expect("verified TLS config");
        let first = client_config(true, false).expect("skip-verify TLS config");
        let second = client_config(true, false).expect("skip-verify TLS config");

        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&verified, &first));
    }
}
