use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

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

#[allow(deprecated)]
pub(crate) async fn wrap_tls<S>(
    server: &str,
    stream: S,
    sni: Option<&str>,
    skip_cert_verify: bool,
) -> Result<BoxedStream>
where
    S: AsyncStream + 'static,
{
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let supported_algorithms = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ProxyError::Protocol(format!("failed to build TLS config: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if skip_cert_verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(NoCertificateVerification {
                supported: supported_algorithms,
            }));
    }

    let name = sni.unwrap_or(server);
    let server_name = match name.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(name.to_string()).map_err(|error| {
            ProxyError::Protocol(format!("invalid TLS server name `{name}`: {error}"))
        })?,
    };

    let handshake = TlsConnector::from(Arc::new(config)).connect(server_name, stream);
    match timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(stream)) => Ok(Box::new(stream)),
        Ok(Err(error)) => Err(ProxyError::Connect(format!(
            "TLS handshake with {name} failed: {error}"
        ))),
        Err(_) => Err(ProxyError::Connect(format!(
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
