use std::{fmt, sync::Arc};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::parse_x509_certificate;

pub(super) fn verifier(
    pin: Option<[u8; 32]>,
    insecure: bool,
) -> Option<Arc<dyn ServerCertVerifier>> {
    if pin.is_none() && !insecure {
        return None; // Use rsteria2's ordinary WebPKI roots and hostname verification.
    }
    Some(Arc::new(PeerVerifier {
        pin,
        algorithms: crate::tls::ring_provider().signature_verification_algorithms,
    }))
}

struct PeerVerifier {
    pin: Option<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PeerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2PeerVerifier")
            .field("pinned", &self.pin.is_some())
            .finish()
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(pin) = self.pin {
            let matches = |cert: &CertificateDer<'_>| Sha256::digest(cert.as_ref())[..] == pin;
            if !matches(leaf) {
                let index = intermediates.iter().position(matches).ok_or_else(|| {
                    Error::General(
                        "Hysteria2 certificate fingerprint mismatch [hy2-fingerprint-mismatch]"
                            .into(),
                    )
                })?;
                verify_issuer_pin(
                    leaf,
                    &intermediates[..index],
                    &intermediates[index],
                    server_name,
                    now,
                    &self.algorithms,
                )
                .map_err(|_| {
                    Error::General(
                        "Hysteria2 pinned certificate chain is invalid [hy2-fingerprint-chain]"
                            .into(),
                    )
                })?;
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn verify_issuer_pin(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    issuer: &CertificateDer<'_>,
    server_name: &ServerName<'_>,
    now: UnixTime,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<(), webpki::Error> {
    // A WebPKI trust anchor retains the issuer key and name constraints. Mihomo
    // also checks the pinned certificate's validity, usages and path length.
    webpki::EndEntityCert::try_from(issuer)?; // Reject unhandled critical extensions on the anchor.
    let max_depth = issuer_constraints(issuer, now)?;
    let anchor = webpki::anchor_from_trusted_cert(issuer)?;
    let leaf = webpki::EndEntityCert::try_from(leaf)?;
    leaf.verify_for_usage(
        algorithms.all,
        &[anchor],
        intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        Some(&|path| {
            let mut depth = 0;
            for cert in path.intermediate_certificates() {
                // WebPKI checks CA status, EKU and path length on intermediates,
                // but ignores their keyCertSign bit during path building.
                issuer_constraints(&cert.der(), now)?;
                depth += 1;
            }
            if max_depth.is_some_and(|limit| depth > limit) {
                return Err(webpki::Error::PathLenConstraintViolated);
            }
            Ok(())
        }),
    )?;
    leaf.verify_is_valid_for_subject_name(server_name)
}

fn issuer_constraints(
    cert: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<Option<u32>, webpki::Error> {
    let (_, cert) = parse_x509_certificate(cert.as_ref()).map_err(|_| webpki::Error::BadDer)?;
    let now = i64::try_from(now.as_secs()).map_err(|_| webpki::Error::InvalidCertValidity)?;
    let validity = cert.validity();
    if !(validity.not_before.timestamp()..=validity.not_after.timestamp()).contains(&now) {
        return Err(webpki::Error::InvalidCertValidity);
    }
    let constraints = cert
        .basic_constraints()
        .map_err(|_| webpki::Error::BadDer)?
        .filter(|ext| ext.value.ca)
        .ok_or(webpki::Error::EndEntityUsedAsCa)?;
    if cert
        .key_usage()
        .map_err(|_| webpki::Error::BadDer)?
        .is_some_and(|ku| !ku.value.key_cert_sign())
        || cert
            .extended_key_usage()
            .map_err(|_| webpki::Error::BadDer)?
            .is_some_and(|eku| !eku.value.any && !eku.value.server_auth)
    {
        return Err(webpki::Error::UnknownIssuer);
    }
    Ok(constraints.value.path_len_constraint)
}
