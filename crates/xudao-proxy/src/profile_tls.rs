mod hello;
mod reality;
mod stream;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, Resumption,
};
use shaped_rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature,
    verify_tls13_signature,
};
use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use shaped_rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, HandshakeKind, ProtocolVersion,
    RootCertStore, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio::time::timeout;
use xudao_common::vless::VlessTlsProfile;

use crate::error::{ProxyError, Result};

use self::reality::RealityProof;
pub(crate) use self::stream::ProfileTlsStream;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn connect_profile(
    tcp: TcpStream,
    server_name: &str,
    profile: &VlessTlsProfile,
    skip_cert_verify: bool,
    websocket: bool,
) -> Result<ProfileTlsStream> {
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| ProxyError::Protocol("invalid VLESS TLS server name".into()))?;
    let (config, proof) = client_config(profile, skip_cert_verify, websocket, None)
        .map_err(|error| ProxyError::Protocol(format!("VLESS TLS client setup failed: {error}")))?;
    let connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|error| ProxyError::Protocol(format!("VLESS TLS ClientHello failed: {error}")))?;
    let mut stream = ProfileTlsStream::new(tcp, connection);
    timeout(TLS_HANDSHAKE_TIMEOUT, stream.handshake())
        .await
        .map_err(|_| ProxyError::Timeout("VLESS TLS handshake timed out".into()))?
        .map_err(|error| ProxyError::Tls("VLESS TLS handshake failed".into(), Arc::new(error)))?;

    let connection = stream.connection();
    if let Some(proof) = proof
        && (!proof.verified()
            || connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || connection.handshake_kind() != Some(HandshakeKind::Full))
    {
        return Err(ProxyError::Connect(
            "REALITY TLS authentication failed".into(),
        ));
    }
    if websocket
        && connection
            .alpn_protocol()
            .is_some_and(|alpn| alpn != b"http/1.1")
    {
        return Err(ProxyError::Connect(
            "VLESS WebSocket requires HTTP/1.1".into(),
        ));
    }

    Ok(stream)
}

fn client_config(
    profile: &VlessTlsProfile,
    skip_cert_verify: bool,
    websocket: bool,
    roots: Option<Arc<RootCertStore>>,
) -> std::result::Result<(ClientConfig, Option<Arc<RealityProof>>), Error> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static BROWSER_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

    let provider = if matches!(
        profile,
        VlessTlsProfile::Browser(_) | VlessTlsProfile::Vision(Some(_))
    ) {
        BROWSER_PROVIDER.get_or_init(|| Arc::new(hello::crypto_provider()))
    } else {
        PROVIDER.get_or_init(|| Arc::new(aws_lc_rs::default_provider()))
    };
    let (plan, proof) = match *profile {
        VlessTlsProfile::Default | VlessTlsProfile::Vision(None) => (None, None),
        VlessTlsProfile::Browser(fingerprint) | VlessTlsProfile::Vision(Some(fingerprint)) => {
            (Some(hello::browser_plan(fingerprint, websocket)?), None)
        }
        VlessTlsProfile::Reality {
            fingerprint,
            public_key,
            short_id,
        }
        | VlessTlsProfile::RealityVision {
            fingerprint,
            public_key,
            short_id,
        } => {
            let plan = hello::reality_plan(fingerprint)?;
            let (plan, proof) = reality::prepare(plan, provider, &public_key, short_id)?;
            (Some(plan), Some(proof))
        }
    };

    let builder = ClientConfig::builder_with_provider(Arc::clone(provider));
    // The browser plan's advertised versions are independent of negotiation.
    let builder = if proof.is_some() {
        builder.with_protocol_versions(&[&shaped_rustls::version::TLS13])?
    } else {
        builder.with_safe_default_protocol_versions()?
    };
    let mut config = if skip_cert_verify || proof.is_some() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ProfileVerifier {
                algorithms: provider.signature_verification_algorithms,
                reality: proof.clone(),
            }))
            .with_no_client_auth()
    } else {
        let roots = roots.unwrap_or_else(|| {
            Arc::clone(ROOTS.get_or_init(|| {
                Arc::new(RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                })
            }))
        });
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    if websocket {
        config.alpn_protocols.push(b"http/1.1".to_vec());
    }
    if let Some(plan) = plan {
        config.client_hello_customizer = Some(Arc::new(ConnectionHello(Mutex::new(Some(plan)))));
    }
    Ok((config, proof))
}

#[derive(Debug)]
struct ConnectionHello(Mutex<Option<ClientHelloPlan>>);

impl ClientHelloCustomizer for ConnectionHello {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> std::result::Result<Option<ClientHelloPlan>, Error> {
        self.0
            .lock()
            .map_err(|_| Error::General("VLESS TLS ClientHello plan unavailable".into()))?
            .take()
            .map(Some)
            .ok_or_else(|| Error::General("VLESS TLS ClientHello plan already used".into()))
    }
}

#[derive(Debug)]
struct ProfileVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    reality: Option<Arc<RealityProof>>,
}

impl ServerCertVerifier for ProfileVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        if let Some(reality) = &self.reality {
            reality.verify(end_entity)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        if self.reality.is_some() {
            return Err(Error::General("REALITY requires TLS 1.3".into()));
        }
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use shaped_rustls::CertificateError;
    use xudao_common::vless::ClientFingerprint;

    use super::*;

    const SERVER_NAME: &str = "cover.example";

    fn reality_profile(fingerprint: ClientFingerprint) -> VlessTlsProfile {
        let server_key = aws_lc_rs::kx_group::X25519.start().unwrap();
        VlessTlsProfile::RealityVision {
            fingerprint,
            public_key: server_key.pub_key().try_into().unwrap(),
            short_id: [0; 8],
        }
    }

    #[test]
    fn reality_emits_a_client_hello_for_each_browser_profile() {
        for fingerprint in [
            ClientFingerprint::Chrome,
            ClientFingerprint::Safari,
            ClientFingerprint::Ios,
        ] {
            let profile = reality_profile(fingerprint);
            let (config, proof) = client_config(&profile, false, false, None).unwrap();
            let name = ServerName::try_from(SERVER_NAME).unwrap();
            let mut connection = ClientConnection::new(Arc::new(config), name).unwrap();
            assert!(connection.write_tls(&mut Vec::new()).unwrap() > 0);
            assert!(!proof.unwrap().verified());
        }
    }

    fn private_pki_peer() -> (Arc<rustls::ServerConfig>, Arc<RootCertStore>) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "VLESS TLS test CA");
        let ca = ca.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec![SERVER_NAME.into()]).unwrap();
        leaf.extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let leaf = leaf.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                leaf_key.serialize_der().try_into().unwrap(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        (Arc::new(server), Arc::new(roots))
    }

    fn handshake(
        config: ClientConfig,
        name: &'static str,
        server_config: &Arc<rustls::ServerConfig>,
    ) -> std::result::Result<ClientConnection, Error> {
        let name = ServerName::try_from(name).unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name)?;
        let mut server = rustls::ServerConnection::new(Arc::clone(server_config)).unwrap();
        let mut wire = Vec::new();

        while client.is_handshaking() || server.is_handshaking() {
            wire.clear();
            let sent = client.write_tls(&mut wire).unwrap();
            let mut from_client = wire.as_slice();
            while !from_client.is_empty() {
                assert_ne!(server.read_tls(&mut from_client).unwrap(), 0);
                server.process_new_packets().unwrap();
            }

            wire.clear();
            let received = server.write_tls(&mut wire).unwrap();
            let mut from_server = wire.as_slice();
            while !from_server.is_empty() {
                assert_ne!(client.read_tls(&mut from_server).unwrap(), 0);
                client.process_new_packets()?;
            }
            assert_ne!(sent + received, 0, "TLS handshake stalled");
        }

        Ok(client)
    }

    #[test]
    fn browser_profiles_verify_private_roots_and_hostname() {
        let (server, roots) = private_pki_peer();
        for fingerprint in [ClientFingerprint::Chrome, ClientFingerprint::Safari] {
            for (websocket, alpn) in [(false, b"h2".as_slice()), (true, b"http/1.1".as_slice())] {
                let profile = VlessTlsProfile::Browser(fingerprint);
                let (config, proof) =
                    client_config(&profile, false, websocket, Some(Arc::clone(&roots))).unwrap();
                assert!(proof.is_none());
                let client = handshake(config, SERVER_NAME, &server).unwrap();
                assert_eq!(client.alpn_protocol(), Some(alpn));

                let (config, _) =
                    client_config(&profile, false, websocket, Some(Arc::clone(&roots))).unwrap();
                assert!(matches!(
                    handshake(config, "wrong.example", &server).unwrap_err(),
                    Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
                ));
            }
        }
    }

    #[test]
    fn reality_rejects_a_webpki_valid_cover() {
        let (server, roots) = private_pki_peer();
        let fingerprint = ClientFingerprint::Chrome;
        let (config, _) = client_config(
            &VlessTlsProfile::Browser(fingerprint),
            false,
            false,
            Some(Arc::clone(&roots)),
        )
        .unwrap();
        handshake(config, SERVER_NAME, &server).unwrap();

        let (config, proof) =
            client_config(&reality_profile(fingerprint), false, false, Some(roots)).unwrap();
        assert_eq!(
            handshake(config, SERVER_NAME, &server).unwrap_err(),
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        );
        assert!(!proof.unwrap().verified());
    }
}
