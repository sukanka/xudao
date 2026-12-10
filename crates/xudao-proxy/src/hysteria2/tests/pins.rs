use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

struct Chain {
    certs: Vec<CertificateDer<'static>>,
    key: KeyPair,
    root_pem: String,
}

fn ca(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
}

impl Chain {
    fn new(name: &str, root: CertificateParams) -> TestResult<Self> {
        let root_key = KeyPair::generate()?;
        let root = root.self_signed(&root_key)?;
        let signing_key = KeyPair::generate()?;
        let issuer = ca("Hysteria2 test issuer").signed_by(&signing_key, &root, &root_key)?;
        let key = KeyPair::generate()?;
        let leaf = CertificateParams::new(vec![name.to_string()])?.signed_by(
            &key,
            &issuer,
            &signing_key,
        )?;
        Ok(Self {
            certs: vec![leaf.der().clone(), issuer.der().clone(), root.der().clone()],
            key,
            root_pem: root.pem(),
        })
    }

    fn pin(&self, i: usize) -> [u8; 32] {
        Sha256::digest(self.certs[i].as_ref()).into()
    }

    async fn open(
        &self,
        pin: Option<[u8; 32]>,
        skip: bool,
        ca_pem: Option<&str>,
        error: Option<&str>,
    ) -> TestResult {
        let endpoint = endpoint_with_chain(
            (Ipv4Addr::LOCALHOST, 0).into(),
            self.certs.clone(),
            &self.key,
        )?;
        let mut node = Hysteria2Outbound::new_with_tls(
            SERVER,
            endpoint.local_addr()?.port(),
            AUTH,
            Hysteria2Tls {
                sni: Some(SERVER),
                skip_cert_verify: skip,
                fingerprint: pin,
            },
            None,
            None,
        );
        if let Some(ca_pem) = ca_pem {
            Arc::get_mut(&mut node.shared)
                .expect("new outbound")
                .config
                .ca_pem
                .push_str(ca_pem);
        }
        let outbound = Outbound::Hysteria2(node);
        let (dialer, _) = loopback_dialer(1);
        let target = Target::parse_authority("target.example.invalid:53")?;

        let server = async {
            let incoming = endpoint.accept().await.ok_or("endpoint closed")?;
            if error.is_some() {
                assert!(
                    incoming.await.is_err(),
                    "server completed TLS on a failed certificate check"
                );
                Ok(None)
            } else {
                // Keep the HTTP/3 driver alive until the client receives the auth response.
                authenticate(incoming, 233).await.map(Some)
            }
        };
        let (server, tcp, udp) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                server,
                outbound.connect(&target, &dialer),
                outbound.connect_udp(&target, &dialer)
            )
        })
        .await?;
        let _peer = server?;
        for opened in [tcp.map(drop), udp.map(drop)] {
            if let Some(reason) = error {
                let err = opened.expect_err("refused handshake").to_string();
                assert!(err.contains(reason), "{err}");
                assert!(!err.contains(AUTH));
            } else {
                opened?;
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn quic_enforces_the_pin_before_hysteria_authentication() -> TestResult {
    let chain = Chain::new(SERVER, ca("Hysteria2 test root"))?;
    let mut mismatch = chain.pin(0);
    mismatch[31] ^= 1;
    for skip in [false, true] {
        chain.open(Some(chain.pin(0)), skip, None, None).await?;
        chain
            .open(
                Some(mismatch),
                skip,
                Some(&chain.root_pem),
                Some("hy2-fingerprint-mismatch"),
            )
            .await?;
    }
    chain.open(Some(chain.pin(1)), true, None, None).await?;
    chain.open(Some(chain.pin(2)), false, None, None).await?;
    chain.open(None, false, None, Some("certificate")).await?;
    chain.open(None, false, Some(&chain.root_pem), None).await?;
    chain.open(None, true, None, None).await?;
    Ok(())
}

#[tokio::test]
async fn issuer_pin_requires_the_name_and_chain_to_the_pinned_certificate() -> TestResult {
    let chain = Chain::new("another.example.invalid", ca("Hysteria2 test root"))?;
    chain.open(Some(chain.pin(0)), false, None, None).await?;
    chain
        .open(
            Some(chain.pin(1)),
            true,
            None,
            Some("hy2-fingerprint-chain"),
        )
        .await?;
    let mut chain = Chain::new(SERVER, ca("Hysteria2 test root"))?;
    let root_pin = chain.pin(2);
    chain.certs.pop();
    chain
        .open(
            Some(root_pin),
            false,
            Some(&chain.root_pem),
            Some("hy2-fingerprint-mismatch"),
        )
        .await?;
    let unrelated = ca("Unrelated test root").self_signed(&KeyPair::generate()?)?;
    chain.certs.push(unrelated.der().clone());
    chain
        .open(
            Some(chain.pin(2)),
            true,
            None,
            Some("hy2-fingerprint-chain"),
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn reissuing_a_certificate_with_the_same_key_changes_the_pin() -> TestResult {
    let mut chain = Chain::new(SERVER, ca("Hysteria2 test root"))?;
    let old_pin = chain.pin(0);
    let renewed = CertificateParams::new(vec![SERVER.to_string()])?.self_signed(&chain.key)?;
    chain.certs = vec![renewed.der().clone()];
    chain
        .open(Some(old_pin), true, None, Some("hy2-fingerprint-mismatch"))
        .await?;
    chain.open(Some(chain.pin(0)), false, None, None).await?;
    Ok(())
}

#[test]
fn issuer_pin_enforces_constraints_on_the_anchor() -> TestResult {
    let mut expired = ca("Expired");
    expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let mut client_only = ca("Client auth only");
    client_only
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let mut bad_usage = ca("Cannot sign certificates");
    bad_usage.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let mut no_intermediates = ca("No intermediates");
    no_intermediates.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    for root in [expired, client_only, bad_usage, no_intermediates] {
        let chain = Chain::new(SERVER, root)?;
        let verifier = certificate::verifier(Some(chain.pin(2)), true).expect("pin");
        assert!(
            verifier
                .verify_server_cert(
                    &chain.certs[0],
                    &chain.certs[1..],
                    &ServerName::try_from(SERVER)?,
                    &[],
                    UnixTime::now()
                )
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn pin_and_insecure_modes_require_a_valid_certificate_verify_signature() -> TestResult {
    use rustls::internal::msgs::codec::Codec;
    let cert = rcgen::generate_simple_self_signed(vec![SERVER.into()])?.cert;
    let pin = Sha256::digest(cert.der().as_ref()).into();
    // TLS DigitallySigned with ECDSA P-256/SHA-256 and an invalid signature.
    let signature = rustls::DigitallySignedStruct::read_bytes(&[4, 3, 0, 1, 0])
        .expect("encoded test signature");
    for (pin, skip) in [(Some(pin), true), (Some(pin), false), (None, true)] {
        let verifier = certificate::verifier(pin, skip).expect("custom verification");
        assert!(
            verifier
                .verify_tls13_signature(b"local test transcript", cert.der(), &signature)
                .is_err()
        );
    }
    Ok(())
}
