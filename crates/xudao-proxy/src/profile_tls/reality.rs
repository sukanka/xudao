use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{aead, agreement, constant_time, hkdf, hmac};
use shaped_rustls::client::{
    ClientHelloPlan, ClientHelloSessionId, FinalizesClientHello, FixedX25519KeyShare,
    ObservesX25519KeyShare,
};
use shaped_rustls::crypto::CryptoProvider;
use shaped_rustls::pki_types::CertificateDer;
use shaped_rustls::{CertificateError, Error};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

// Offsets in the encoded handshake message, starting at its handshake header.
const RANDOM_START: usize = 6;
const SALT_END: usize = RANDOM_START + 20;
const RANDOM_END: usize = RANDOM_START + 32;
const SESSION_ID_START: usize = RANDOM_END + 1;
const SESSION_ID_END: usize = SESSION_ID_START + 32;
const CLIENT_VERSION: [u8; 3] = [1, 8, 2];

pub(super) fn prepare(
    plan: ClientHelloPlan,
    provider: &CryptoProvider,
    public_key: &[u8; 32],
    short_id: [u8; 8],
) -> Result<(ClientHelloPlan, Arc<RealityProof>), Error> {
    let mut private_key = Zeroizing::new([0; 32]);
    let mut random = [0; 32];
    provider.secure_random.fill(&mut *private_key)?;
    provider.secure_random.fill(&mut random)?;

    let local = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_key[..])
        .map_err(|_| Error::General("REALITY X25519 key generation failed".into()))?;
    let expected_share = local
        .compute_public_key()
        .map_err(|_| Error::General("REALITY X25519 key generation failed".into()))?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, public_key);
    let key = agreement::agree(
        &local,
        peer,
        Error::General("REALITY X25519 agreement failed".into()),
        |shared| {
            if constant_time::verify_slices_are_equal(shared, &[0; 32]).is_ok() {
                return Err(Error::General("REALITY X25519 agreement failed".into()));
            }
            let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
            let prk = salt.extract(shared);
            let mut key = Zeroizing::new([0; 32]);
            prk.expand(&[b"REALITY"], &aead::AES_256_GCM)
                .and_then(|okm| okm.fill(&mut *key))
                .map_err(|_| {
                    Error::General("REALITY authentication key derivation failed".into())
                })?;
            Ok(key)
        },
    )?;

    let aead_key = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..])
        .map_err(|_| Error::General("REALITY AES-GCM initialization failed".into()))?;
    let proof = Arc::new(RealityProof::new(hmac::Key::new(
        hmac::HMAC_SHA512,
        &key[..],
    )));
    let seal = Arc::new(SessionIdSeal {
        key: Mutex::new(Some(aead::LessSafeKey::new(aead_key))),
        public_share: expected_share.as_ref().try_into().map_err(|_| {
            Error::General("REALITY X25519 public share has an invalid length".into())
        })?,
        share_observed: AtomicBool::new(false),
        short_id,
    });
    let share = FixedX25519KeyShare::new(*private_key).with_observer(seal.clone());
    let plan = plan
        .with_random(random)
        .with_session_id(ClientHelloSessionId::try_from(vec![0; 32])?)
        .with_fixed_x25519(share)
        .with_finalizer(seal);
    Ok((plan, proof))
}

struct SessionIdSeal {
    key: Mutex<Option<aead::LessSafeKey>>,
    public_share: [u8; 32],
    share_observed: AtomicBool,
    short_id: [u8; 8],
}

impl fmt::Debug for SessionIdSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionIdSeal")
    }
}

impl ObservesX25519KeyShare for SessionIdSeal {
    fn observe_x25519_key_share(&self, public_key: &[u8; 32]) -> Result<(), Error> {
        if *public_key != self.public_share {
            return Err(Error::General(
                "REALITY X25519 public share mismatch".into(),
            ));
        }
        self.share_observed.store(true, Ordering::Relaxed);
        Ok(())
    }
}

impl FinalizesClientHello for SessionIdSeal {
    fn finalize_client_hello(&self, hello: &mut Vec<u8>) -> Result<(), Error> {
        // Taking the key also rejects a second ClientHello after an HRR.
        let key = self
            .key
            .lock()
            .map_err(|_| Error::General("REALITY session seal unavailable".into()))?
            .take()
            .ok_or_else(|| Error::General("REALITY does not support HelloRetryRequest".into()))?;
        if !self.share_observed.load(Ordering::Relaxed) {
            return Err(Error::General(
                "REALITY ClientHello requires an X25519 share".into(),
            ));
        }
        if hello.first() != Some(&1)
            || hello.get(RANDOM_END) != Some(&32)
            || hello.len() < SESSION_ID_END
        {
            return Err(Error::General(
                "REALITY ClientHello has an invalid session ID".into(),
            ));
        }

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u32::try_from(elapsed.as_secs()).ok())
            .ok_or_else(|| {
                Error::General("system time is outside the REALITY timestamp range".into())
            })?;
        let mut payload = Zeroizing::new([0; 16]);
        payload[..3].copy_from_slice(&CLIENT_VERSION);
        payload[4..8].copy_from_slice(&timestamp.to_be_bytes());
        payload[8..].copy_from_slice(&self.short_id);
        let nonce = aead::Nonce::try_assume_unique_for_key(&hello[SALT_END..RANDOM_END])
            .map_err(|_| Error::General("REALITY ClientHello has an invalid nonce".into()))?;

        hello[SESSION_ID_START..SESSION_ID_END].fill(0);
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(hello.as_slice()), &mut payload[..])
            .map_err(|_| Error::General("REALITY session ID encryption failed".into()))?;
        hello[SESSION_ID_START..SESSION_ID_START + 16].copy_from_slice(&payload[..]);
        hello[SESSION_ID_START + 16..SESSION_ID_END].copy_from_slice(tag.as_ref());
        Ok(())
    }
}

pub(super) struct RealityProof {
    key: Mutex<Option<hmac::Key>>,
    verified: AtomicBool,
}

impl fmt::Debug for RealityProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityProof")
    }
}

impl RealityProof {
    fn new(key: hmac::Key) -> Self {
        Self {
            key: Mutex::new(Some(key)),
            verified: AtomicBool::new(false),
        }
    }

    pub(super) fn verified(&self) -> bool {
        self.verified.load(Ordering::Relaxed)
    }

    pub(super) fn verify(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        let failure =
            || Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
        let (remaining, cert) = parse_x509_certificate(certificate.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let public_key = cert.public_key();
        let signature = &cert.signature_value;
        if !remaining.is_empty()
            || public_key.algorithm.algorithm != OID_SIG_ED25519
            || public_key.algorithm.parameters.is_some()
            || public_key.subject_public_key.unused_bits != 0
            || public_key.subject_public_key.data.len() != 32
            || signature.unused_bits != 0
        {
            return Err(failure());
        }
        let key = self
            .key
            .lock()
            .map_err(|_| failure())?
            .take()
            .ok_or_else(failure)?;
        hmac::verify(&key, &public_key.subject_public_key.data, &signature.data)
            .map_err(|_| failure())?;
        self.verified.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_seals_the_whole_hello_with_a_zero_session_id() {
        let key = [0x23; 32];
        let share = [0x42; 32];
        let short_id = [0x31; 8];
        let seal = SessionIdSeal {
            key: Mutex::new(Some(aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap(),
            ))),
            public_share: share,
            share_observed: AtomicBool::new(false),
            short_id,
        };
        let mut aad = vec![0; SESSION_ID_END + 12];
        aad[0] = 1;
        aad[RANDOM_START..RANDOM_END].fill(0x09);
        aad[RANDOM_END] = 32;
        aad[SESSION_ID_END..].fill(0x0a);
        let mut hello = aad.clone();

        assert!(seal.observe_x25519_key_share(&[0; 32]).is_err());
        seal.observe_x25519_key_share(&share).unwrap();
        seal.finalize_client_hello(&mut hello).unwrap();
        assert_eq!(hello[..SESSION_ID_START], aad[..SESSION_ID_START]);
        assert_eq!(hello[SESSION_ID_END..], aad[SESSION_ID_END..]);
        assert!(seal.finalize_client_hello(&mut hello).is_err());

        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap());
        let nonce = aead::Nonce::try_assume_unique_for_key(&aad[SALT_END..RANDOM_END]).unwrap();
        let payload = key
            .open_in_place(
                nonce,
                aead::Aad::from(aad.as_slice()),
                &mut hello[SESSION_ID_START..SESSION_ID_END],
            )
            .unwrap();
        assert_eq!(payload.len(), 16);
        assert_eq!(payload[..4], [1, 8, 2, 0]);
        assert_eq!(payload[8..], short_id);
    }

    #[test]
    fn rejects_a_low_order_server_key() {
        let provider = shaped_rustls::crypto::aws_lc_rs::default_provider();
        assert!(prepare(ClientHelloPlan::new(), &provider, &[0; 32], [0; 8]).is_err());
    }

    #[test]
    fn certificate_proof_is_connection_local() {
        let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&signing_key)
            .unwrap();
        let verified_key = [0x28; 32];
        let authenticated_cert = {
            let mut der = certificate.der().to_vec();
            let mac = hmac::Key::new(hmac::HMAC_SHA512, &verified_key);
            let tag = hmac::sign(&mac, signing_key.public_key_raw());
            let offset = der.len() - tag.as_ref().len();
            der[offset..].copy_from_slice(tag.as_ref());
            CertificateDer::from(der)
        };

        let unauthenticated = RealityProof::new(hmac::Key::new(hmac::HMAC_SHA512, &verified_key));
        assert!(unauthenticated.verify(certificate.der()).is_err());
        assert!(!unauthenticated.verified());

        let other_connection = RealityProof::new(hmac::Key::new(hmac::HMAC_SHA512, &[0x12; 32]));
        assert!(other_connection.verify(&authenticated_cert).is_err());
        assert!(!other_connection.verified());

        let matching_connection =
            RealityProof::new(hmac::Key::new(hmac::HMAC_SHA512, &verified_key));
        assert!(matching_connection.verify(&authenticated_cert).is_ok());
        assert!(matching_connection.verified());
    }
}
