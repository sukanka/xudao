use std::collections::BTreeMap;
use std::sync::Arc;

use shaped_rustls::client::{ClientHelloContext, ClientHelloCustomizer, Resumption};
use shaped_rustls::pki_types::ServerName;
use shaped_rustls::version::{TLS12, TLS13};
use shaped_rustls::{ClientConfig, ClientConnection, RootCertStore, SupportedProtocolVersion};

use super::{
    ClientFingerprint, ClientHelloPlan, Error, browser_plan, crypto_provider, reality_plan,
};

const X25519: u16 = 29;
const X25519MLKEM768: u16 = 4588;
const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
const X25519_PUBLIC_KEY_LEN: usize = 32;

#[test]
fn chrome_and_safari_send_independent_x25519_shares() {
    for fingerprint in [ClientFingerprint::Chrome, ClientFingerprint::Safari] {
        let wire = client_hello(browser_plan(fingerprint, false).unwrap(), &[&TLS13, &TLS12]);
        let extensions = extensions(&wire);
        let (groups, shares) = groups_and_shares(&extensions);
        assert_eq!(groups[1..3], [X25519MLKEM768, X25519]);
        assert_eq!(shares.len(), 3);
        let (hybrid_group, hybrid_key) = shares[1];
        let (classical_group, classical_key) = shares[2];
        assert_eq!(hybrid_group, X25519MLKEM768);
        assert_eq!(classical_group, X25519);
        assert_eq!(
            hybrid_key.len(),
            MLKEM768_PUBLIC_KEY_LEN + X25519_PUBLIC_KEY_LEN
        );
        assert_eq!(classical_key.len(), X25519_PUBLIC_KEY_LEN);
        assert_ne!(&hybrid_key[MLKEM768_PUBLIC_KEY_LEN..], classical_key);
    }
}

#[test]
fn reality_sends_only_the_classical_share_and_grease() {
    for fingerprint in [
        ClientFingerprint::Chrome,
        ClientFingerprint::Safari,
        ClientFingerprint::Ios,
    ] {
        let wire = client_hello(reality_plan(fingerprint).unwrap(), &[&TLS13]);
        let extensions = extensions(&wire);
        let (groups, shares) = groups_and_shares(&extensions);
        assert_eq!(groups[1], X25519);
        assert!(!groups.contains(&X25519MLKEM768));
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[1].0, X25519);
        assert_eq!(shares[1].1.len(), X25519_PUBLIC_KEY_LEN);
        assert_eq!(extensions[&16], b"\x00\x0c\x02h2\x08http/1.1");

        if matches!(
            fingerprint,
            ClientFingerprint::Safari | ClientFingerprint::Ios
        ) {
            let (schemes, remainder) = extensions[&13][2..].as_chunks::<2>();
            assert!(remainder.is_empty());
            let rsa_pss_sha384_count = schemes
                .iter()
                .filter(|&&scheme| scheme == [0x08, 0x05])
                .count();
            assert_eq!(rsa_pss_sha384_count, 2);
        }
        if matches!(fingerprint, ClientFingerprint::Ios) {
            assert!(extensions[&21].iter().all(|byte| *byte == 0));
            assert_eq!(wire.len(), 5 + 512);
        }
    }
}

#[derive(Debug)]
struct HelloPlan(ClientHelloPlan);

impl ClientHelloCustomizer for HelloPlan {
    fn build_client_hello_plan(
        &self,
        _: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        Ok(Some(self.0.clone()))
    }
}

fn client_hello(plan: ClientHelloPlan, versions: &[&'static SupportedProtocolVersion]) -> Vec<u8> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.client_hello_customizer = Some(Arc::new(HelloPlan(plan)));
    let mut client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("example.test").unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    wire
}

fn extensions(mut wire: &[u8]) -> BTreeMap<u16, &[u8]> {
    assert_eq!(take(&mut wire, 3), [22, 3, 1]);
    let mut hello = take_u16_vector(&mut wire);
    assert_eq!(hello[0], 1);
    take(&mut hello, 4 + 2 + 32); // Handshake header, legacy version, random.
    let session_id_len = usize::from(take(&mut hello, 1)[0]);
    take(&mut hello, session_id_len);
    take_u16_vector(&mut hello); // Cipher suites.
    let compression_len = usize::from(take(&mut hello, 1)[0]);
    take(&mut hello, compression_len);
    let mut extensions = take_u16_vector(&mut hello);
    let mut result = BTreeMap::new();
    while !extensions.is_empty() {
        let id = take_u16(&mut extensions);
        let payload = take_u16_vector(&mut extensions);
        assert!(result.insert(id, payload).is_none());
    }
    result
}

fn groups_and_shares<'a>(extensions: &BTreeMap<u16, &'a [u8]>) -> (Vec<u16>, Vec<(u16, &'a [u8])>) {
    let mut supported_groups = extensions[&10];
    let (groups, remainder) = take_u16_vector(&mut supported_groups).as_chunks::<2>();
    assert!(remainder.is_empty());
    let groups = groups
        .iter()
        .copied()
        .map(u16::from_be_bytes)
        .collect::<Vec<_>>();
    let mut shares = Vec::new();
    let mut key_shares = extensions[&51];
    let mut payload = take_u16_vector(&mut key_shares);
    while !payload.is_empty() {
        let group = take_u16(&mut payload);
        shares.push((group, take_u16_vector(&mut payload)));
    }
    let grease = groups[0];
    assert_eq!(grease & 0x0f0f, 0x0a0a);
    assert_eq!(grease.to_be_bytes()[0], grease.to_be_bytes()[1]);
    assert_eq!(shares[0], (grease, &[0][..]));
    (groups, shares)
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> &'a [u8] {
    let (value, rest) = bytes.split_at(length);
    *bytes = rest;
    value
}

fn take_u16(bytes: &mut &[u8]) -> u16 {
    u16::from_be_bytes(take(bytes, 2).try_into().unwrap())
}

fn take_u16_vector<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let length = usize::from(take_u16(bytes));
    take(bytes, length)
}
