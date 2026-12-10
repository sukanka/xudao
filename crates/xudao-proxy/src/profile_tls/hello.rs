//! Per-connection ClientHello shaping for the pinned mihomo uTLS selectors.
//! See `third_party/utls/README.md` for the profile source.

use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};
use shaped_rustls::client::{
    ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
    ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols,
    ClientHelloCertificateCompressionAlgorithms, ClientHelloExactExtension,
    ClientHelloExactExtensions, ClientHelloExtensionOrder, ClientHelloExtensionPlan,
    ClientHelloForcedExtensions, ClientHelloGreaseExtension, ClientHelloGreasePlan,
    ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan, ClientHelloRawExtension,
    ClientHelloRawExtensions, ClientHelloRawKeyShare, ClientHelloRawKeyShares,
};
use shaped_rustls::crypto::aws_lc_rs::{self, kx_group};
use shaped_rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use shaped_rustls::ffdhe_groups::FfdheGroup;
use shaped_rustls::{CipherSuite, Error, NamedGroup, ProtocolVersion, SignatureScheme};
use xudao_common::vless::ClientFingerprint;

mod profiles;
#[cfg(test)]
mod tests;

use profiles::{
    APPLICATION_SETTINGS, CHROME, COMPRESS_CERTIFICATE, COOKIE, ENCRYPTED_CLIENT_HELLO, IOS,
    PADDING, SAFARI, SESSION_TICKET, SIGNATURE_ALGORITHMS,
};

pub(super) fn browser_plan(
    fingerprint: ClientFingerprint,
    websocket: bool,
) -> Result<ClientHelloPlan, Error> {
    profile_plan(fingerprint, websocket, None)
}

pub(super) fn reality_plan(fingerprint: ClientFingerprint) -> Result<ClientHelloPlan, Error> {
    profile_plan(fingerprint, false, Some(NamedGroup::X25519MLKEM768))
}

fn profile_plan(
    fingerprint: ClientFingerprint,
    websocket: bool,
    excluded_group: Option<NamedGroup>,
) -> Result<ClientHelloPlan, Error> {
    let profile = match fingerprint {
        ClientFingerprint::Chrome => &CHROME,
        ClientFingerprint::Safari => &SAFARI,
        ClientFingerprint::Ios => &IOS,
    };
    let mut seed = <StdRng as SeedableRng>::Seed::default();
    OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    let mut rng = StdRng::from_seed(seed);

    let mut extensions = profile.extensions.to_vec();
    let mut exact = vec![signature_extension(profile.signatures)?];
    let mut plan = ClientHelloPlan::new();
    if matches!(fingerprint, ClientFingerprint::Chrome) {
        // uTLS shuffles the full list and skips swaps involving either GREASE slot.
        for index in (1..extensions.len()).rev() {
            let other = rng.gen_range(0..=index + 1);
            if other != 0 {
                extensions.swap(index, other - 1);
            }
        }
        exact.push(ech_grease_extension(&mut rng)?);
        // The WebSocket ALPN override leaves the Chrome ALPS offer intact.
        let alps = ClientHelloRawExtension::new(APPLICATION_SETTINGS, b"\x00\x03\x02h2".to_vec())?;
        plan = plan.with_raw_extensions(ClientHelloRawExtensions::try_from(vec![alps])?);
    }

    let mut forced = ClientHelloForcedExtensions::new()
        .with_renegotiation_info_empty()
        .with_signed_certificate_timestamp_empty();
    let mut disabled = Vec::new();
    if extensions.contains(&SESSION_TICKET) {
        forced = forced.with_session_ticket_request();
    } else {
        disabled.push(SESSION_TICKET);
    }
    if let Some(algorithm) = profile.certificate_compression {
        plan = plan.with_certificate_compression_algorithms(
            ClientHelloCertificateCompressionAlgorithms::try_from(vec![algorithm])?,
        );
    } else {
        disabled.push(COMPRESS_CERTIFICATE);
    }
    if !disabled.is_empty() {
        plan = plan.with_extensions(ClientHelloExtensionPlan::try_from(disabled)?);
    }

    let has_padding = extensions.last() == Some(&PADDING);
    if has_padding {
        plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?);
    }
    // A retry cookie can be inserted anywhere before the final two slots in
    // uTLS. Reserve its position using the order that includes GREASE. The
    // shaping backend skips this slot when the handshake carries no cookie.
    let cookie_index = rng.gen_range(0..extensions.len());
    extensions.insert(cookie_index.saturating_sub(1), COOKIE);
    let first_grease_position = usize::from(cookie_index == 0);
    let second_grease_position = extensions.len() - usize::from(has_padding);

    let cipher_grease = grease_value(&mut rng);
    let group_grease = NamedGroup::from(grease_value(&mut rng));
    let version_grease = ProtocolVersion::from(grease_value(&mut rng));
    let first_grease_extension = grease_value(&mut rng);
    let mut second_grease_extension = grease_value(&mut rng);
    if second_grease_extension == first_grease_extension {
        second_grease_extension ^= 0x1010;
    }
    let grease = ClientHelloGreasePlan::new(cipher_grease)?
        .with_cipher_suite_position(0)
        .with_extension(ClientHelloGreaseExtension::new(
            first_grease_extension,
            first_grease_position,
            Vec::new(),
        )?)?
        .with_extension(ClientHelloGreaseExtension::new(
            second_grease_extension,
            second_grease_position,
            vec![0],
        )?)?;

    let alpn = if websocket {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    let ciphers = profile
        .ciphers
        .iter()
        .copied()
        .map(CipherSuite::from)
        .collect::<Vec<_>>();
    let include_group = |group: &NamedGroup| Some(*group) != excluded_group;
    let groups = std::iter::once(group_grease)
        .chain(profile.groups.iter().copied().filter(include_group))
        .collect::<Vec<_>>();
    let key_shares = profile
        .key_shares
        .iter()
        .copied()
        .filter(include_group)
        .collect::<Vec<_>>();
    let versions = std::iter::once(version_grease)
        .chain(profile.versions.iter().copied())
        .collect::<Vec<_>>();
    let grease_share = ClientHelloRawKeyShare::new_at(0, group_grease, vec![0])?;

    Ok(plan
        .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(ciphers)?)
        .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(groups)?)
        .with_advertised_supported_versions(ClientHelloAdvertisedSupportedVersions::try_from(
            versions,
        )?)
        .with_key_share_plan(ClientHelloKeySharePlan::try_from(key_shares)?)
        .with_raw_key_shares(ClientHelloRawKeyShares::try_from(vec![grease_share])?)
        .with_alpn_protocols(ClientHelloAlpnProtocols::try_from(alpn)?)
        .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?)
        .with_forced_extensions(forced)
        .with_extension_order(ClientHelloExtensionOrder::try_from(extensions)?)
        .with_grease(grease))
}

pub(super) fn crypto_provider() -> CryptoProvider {
    static HYBRID_GROUP: IndependentHybridGroup = IndependentHybridGroup(kx_group::X25519MLKEM768);

    let mut provider = aws_lc_rs::default_provider();
    for group in &mut provider.kx_groups {
        if group.name() == NamedGroup::X25519MLKEM768 {
            *group = &HYBRID_GROUP;
        }
    }
    provider
}

#[derive(Debug)]
struct IndependentHybridGroup(&'static dyn SupportedKxGroup);

impl SupportedKxGroup for IndependentHybridGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(IndependentHybridExchange(self.0.start()?)))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        self.0.start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0.usable_for_version(version)
    }
}

// Leave hybrid_component at its default so a planned X25519 share starts a
// separate exchange. The hybrid share and secret come from AWS-LC as usual.
struct IndependentHybridExchange(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for IndependentHybridExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        self.0.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

fn grease_value(rng: &mut StdRng) -> u16 {
    let byte = (rng.next_u32() as u8 & 0xf0) | 0x0a;
    u16::from_be_bytes([byte, byte])
}

fn signature_extension(schemes: &[SignatureScheme]) -> Result<ClientHelloExactExtension, Error> {
    // Preserve Apple's repeated RSA-PSS-SHA384 and legacy SHA-1 wire entries.
    // Negotiation and CertificateVerify still use the configured verifier.
    let byte_len = schemes.len() * size_of::<u16>();
    let mut payload = Vec::with_capacity(size_of::<u16>() + byte_len);
    payload.extend_from_slice(&(byte_len as u16).to_be_bytes());
    for scheme in schemes {
        payload.extend_from_slice(&u16::from(*scheme).to_be_bytes());
    }
    ClientHelloExactExtension::new(SIGNATURE_ALGORITHMS, payload)
}

fn ech_grease_extension(rng: &mut StdRng) -> Result<ClientHelloExactExtension, Error> {
    const CIPHERTEXT_LENGTHS: [u16; 4] = [144, 176, 208, 240];

    // The GREASE enc field is a fresh X25519 public key, as in HPKE's
    // encapsulation. The dummy ciphertext is random per the uTLS profile.
    let encapsulation = kx_group::X25519.start()?;
    let public_key = encapsulation.pub_key();
    let ciphertext_len = CIPHERTEXT_LENGTHS[rng.gen_range(0..CIPHERTEXT_LENGTHS.len())];
    let mut payload = Vec::with_capacity(10 + public_key.len() + usize::from(ciphertext_len));
    // Outer ClientHello, HKDF-SHA256, AES-128-GCM, and a random config ID.
    payload.extend_from_slice(&[0, 0, 1, 0, 1, rng.next_u32() as u8]);
    payload.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    payload.extend_from_slice(public_key);
    payload.extend_from_slice(&ciphertext_len.to_be_bytes());
    let ciphertext_start = payload.len();
    payload.resize(ciphertext_start + usize::from(ciphertext_len), 0);
    rng.fill_bytes(&mut payload[ciphertext_start..]);
    ClientHelloExactExtension::new(ENCRYPTED_CLIENT_HELLO, payload)
}
