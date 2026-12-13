use rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::quic::Version;
use rustls::{Side, SupportedCipherSuite};

use super::{MAX_TLS_SNIFF, Reader, SniffProtocol, Sniffed, parse_client_hello_handshake};

const MIN_INITIAL_DATAGRAM: usize = 1200;
const MAX_CONNECTION_ID: usize = 20;
const MAX_PACKET_NUMBER_LEN: usize = 4;
const HEADER_SAMPLE_LEN: usize = 16;

struct InitialHeader<'a> {
    version: Version,
    dcid: &'a [u8],
    connection: &'a [u8],
    packet: &'a [u8],
    pn_offset: usize,
    sample: &'a [u8],
}

fn initial_header(datagram: &[u8]) -> Option<InitialHeader<'_>> {
    if datagram.len() < MIN_INITIAL_DATAGRAM {
        return None;
    }
    let mut reader = Reader::new(datagram);
    let first = reader.u8()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = match (reader.take(4)?, first & 0x30) {
        (b"\x00\x00\x00\x01", 0x00) => Version::V1,
        (b"\x6b\x33\x43\xcf", 0x10) => Version::V2,
        _ => return None,
    };

    let dcid_len = usize::from(reader.u8()?);
    if dcid_len == 0 || dcid_len > MAX_CONNECTION_ID {
        return None;
    }
    let dcid = reader.take(dcid_len)?;
    let scid_len = usize::from(reader.u8()?);
    if scid_len > MAX_CONNECTION_ID {
        return None;
    }
    reader.take(scid_len)?;
    let connection = datagram.get(1..reader.position)?;
    let token_len = usize::try_from(read_varint(&mut reader)?).ok()?;
    if token_len == 0 && dcid_len < 8 {
        return None;
    }
    reader.take(token_len)?;
    let protected_len = usize::try_from(read_varint(&mut reader)?).ok()?;
    let pn_offset = reader.position;
    let protected = reader.take(protected_len)?;
    // RFC 9001 §5.4.2 fixes the sample offset independently of the encoded
    // packet number length. The sample cannot cross into a coalesced packet.
    let sample = protected.get(MAX_PACKET_NUMBER_LEN..MAX_PACKET_NUMBER_LEN + HEADER_SAMPLE_LEN)?;
    Some(InitialHeader {
        version,
        dcid,
        connection,
        packet: datagram.get(..reader.position)?,
        pn_offset,
        sample,
    })
}

const MAX_INITIAL_ID_LEN: usize = 4 + 2 * (1 + MAX_CONNECTION_ID);
pub(crate) type QuicInitialId = [u8; MAX_INITIAL_ID_LEN];

/// Match retries by wire version and both length-prefixed connection IDs.
/// The lengths make zero padding unambiguous. No payload is decrypted.
pub(crate) fn quic_initial_id(datagram: &[u8]) -> Option<QuicInitialId> {
    let connection = initial_header(datagram)?.connection;
    let mut id = [0; MAX_INITIAL_ID_LEN];
    id.get_mut(..connection.len())?.copy_from_slice(connection);
    Some(id)
}

/// Recover SNI from a QUIC v1 or v2 client Initial at the start of a datagram.
///
/// The first packet must contain the complete ClientHello, possibly in more
/// than one CRYPTO frame. Inspection is capped at 16 KiB and leaves the
/// original datagram unchanged.
pub fn parse_quic_initial(datagram: &[u8]) -> Option<Sniffed> {
    if datagram.len() > MAX_TLS_SNIFF {
        return None;
    }
    let InitialHeader {
        version,
        dcid,
        packet,
        pn_offset,
        sample,
        ..
    } = initial_header(datagram)?;
    let SupportedCipherSuite::Tls13(suite) = TLS13_AES_128_GCM_SHA256 else {
        return None;
    };
    let keys = suite.quic_suite()?.keys(dcid, Side::Server, version).remote;
    let mut packet = packet.to_vec();
    let (header, body) = packet.split_at_mut(pn_offset);
    let first = header.first_mut()?;
    keys.header
        .decrypt_in_place(sample, first, body.get_mut(..MAX_PACKET_NUMBER_LEN)?)
        .ok()?;
    if *first & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from(*first & 0x03) + 1;
    // The first client datagram has no prior packet number context. Use the
    // encoded value as the full number, as for the start of the Initial space.
    let packet_number = body
        .get(..pn_len)?
        .iter()
        .fold(0u64, |number, byte| (number << 8) | u64::from(*byte));
    let (header, ciphertext) = packet.split_at_mut(pn_offset + pn_len);
    let plaintext = keys
        .packet
        .decrypt_in_place(packet_number, header, ciphertext)
        .ok()?;
    parse_initial_frames(plaintext)
}

fn read_varint(reader: &mut Reader<'_>) -> Option<u64> {
    let first = reader.u8()?;
    let len = 1 << (first >> 6);
    Some(
        reader
            .take(len - 1)?
            .iter()
            .fold(u64::from(first & 0x3f), |value, byte| {
                (value << 8) | u64::from(*byte)
            }),
    )
}

fn parse_initial_frames(plaintext: &[u8]) -> Option<Sniffed> {
    let mut reader = Reader::new(plaintext);
    let mut crypto = Vec::new();
    let mut present = Vec::new();
    while reader.remaining() > 0 {
        // All supported frame types use a one-byte encoding.
        match reader.u8()? {
            0x00 | 0x01 => {} // PADDING or PING
            frame @ (0x02 | 0x03) => skip_ack(&mut reader, frame == 0x03)?,
            0x06 => {
                let offset = usize::try_from(read_varint(&mut reader)?).ok()?;
                let len = usize::try_from(read_varint(&mut reader)?).ok()?;
                let data = reader.take(len)?;
                let end = offset.checked_add(len)?;
                // A ClientHello longer than the entire plaintext cannot be
                // reassembled from this packet, regardless of CRYPTO offsets.
                if end > plaintext.len() {
                    return None;
                }
                if end > crypto.len() {
                    crypto.resize(end, 0);
                    present.resize(end, false);
                }
                for (index, &byte) in (offset..end).zip(data) {
                    if present[index] && crypto[index] != byte {
                        return None;
                    }
                    crypto[index] = byte;
                    present[index] = true;
                }
            }
            _ => return None,
        }
    }
    let contiguous = present
        .iter()
        .position(|&byte| !byte)
        .unwrap_or(crypto.len());
    parse_client_hello_handshake(crypto.get(..contiguous)?, SniffProtocol::Quic)
}

fn skip_ack(reader: &mut Reader<'_>, ecn: bool) -> Option<()> {
    let largest = read_varint(reader)?;
    read_varint(reader)?; // ACK delay
    let range_count = usize::try_from(read_varint(reader)?).ok()?;
    let mut smallest = largest.checked_sub(read_varint(reader)?)?;
    if range_count > reader.remaining() / 2 {
        return None;
    }
    for _ in 0..range_count {
        let gap = read_varint(reader)?;
        let range = read_varint(reader)?;
        smallest = smallest.checked_sub(gap + 2)?.checked_sub(range)?;
    }
    if ecn {
        for _ in 0..3 {
            read_varint(reader)?;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::client_hello;
    use super::*;

    // The protected Client Initial packets from Appendix A.2 of each RFC.
    const V1_INITIAL: &[u8] =
        include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
    const V2_INITIAL: &[u8] =
        include_bytes!("../../../../tests/fixtures/quic/rfc9369-client-initial.bin");

    #[test]
    fn parses_rfc_client_initials() {
        for datagram in [V1_INITIAL, V2_INITIAL] {
            let found = parse_quic_initial(datagram).expect("RFC Client Initial");
            assert_eq!(found.domain, "example.com");
            assert_eq!(found.protocol, SniffProtocol::Quic);
            assert_eq!(found.alpn, Some(vec![b"alpn".to_vec()]));
        }
    }

    #[test]
    fn initial_id_uses_only_the_version_and_length_prefixed_ids() {
        let id = quic_initial_id(V1_INITIAL).expect("v1");
        assert_ne!(id, quic_initial_id(V2_INITIAL).expect("v2"));

        let mut changed = V1_INITIAL.to_vec();
        changed[0] ^= 0x0f; // protected bits
        assert_eq!(quic_initial_id(&changed), Some(id));
        changed[6] ^= 1;
        assert_ne!(quic_initial_id(&changed).expect("other DCID"), id);

        let mut scid = V1_INITIAL.to_vec();
        scid[14] = 1;
        scid.insert(15, 0);
        assert_ne!(quic_initial_id(&scid).expect("zero byte SCID"), id);
    }

    #[test]
    fn rejects_invalid_client_initials() {
        for (initial, non_initial_type) in [(V1_INITIAL, 0x20), (V2_INITIAL, 0x30)] {
            for len in 0..initial.len() {
                assert!(quic_initial_id(&initial[..len]).is_none());
                assert!(
                    parse_quic_initial(&initial[..len]).is_none(),
                    "truncation at {len} bytes"
                );
            }
            let mut bad_tag = initial.to_vec();
            bad_tag[1199] ^= 1;
            assert_eq!(quic_initial_id(&bad_tag), quic_initial_id(initial));
            assert!(parse_quic_initial(&bad_tag).is_none());

            for (index, replacement) in [
                (0, 0x40),                    // short header
                (0, initial[0] & !0x40),      // missing fixed bit
                (0, 0xc0 | non_initial_type), // Handshake
                (1, 0xff),                    // unknown version
                (5, 0),                       // missing DCID
                (5, 21),                      // invalid DCID length
                (14, 21),                     // invalid SCID length
                (15, 0x7f),                   // token exceeds datagram
                (16, 0x7f),                   // declared packet length exceeds datagram
                (16, 19),                     // header protection sample crosses packet end
            ] {
                let mut malformed = initial.to_vec();
                malformed[index] = replacement;
                assert!(
                    quic_initial_id(&malformed).is_none(),
                    "changed byte {index}"
                );
                assert!(
                    parse_quic_initial(&malformed).is_none(),
                    "changed byte {index}"
                );
            }
        }
        let mut oversized = V1_INITIAL.to_vec();
        oversized.resize(MAX_TLS_SNIFF + 1, 0);
        assert!(parse_quic_initial(&oversized).is_none());
    }

    #[test]
    fn reassembles_out_of_order_crypto_frames() {
        let record = client_hello(Some("split.example"), None);
        let hello = &record[5..];
        let split = hello.len() / 2;
        // PING, ACK_ECN with one extra range, then the second CRYPTO chunk.
        let mut frames = vec![0x01, 0x03, 5, 0, 1, 0, 1, 1, 0, 0, 0];
        frames.extend_from_slice(&[0x06, split as u8, (hello.len() - split) as u8]);
        frames.extend_from_slice(&hello[split..]);
        assert!(parse_initial_frames(&frames).is_none());

        frames.extend_from_slice(&[0x06, 0, split as u8]);
        frames.extend_from_slice(&hello[..split]);
        frames.extend_from_slice(&[0x00; 8]);
        let found = parse_initial_frames(&frames).expect("reassembled ClientHello");
        assert_eq!(found.domain, "split.example");

        frames.extend_from_slice(&[0x06, 0, 1, hello[0] ^ 1]);
        assert!(parse_initial_frames(&frames).is_none());
    }

    #[test]
    fn rejects_malformed_client_hello_extension() {
        let mut record = client_hello(Some("example.com"), Some(&[b"h3"]));
        let alpn_len = record.len() - b"h3".len() - 1;
        record[alpn_len] = u8::MAX;
        assert!(parse_client_hello_handshake(&record[5..], SniffProtocol::Quic).is_none());
    }

    #[test]
    fn rejects_malformed_initial_frames() {
        for frames in [
            &[0x06, 0, 5, 0][..],          // truncated CRYPTO data
            &[0x06, 0x40][..],             // truncated variable-length integer
            &[0x06, 0x7f, 0xff, 1, 0][..], // offset beyond the inspection limit
            &[0x02, 0, 0, 0, 1][..],       // invalid ACK range
            &[0x08, 0, 0][..],             // STREAM is not an Initial frame
        ] {
            assert!(parse_initial_frames(frames).is_none());
        }
    }
}
