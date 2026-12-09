use super::{Reader, SniffProtocol, Sniffed, normalize_domain};

// Header, shortest non-root QNAME, QTYPE and QCLASS.
const MIN_QUERY: usize = 12 + 3 + 4;
pub(super) const MAX_QUERY: usize = 4096;
const QUERY_FLAGS: u16 = 0x0100 | 0x0020 | 0x0010; // RD, AD, CD
const OPT: u16 = 41;

/// Inspect one complete plaintext DNS client message. The returned name is the
/// subject of a question and must only be used as routing/tracking metadata.
pub(super) fn parse_query(message: &[u8]) -> Option<Sniffed> {
    if !(MIN_QUERY..=MAX_QUERY).contains(&message.len()) {
        return None;
    }
    let mut reader = Reader::new(message);
    reader.u16()?; // transaction ID
    if reader.u16()? & !QUERY_FLAGS != 0 || reader.u16()? != 1 {
        return None;
    }
    if reader.u16()? != 0 || reader.u16()? != 0 {
        return None;
    }
    let additional = reader.u16()?;
    if additional > 1 {
        return None;
    }

    let mut name = [0; 253];
    let qname = question_name(&mut reader, &mut name)?;
    let qtype = reader.u16()?;
    if matches!(qtype, 0 | OPT | 249..=254 | 65535) || reader.u16()? != 1 {
        return None;
    }
    if additional == 1 {
        skip_edns(&mut reader)?;
    }
    if reader.remaining() != 0 {
        return None;
    }
    Some(Sniffed {
        domain: normalize_domain(qname)?,
        protocol: SniffProtocol::Dns,
        alpn: None,
    })
}

fn question_name<'a>(reader: &mut Reader<'_>, name: &'a mut [u8; 253]) -> Option<&'a [u8]> {
    let mut written = 0;
    loop {
        let len = usize::from(reader.u8()?);
        if len == 0 {
            return (written != 0).then_some(&name[..written]);
        }
        // Compression points to a prior name. None precedes the only question.
        if len > 63 {
            return None;
        }
        let label = reader.take(len)?;
        if label.contains(&b'.') {
            return None; // A literal dot inside a label would change its meaning.
        }
        if written != 0 {
            *name.get_mut(written)? = b'.';
            written += 1;
        }
        name.get_mut(written..written + len)?.copy_from_slice(label);
        written += len;
    }
}

fn skip_edns(reader: &mut Reader<'_>) -> Option<()> {
    if reader.u8()? != 0 || reader.u16()? != OPT {
        return None;
    }
    reader.u16()?; // advertised UDP buffer size
    if reader.u16()? != 0 || reader.u16()? & !0x8000 != 0 {
        return None; // EDNS version 0, query RCODE 0, optional DNSSEC OK bit
    }
    let len = usize::from(reader.u16()?);
    let mut options = Reader::new(reader.take(len)?);
    while options.remaining() != 0 {
        options.u16()?; // option code
        let len = usize::from(options.u16()?);
        options.take(len)?;
    }
    Some(())
}

fn tcp_message_len(data: &[u8]) -> Option<usize> {
    let len = usize::from(Reader::new(data).u16()?);
    (MIN_QUERY..=MAX_QUERY).contains(&len).then_some(len)
}

pub(super) fn parse_tcp(data: &[u8]) -> Option<Sniffed> {
    let len = tcp_message_len(data)?;
    parse_query(data.get(2..2 + len)?)
}

pub(super) fn tcp_incomplete(data: &[u8]) -> bool {
    data.len() < 2 || tcp_message_len(data).is_some_and(|len| data.len() < 2 + len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[u8]) -> Vec<u8> {
        let mut msg = vec![0xab, 0xcd, 1, 0x30, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(name);
        msg.extend_from_slice(&[0, 65, 0, 1]); // HTTPS IN
        msg
    }

    fn with_opt(mut query: Vec<u8>, options: &[u8]) -> Vec<u8> {
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0]);
        query.extend_from_slice(&(options.len() as u16).to_be_bytes());
        query.extend_from_slice(options);
        query
    }

    #[test]
    fn accepts_a_complete_question_and_skips_edns_options() {
        let msg = query(b"\x03_Ww\x07ExAmPlE\x00");
        for packet in [
            msg.clone(),
            with_opt(msg, &[0, 12, 0, 2, 0, 0, 0, 12, 0, 0]),
        ] {
            let found = parse_query(&packet).expect("complete query");
            assert_eq!(found.domain, "_ww.example");
            assert_eq!(found.protocol, SniffProtocol::Dns);
            for end in 0..packet.len() {
                assert!(parse_query(&packet[..end]).is_none(), "truncated at {end}");
            }
            assert!(parse_query(&[&packet[..], &[0]].concat()).is_none());
        }
    }

    #[test]
    fn ignores_ambiguous_headers_and_non_lookup_questions() {
        let msg = query(b"\x03www\x00");
        for (index, value) in [
            (2, 0x81),
            (2, 0x09),
            (2, 0x03),
            (3, 0x40),
            (3, 3), // QR, opcode, TC, Z, RCODE
            (5, 0),
            (5, 2),
            (7, 1),
            (9, 1),
            (11, 1),
            (11, 2),
            (msg.len() - 3, 0),
            (msg.len() - 3, 41),
            (msg.len() - 1, 3),
        ] {
            let mut bad = msg.clone();
            bad[index] = value;
            assert!(parse_query(&bad).is_none(), "byte {index} = {value}");
        }
        for options in [&[0, 12, 0, 2, 0][..], &[0, 12, 0]] {
            assert!(parse_query(&with_opt(msg.clone(), options)).is_none());
        }
        let opt = with_opt(msg.clone(), &[]);
        for offset in [0, 2, 5, 6, 8, 10] {
            let mut bad = opt.clone();
            bad[msg.len() + offset] = 1;
            assert!(parse_query(&bad).is_none(), "OPT byte {offset}");
        }
    }

    #[test]
    fn ignores_compression_and_unrepresentable_labels() {
        for name in [
            &b"\xc0\x0c"[..],
            b"\x01x\xc0\x0c",
            b"\xc0\x00",
            b"\xc0\x12",
            b"\xff\xff",
            b"\x40",
            b"\x80",
            b"\x00",
            b"\x03a.b\x00",
            b"\x02a.\x00",
            b"\x01\xff\x00",
            b"\x02a\n\x00",
            b"\x03-b-\x00",
            b"\x03127\x010\x010\x011\x00",
        ] {
            assert!(parse_query(&query(name)).is_none(), "name {name:?}");
        }
    }

    #[test]
    fn enforces_name_and_message_bounds() {
        let mut name = Vec::new();
        for len in [63, 63, 63, 61] {
            name.push(len);
            name.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        name.push(0);
        let msg = query(&name);
        assert_eq!(
            parse_query(&msg).expect("255 wire octets").domain.len(),
            253
        );
        name[192] += 1;
        name.insert(name.len() - 1, b'a');
        assert!(parse_query(&query(&name)).is_none());

        let padding_len = MAX_QUERY - msg.len() - 11 - 4;
        let mut options = vec![0, 12];
        options.extend_from_slice(&(padding_len as u16).to_be_bytes());
        options.resize(4 + padding_len, 0);
        let packet = with_opt(msg.clone(), &options);
        assert_eq!(packet.len(), MAX_QUERY);
        assert!(parse_query(&packet).is_some());
        options[2..4].copy_from_slice(&((padding_len + 1) as u16).to_be_bytes());
        options.push(0);
        assert!(parse_query(&with_opt(msg, &options)).is_none());
    }

    #[test]
    fn tcp_requires_the_first_complete_bounded_frame() {
        let query = query(b"\x03www\x00");
        let mut stream = (query.len() as u16).to_be_bytes().to_vec();
        stream.extend_from_slice(&query);
        for end in 0..stream.len() {
            assert!(tcp_incomplete(&stream[..end]));
            assert!(parse_tcp(&stream[..end]).is_none());
        }
        stream.extend_from_slice(&[0, 2, 0, 0]);
        assert!(!tcp_incomplete(&stream));
        assert_eq!(parse_tcp(&stream).expect("first frame").domain, "www");
        for prefix in [0, 12, MAX_QUERY + 1, 65535] {
            stream[..2].copy_from_slice(&(prefix as u16).to_be_bytes());
            assert!(!tcp_incomplete(&stream));
            assert!(parse_tcp(&stream).is_none());
        }
    }
}
