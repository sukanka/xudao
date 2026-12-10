use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ProxyError, Result};
use crate::target::{Target, TargetHost};

const PACKET: [u8; 2] = [0x05, 0x02];
const DOMAIN: u8 = 0x00;
const IPV4: u8 = 0x01;
const IPV6: u8 = 0x02;
pub(super) const NO_ADDRESS: u8 = 0xff;
pub(super) const ASSOCIATION_ID: u16 = 1;
pub(super) const PACKET_HEADER_LEN: usize = 10;
pub(super) const MAX_FRAGMENTS: usize = 64;
pub(super) const MAX_PAYLOAD: usize = 65_507;
const MAX_RECEIVED_FRAME: usize = 1_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Host<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Address<'a> {
    pub(super) host: Host<'a>,
    pub(super) port: u16,
}

pub(super) struct Fragment<'a> {
    pub(super) packet_id: u16,
    pub(super) total: usize,
    pub(super) index: usize,
    pub(super) source: Option<Address<'a>>,
    pub(super) payload: &'a [u8],
}

pub(super) fn put_address(out: &mut Vec<u8>, target: &Target) -> Result<()> {
    if target.port == 0 {
        return Err(ProxyError::Protocol("TUIC target port is zero".to_owned()));
    }
    match &target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(IpAddr::V6(ip)) => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(domain) => {
            let length = u8::try_from(domain.len())
                .ok()
                .filter(|_| valid_domain(domain))
                .ok_or_else(|| ProxyError::Protocol("invalid TUIC target domain".to_owned()))?;
            out.extend_from_slice(&[DOMAIN, length]);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && !domain
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn read_address(input: &[u8]) -> Option<(Option<Address<'_>>, &[u8])> {
    let (&tag, input) = input.split_first()?;
    let (host, rest) = match tag {
        NO_ADDRESS => return Some((None, input)),
        DOMAIN => {
            let (&len, input) = input.split_first()?;
            let (bytes, rest) = input.split_at_checked(usize::from(len))?;
            let domain = std::str::from_utf8(bytes)
                .ok()
                .filter(|s| valid_domain(s))?;
            (Host::Domain(domain), rest)
        }
        IPV4 => {
            let (octets, rest) = input.split_first_chunk::<4>()?;
            (Host::Ip(Ipv4Addr::from(*octets).into()), rest)
        }
        IPV6 => {
            let (octets, rest) = input.split_first_chunk::<16>()?;
            (Host::Ip(Ipv6Addr::from(*octets).into()), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    let port = u16::from_be_bytes(*port);
    (port != 0).then_some((Some(Address { host, port }), rest))
}

pub(super) fn put_packet_header(
    out: &mut Vec<u8>,
    packet_id: u16,
    total: u8,
    index: u8,
    size: u16,
) {
    out.extend_from_slice(&PACKET);
    out.extend_from_slice(&ASSOCIATION_ID.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.extend_from_slice(&[total, index]);
    out.extend_from_slice(&size.to_be_bytes());
}

pub(super) fn read_fragment(input: &[u8]) -> Option<Fragment<'_>> {
    if input.len() > MAX_RECEIVED_FRAME {
        return None;
    }
    let (header, rest) = input.split_first_chunk::<PACKET_HEADER_LEN>()?;
    let [
        version,
        command,
        assoc_hi,
        assoc_lo,
        id_hi,
        id_lo,
        total,
        index,
        size_hi,
        size_lo,
    ] = *header;
    let total = usize::from(total);
    let index = usize::from(index);
    if [version, command] != PACKET
        || u16::from_be_bytes([assoc_hi, assoc_lo]) != ASSOCIATION_ID
        || total > MAX_FRAGMENTS
        || index >= total
    {
        return None;
    }
    let (source, payload) = read_address(rest)?;
    let size = usize::from(u16::from_be_bytes([size_hi, size_lo]));
    if (index == 0) != source.is_some() || payload.len() != size {
        return None;
    }
    Some(Fragment {
        packet_id: u16::from_be_bytes([id_hi, id_lo]),
        total,
        index,
        source,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_vectors() {
        let cases: [(&str, &[u8]); 3] = [
            ("192.0.2.9:4660", &[1, 192, 0, 2, 9, 0x12, 0x34]),
            (
                "[2001:db8::abcd]:4660",
                &[
                    2, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0x12, 0x34,
                ],
            ),
            ("e.test:4660", b"\x00\x06e.test\x12\x34"),
        ];
        for (authority, expected) in cases {
            let target = Target::parse_authority(authority).unwrap();
            let mut out = vec![5, 1];
            put_address(&mut out, &target).unwrap();
            assert_eq!(&out[2..], expected);
            let host = match &target.host {
                TargetHost::Ip(ip) => Host::Ip(*ip),
                TargetHost::Domain(domain) => Host::Domain(domain),
            };
            assert_eq!(
                read_address(expected),
                Some((Some(Address { host, port: 4660 }), &[][..]))
            );
            for truncated in 0..expected.len() {
                assert!(read_address(&expected[..truncated]).is_none());
            }
        }
        assert_eq!(read_address(&[0xff, 1]), Some((None, &[1][..])));
    }

    #[test]
    fn rejects_invalid_addresses_without_writing() {
        let mut out = vec![5, 1];
        for (host, port) in [
            (String::new(), 53),
            ("x".repeat(256), 53),
            ("x".to_owned(), 0),
        ] {
            let target = Target {
                host: TargetHost::Domain(host),
                port,
            };
            assert!(put_address(&mut out, &target).is_err());
            assert_eq!(out, [5, 1]);
        }
        for input in [
            &[3][..],
            &[0, 0, 0, 53],
            &[0, 1, 0xff, 0, 53],
            &[1, 192, 0, 2, 9, 0, 0],
        ] {
            assert!(read_address(input).is_none());
        }
    }

    #[test]
    fn packet_vector_and_header_validation() {
        let mut out = Vec::new();
        put_packet_header(&mut out, 0x1234, 2, 1, 3);
        out.extend_from_slice(&[NO_ADDRESS, 7, 8, 9]);
        assert_eq!(out, [5, 2, 0, 1, 0x12, 0x34, 2, 1, 0, 3, 0xff, 7, 8, 9]);
        let fragment = read_fragment(&out).unwrap();
        assert_eq!(fragment.packet_id, 0x1234);
        assert_eq!(fragment.total, 2);
        assert_eq!(fragment.index, 1);
        assert_eq!(fragment.source, None);
        assert_eq!(fragment.payload, [7, 8, 9]);

        for (offset, replacement) in [
            (0, 4),
            (1, 4),
            (3, 2),
            (6, 0),
            (6, 65),
            (7, 2),
            (7, 0),
            (9, 2),
            (9, 4),
        ] {
            let mut invalid = out.clone();
            invalid[offset] = replacement;
            assert!(read_fragment(&invalid).is_none(), "byte {offset}");
        }
        for truncated in 0..out.len() {
            assert!(read_fragment(&out[..truncated]).is_none());
        }
        let mut invalid = out[..PACKET_HEADER_LEN].to_vec();
        invalid.extend_from_slice(&[1, 192, 0, 2, 9, 0, 53, 7, 8, 9]);
        assert!(read_fragment(&invalid).is_none());
    }
}
