//! An exact UDP diagnostic selects a receiver, which can be a wildcard or one
//! member of a reuseport group. Attribution needs one possible local sender.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::linux::SocketIdentity;

fn local_address(ip: IpAddr) -> bool {
    nix::ifaddrs::getifaddrs().is_ok_and(|mut addresses| {
        addresses.any(|interface| {
            interface.address.is_some_and(|address| {
                address
                    .as_sockaddr_in()
                    .is_some_and(|a| IpAddr::V4(a.ip()) == ip)
                    || address
                        .as_sockaddr_in6()
                        .is_some_and(|a| IpAddr::V6(a.ip()) == ip)
            })
        })
    })
}

// procfs writes address words in native byte order and ports as hex integers.
fn endpoint(value: &str) -> Option<SocketAddr> {
    let (hex, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match hex.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(hex)?)),
        32 => {
            let mut bytes = [0; 16];
            for (i, octets) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *octets = word(hex.get(i * 8..i * 8 + 8)?)?;
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

pub(super) fn unique_sender(
    local: SocketAddr,
    remote: SocketAddr,
    expected: SocketIdentity,
) -> Option<()> {
    if !local_address(local.ip()) {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(15);
    let mut rows = 0;
    let mut found = false;
    for (path, ipv6) in [
        ("/proc/thread-self/net/udp", false),
        ("/proc/thread-self/net/udp6", true),
    ] {
        if !ipv6 && local.is_ipv6() {
            continue;
        }
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if ipv6 && local.is_ipv4() && err.kind() == ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        loop {
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                break;
            }
            rows += 1;
            if rows > 4096 || Instant::now() >= deadline {
                return None;
            }
            let mut columns = line.split_ascii_whitespace().skip(1);
            let src = endpoint(columns.next()?)?;
            if src.port() != local.port() || !(src.ip().is_unspecified() || src.ip() == local.ip())
            {
                continue;
            }
            let dst = endpoint(columns.next()?)?;
            if dst.port() != 0 && (dst.port() != remote.port() || dst.ip() != remote.ip()) {
                continue;
            }
            let uid: u32 = columns.nth(4)?.parse().ok()?;
            let inode: u32 = columns.nth(1)?.parse().ok()?;
            if found || uid != expected.uid || inode != expected.inode {
                return None;
            }
            found = true;
        }
    }
    found.then_some(())
}
