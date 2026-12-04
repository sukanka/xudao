#![forbid(unsafe_code)]

mod domain_map;
mod server;

pub use domain_map::DomainMap;
pub use server::{DnsError, DnsService, Options, parse_upstreams, start};
