#![forbid(unsafe_code)]

mod cache;
mod doh3;
#[cfg(not(target_os = "linux"))]
mod domain_map;
#[cfg(target_os = "linux")]
#[path = "domain_map_linux.rs"]
mod domain_map;
mod doq;
mod doq_relay;
mod error;
mod fake_ip;
mod hosts;
mod policy;
pub mod resolver;
mod server;
mod upstream;

pub use cache::CacheAlgorithm;
#[cfg(target_os = "linux")]
pub use domain_map::DomainCandidates;
pub use domain_map::DomainMap;
pub use fake_ip::{FakeIpFilterMode, FakeIpSnapshot};
pub use hosts::HostsTable;
pub use policy::{DomainSet, DomainSetBuilder, PolicySet, PolicySetBuilder};
pub use resolver::{
    BoxedIo, DnsDatagramSession, DnsDialer, DnsMode, DnsStream, FallbackFilterOptions,
    MAX_DNS_DATAGRAM_BYTES, Resolver, ResolverOptions,
};
pub use server::{
    DnsError, DnsService, ListenerOptions, Options, Upstream, max_udp_payload, parse_upstreams,
    start, start_with_resolver, truncate_udp_response,
};
pub use upstream::{
    Nameserver, NameserverKind, NameserverSet, parse_nameserver, parse_nameservers,
};
