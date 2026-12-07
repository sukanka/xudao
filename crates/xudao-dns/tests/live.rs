use std::time::Duration;

use hickory_proto::rr::RecordType;
use xudao_dns::{Resolver, ResolverOptions};

/// Manual network smoke test. Run with:
/// `cargo test -p xudao-dns --test live -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires direct network access to 1.1.1.1"]
async fn resolves_via_cloudflare_doh() {
    let mut options = ResolverOptions::new(["https://1.1.1.1/dns-query".to_string()]);
    options.connect_timeout = Duration::from_secs(10);
    options.read_timeout = Duration::from_secs(10);
    let resolver = Resolver::new(options).expect("resolver");
    let addresses = resolver
        .resolve("example.com.", RecordType::A)
        .await
        .expect("live DoH resolution");
    assert!(!addresses.is_empty(), "no addresses returned");
    println!("1.1.1.1 DoH returned {addresses:?}");
}
