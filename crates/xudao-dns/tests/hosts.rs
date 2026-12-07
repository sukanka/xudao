mod support;

use std::net::IpAddr;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use xudao_dns::{Resolver, ResolverOptions};

#[tokio::test]
async fn system_hosts_file_is_used_only_when_enabled() {
    let directory = tempfile::tempdir().expect("temp dir");
    let hosts_path = directory.path().join("hosts");
    std::fs::write(&hosts_path, "127.0.0.1 localhost.test\n").expect("write hosts");

    let enabled = ResolverOptions {
        use_system_hosts: true,
        system_hosts_file: Some(hosts_path.clone()),
        ..ResolverOptions::default()
    };
    let resolver = Resolver::new(enabled).expect("resolver");
    let addresses = resolver
        .resolve("localhost.test.", RecordType::A)
        .await
        .expect("hosts answer");
    assert_eq!(
        addresses,
        vec!["127.0.0.1".parse::<IpAddr>().expect("address")]
    );

    let (upstream, upstream_task) = support::udp_upstream([192, 0, 2, 77], 1).await;
    let disabled = ResolverOptions {
        use_system_hosts: false,
        system_hosts_file: Some(hosts_path),
        connect_timeout: Duration::from_millis(500),
        read_timeout: Duration::from_millis(500),
        ..ResolverOptions::new([format!("udp://{upstream}")])
    };
    let resolver = Resolver::new(disabled).expect("resolver");
    let addresses = resolver
        .resolve("localhost.test.", RecordType::A)
        .await
        .expect("upstream answer");
    assert_eq!(
        addresses,
        vec!["192.0.2.77".parse::<IpAddr>().expect("address")]
    );
    upstream_task.await.expect("upstream task");
}
