use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at};

use super::super::{DnsMode, Resolver, ResolverOptions};
use super::*;

const NAME: &str = "proxy.test.";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);

fn positive(request: &Message, ttl: u32, addresses: &[IpAddr]) -> Message {
    let query = request.queries[0].clone();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    for address in addresses {
        let data = match address {
            IpAddr::V4(address) => RData::A(A(*address)),
            IpAddr::V6(address) => RData::AAAA(AAAA(*address)),
        };
        response.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
    }
    response
}

async fn mock(
    expected: usize,
    handler: impl Fn(usize, &Message) -> Message + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("mock bind");
    let address = socket.local_addr().expect("mock address");
    let count = Arc::new(AtomicUsize::new(0));
    let served = Arc::clone(&count);
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        for index in 0..expected {
            let mut buffer = [0u8; 1500];
            let (length, peer) = socket.recv_from(&mut buffer).await.expect("mock recv");
            served.fetch_add(1, Ordering::SeqCst);
            let request = Message::from_vec(&buffer[..length]).expect("mock request");
            socket
                .send_to(
                    &handler(index, &request).to_vec().expect("mock encode"),
                    peer,
                )
                .await
                .expect("mock send");
        }
    });
    (address, count, task)
}

async fn mock_delayed(
    expected: usize,
    delay: Duration,
    handler: impl Fn(usize, &Message) -> Message + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("mock bind");
    let address = socket.local_addr().expect("mock address");
    let count = Arc::new(AtomicUsize::new(0));
    let served = Arc::clone(&count);
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        for index in 0..expected {
            let mut buffer = [0u8; 1500];
            let (length, peer) = socket.recv_from(&mut buffer).await.expect("mock recv");
            served.fetch_add(1, Ordering::SeqCst);
            let request = Message::from_vec(&buffer[..length]).expect("mock request");
            tokio::time::sleep(delay).await;
            socket
                .send_to(
                    &handler(index, &request).to_vec().expect("mock encode"),
                    peer,
                )
                .await
                .expect("mock send");
        }
    });
    (address, count, task)
}

async fn finish(task: JoinHandle<()>) {
    timeout(Duration::from_secs(3), task)
        .await
        .expect("mock exchange timed out")
        .expect("mock task");
}

fn endpoint(address: SocketAddr) -> String {
    format!("udp://{address}")
}

fn base_options(address: SocketAddr) -> ResolverOptions {
    let endpoint = endpoint(address);
    let mut options = ResolverOptions::new([endpoint.clone()]);
    options.proxy_server_nameservers = vec![endpoint];
    options.connect_timeout = Duration::from_millis(150);
    options.read_timeout = Duration::from_millis(150);
    options.ipv6 = false;
    options
}

fn resolver_for(address: SocketAddr) -> Resolver {
    Resolver::new(base_options(address)).expect("resolver")
}

fn key(name: &str, set_id: u64) -> ProxyCacheKey {
    ProxyCacheKey::new(Name::from_ascii(name).expect("name"), RecordType::A, set_id)
}

#[tokio::test]
async fn a_valid_answer_is_reused_without_renewal() {
    let (address, count, task) =
        mock(1, |_, request| positive(request, 30, &[ADDRESS.into()])).await;
    let resolver = resolver_for(address);
    assert_eq!(
        resolver.resolve_proxy_server("PROXY.TEST.").await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(resolver.proxy_cache.len(), 1);
    finish(task).await;
}

#[tokio::test]
async fn concurrent_cold_resolves_share_one_query() {
    let (address, count, task) = mock_delayed(1, Duration::from_millis(80), |_, request| {
        positive(request, 30, &[ADDRESS.into()])
    })
    .await;
    let resolver = Arc::new(resolver_for(address));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let resolver = Arc::clone(&resolver);
        tasks.push(tokio::spawn(async move {
            resolver.resolve_proxy_server(NAME).await
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap().unwrap(), vec![IpAddr::V4(ADDRESS)]);
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
    finish(task).await;
}

#[tokio::test]
async fn early_completion_wakes_a_waiter_and_a_drop_cancels() {
    let cache = ProxyCache::new(MAX_PROXY_CACHE_ENTRIES);
    let cache_key = key(NAME, 1);
    let Begin::Owner(owner) = cache.begin(cache_key.clone()) else {
        panic!("expected owner");
    };
    let Begin::Wait {
        mut receiver,
        deadline,
    } = cache.begin(cache_key.clone())
    else {
        panic!("expected waiter");
    };
    owner.complete(
        &[IpAddr::V4(ADDRESS)],
        Instant::now() + Duration::from_secs(30),
    );
    timeout_at(deadline, receiver.changed())
        .await
        .expect("wake")
        .expect("changed");
    assert_eq!(cache.get(&cache_key), Some(vec![IpAddr::V4(ADDRESS)]));

    let cache_key = key(NAME, 2);
    let Begin::Owner(owner) = cache.begin(cache_key.clone()) else {
        panic!("expected owner");
    };
    let Begin::Wait {
        mut receiver,
        deadline,
    } = cache.begin(cache_key.clone())
    else {
        panic!("expected waiter");
    };
    drop(owner);
    timeout_at(deadline, receiver.changed())
        .await
        .expect("cancel wake")
        .expect("changed");
    assert!(cache.get(&cache_key).is_none());
}

#[tokio::test]
async fn sharing_uses_one_absolute_window_and_separate_keys() {
    let cache = ProxyCache::new(MAX_PROXY_CACHE_ENTRIES);
    let cache_key = key(NAME, 1);
    let owner = match cache.begin(cache_key.clone()) {
        Begin::Owner(owner) => owner,
        _ => panic!("expected owner"),
    };
    let Begin::Wait {
        mut receiver,
        deadline,
    } = cache.begin(cache_key.clone())
    else {
        panic!("expected waiter");
    };
    let other = key("other.test.", 1);
    assert!(matches!(cache.begin(other), Begin::Owner(_)));
    assert!(
        timeout_at(deadline, receiver.changed()).await.is_err(),
        "the first registration's window is absolute"
    );
    assert!(cache.get(&cache_key).is_none());
    assert!(matches!(cache.begin(cache_key.clone()), Begin::Bypass));
    assert!(matches!(cache.begin(cache_key.clone()), Begin::Bypass));
    drop(owner);
    assert!(matches!(cache.begin(cache_key), Begin::Owner(_)));
}

#[tokio::test]
async fn late_owner_cannot_replace_newer_answers_or_leases() {
    let cache = ProxyCache::new(MAX_PROXY_CACHE_ENTRIES);
    let cache_key = key(NAME, 1);
    let Begin::Owner(owner) = cache.begin(cache_key.clone()) else {
        panic!("expected owner");
    };
    cache.publish(
        cache_key.clone(),
        &[IpAddr::V4(OTHER)],
        Instant::now() + Duration::from_secs(30),
    );
    owner.complete(
        &[IpAddr::V4(ADDRESS)],
        Instant::now() + Duration::from_secs(30),
    );
    assert_eq!(cache.get(&cache_key), Some(vec![IpAddr::V4(OTHER)]));

    cache.clear();
    let Begin::Owner(old) = cache.begin(cache_key.clone()) else {
        panic!("expected old owner");
    };
    cache.clear();
    let Begin::Owner(uncacheable) = cache.begin(cache_key.clone()) else {
        panic!("expected new owner");
    };
    drop(uncacheable);
    old.complete(
        &[IpAddr::V4(ADDRESS)],
        Instant::now() + Duration::from_secs(30),
    );
    assert!(cache.get(&cache_key).is_none());

    cache.clear();
    let Begin::Owner(old) = cache.begin(cache_key.clone()) else {
        panic!("expected old owner");
    };
    cache.clear();
    let Begin::Owner(new) = cache.begin(cache_key.clone()) else {
        panic!("expected new owner");
    };
    old.complete(
        &[IpAddr::V4(ADDRESS)],
        Instant::now() + Duration::from_secs(30),
    );
    assert!(cache.get(&cache_key).is_none());
    assert!(matches!(cache.begin(cache_key), Begin::Wait { .. }));
    drop(new);
}

#[tokio::test]
async fn the_waiter_budget_bypasses_without_a_second_window() {
    let cache = ProxyCache::new(MAX_PROXY_CACHE_ENTRIES);
    let cache_key = key(NAME, 1);
    let Begin::Owner(owner) = cache.begin(cache_key.clone()) else {
        panic!("expected owner");
    };
    for _ in 0..MAX_SHARED_WAITERS {
        assert!(matches!(cache.begin(cache_key.clone()), Begin::Wait { .. }));
    }
    assert!(matches!(cache.begin(cache_key.clone()), Begin::Bypass));
    assert!(matches!(cache.begin(cache_key.clone()), Begin::Bypass));
    drop(owner);
    assert!(matches!(cache.begin(cache_key), Begin::Owner(_)));
}

#[tokio::test]
async fn flush_and_a_new_resolver_start_empty() {
    let (address, count, task) = mock(3, |index, request| {
        if index == 0 {
            positive(request, 30, &[ADDRESS.into()])
        } else {
            positive(request, 30, &[OTHER.into()])
        }
    })
    .await;
    let resolver = resolver_for(address);
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    resolver.flush_cache().unwrap();
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(OTHER)]
    );
    drop(resolver);
    let fresh = resolver_for(address);
    assert_eq!(
        fresh.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(OTHER)]
    );
    assert_eq!(count.load(Ordering::SeqCst), 3);
    finish(task).await;
}

#[tokio::test]
async fn hosts_alias_and_fake_ip_answers_are_not_cached() {
    let (address, count, task) = mock(2, |index, request| {
        if index == 0 {
            positive(request, 30, &[ADDRESS.into()])
        } else {
            positive(request, 30, &[OTHER.into()])
        }
    })
    .await;
    let mut options = base_options(address);
    options.host_aliases = vec![("alias.test.".to_string(), NAME.to_string())];
    options.use_hosts = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver.resolve_proxy_server("alias.test.").await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert_eq!(
        resolver.resolve_proxy_server("alias.test.").await.unwrap(),
        vec![IpAddr::V4(OTHER)]
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    finish(task).await;

    let fake = Ipv4Addr::new(198, 18, 0, 1);
    let (address, count, task) = mock(2, move |index, request| {
        if index == 0 {
            positive(request, 30, &[IpAddr::V4(fake)])
        } else {
            positive(request, 30, &[OTHER.into()])
        }
    })
    .await;
    let mut options = base_options(address);
    options.mode = DnsMode::FakeIp;
    options.fake_ip_range = Some("198.18.0.0/24".parse().expect("range"));
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(fake)]
    );
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(OTHER)]
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    finish(task).await;
}

#[tokio::test]
async fn strict_normal_target_does_not_use_the_proxy_cache() {
    let (address, count, task) =
        mock(1, |_, request| positive(request, 30, &[ADDRESS.into()])).await;
    let mut options = base_options(address);
    options.nameservers.clear();
    options.strict = true;
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert!(resolver.resolve_proxy_target(NAME).await.is_err());
    assert_eq!(resolver.proxy_cache.len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    finish(task).await;
}

#[tokio::test]
async fn the_cache_is_scoped_to_the_set_that_answered() {
    let (slow, slow_count, slow_task) = mock(2, |_, request| {
        let mut response = positive(request, 30, &[]);
        response.metadata.response_code = ResponseCode::ServFail;
        response
    })
    .await;
    let (fast, fast_count, fast_task) =
        mock(1, |_, request| positive(request, 30, &[ADDRESS.into()])).await;
    let mut options = base_options(fast);
    options.proxy_server_nameservers = vec![endpoint(slow)];
    options.default_nameservers = vec![endpoint(fast)];
    let resolver = Resolver::new(options).unwrap();
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert_eq!(
        resolver.resolve_proxy_server(NAME).await.unwrap(),
        vec![IpAddr::V4(ADDRESS)]
    );
    assert_eq!(slow_count.load(Ordering::SeqCst), 2);
    assert_eq!(fast_count.load(Ordering::SeqCst), 1);
    finish(slow_task).await;
    finish(fast_task).await;
}

#[test]
fn cache_keys_keep_escaped_labels_and_fold_ascii_case() {
    let escaped = ProxyCacheKey::new(
        Name::from_ascii(r"xn--bcher-kva\.test.").expect("escaped"),
        RecordType::A,
        1,
    );
    let plain = key("xn--bcher-kva.test.", 1);
    assert_ne!(escaped, plain);
    let upper = ProxyCacheKey::new(
        Name::from_ascii("XN--BCHER-KVA.TEST.").expect("upper"),
        RecordType::A,
        1,
    );
    assert_eq!(upper, plain);
}

#[test]
fn cacheable_ttl_requires_one_complete_positive_answer() {
    let request = {
        let mut request = Message::new(7, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii(NAME).expect("name"),
            RecordType::A,
        ));
        request
    };
    let response = |ttl: u32, answers: &[RData]| {
        let mut response = Message::response(7, OpCode::Query);
        response.add_query(Query::query(
            Name::from_ascii(NAME).expect("name"),
            RecordType::A,
        ));
        for data in answers {
            response.add_answer(Record::from_rdata(
                Name::from_ascii(NAME).expect("name"),
                ttl,
                data.clone(),
            ));
        }
        response
    };
    let one = [IpAddr::V4(ADDRESS)];
    let two = [IpAddr::V4(ADDRESS), IpAddr::V4(OTHER)];
    let check = |ttl: u32, answers: &[RData], addresses: &[IpAddr]| {
        cacheable_ttl(&request, &response(ttl, answers), addresses)
    };
    assert_eq!(check(120, &[RData::A(A(ADDRESS))], &one), Some(60));
    assert_eq!(
        check(30, &[RData::A(A(ADDRESS)), RData::A(A(OTHER))], &two),
        Some(30)
    );
    assert_eq!(check(0, &[RData::A(A(ADDRESS))], &one), None);
    assert_eq!(
        check(i32::MAX as u32 + 1, &[RData::A(A(ADDRESS))], &one),
        None
    );
    let mut wrong_echo = response(30, &[RData::A(A(ADDRESS))]);
    wrong_echo.queries[0] = Query::query(
        Name::from_ascii("other.test.").expect("echo"),
        RecordType::A,
    );
    assert_eq!(check(30, &[RData::A(A(ADDRESS))], &one), Some(30));
    assert_eq!(cacheable_ttl(&request, &wrong_echo, &one), None);
    let mut truncated = response(30, &[RData::A(A(ADDRESS))]);
    truncated.metadata.truncation = true;
    assert_eq!(cacheable_ttl(&request, &truncated, &one), None);
    let mixed = response(
        30,
        &[
            RData::A(A(ADDRESS)),
            RData::AAAA(AAAA("2001:db8::1".parse().expect("v6"))),
        ],
    );
    assert_eq!(cacheable_ttl(&request, &mixed, &one), None);
    let many = vec![IpAddr::V4(ADDRESS); 17];
    let many_answers = vec![RData::A(A(ADDRESS)); 17];
    assert_eq!(
        cacheable_ttl(&request, &response(30, &many_answers), &many),
        None
    );
    assert_eq!(
        cacheable_ttl(
            &request,
            &response(
                30,
                &[RData::CNAME(CNAME(Name::from_ascii("x.test.").expect("x")))]
            ),
            &[]
        ),
        None
    );
}

#[test]
fn a_full_cache_evicts_oldest_and_zero_disables() {
    let cache = ProxyCache::new(MAX_PROXY_CACHE_ENTRIES);
    for index in 0..=MAX_PROXY_CACHE_ENTRIES {
        cache.publish(
            key(
                &format!("node{index}.test."),
                u64::try_from(index).expect("set"),
            ),
            &[IpAddr::V4(ADDRESS)],
            std::time::Instant::now() + Duration::from_secs(60),
        );
    }
    assert_eq!(cache.len(), MAX_PROXY_CACHE_ENTRIES);
    assert!(cache.get(&key("node0.test.", 0)).is_none());
    assert!(
        cache
            .get(&key(
                &format!("node{MAX_PROXY_CACHE_ENTRIES}.test."),
                u64::try_from(MAX_PROXY_CACHE_ENTRIES).expect("set"),
            ))
            .is_some()
    );
    let disabled = ProxyCache::new(0);
    disabled.publish(
        key(NAME, 1),
        &[IpAddr::V4(ADDRESS)],
        std::time::Instant::now() + Duration::from_secs(60),
    );
    assert!(disabled.get(&key(NAME, 1)).is_none());
}
