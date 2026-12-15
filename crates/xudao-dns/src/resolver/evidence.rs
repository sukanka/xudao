use super::*;

const MAX_CNAME_HOPS: usize = 16;

pub(super) fn address_question(request: &Message) -> Option<&Query> {
    let [query] = request.queries.as_slice() else {
        return None;
    };
    (request.metadata.op_code == OpCode::Query
        && query.query_class == DNSClass::IN
        && matches!(query.query_type, RecordType::A | RecordType::AAAA))
    .then_some(query)
}

impl Resolver {
    pub(super) fn learn_host(&self, name: &str, address: IpAddr) {
        if !self.is_fake_ip(address) {
            self.domain_map.insert(address, name, HOSTS_TTL);
        }
    }

    pub(super) fn learn_answers(
        &self,
        request: &Message,
        response: &Message,
        alias: Option<&Name>,
        cached_until: Option<Instant>,
    ) {
        let (Some(query), [echo]) = (address_question(request), response.queries.as_slice()) else {
            return;
        };
        if response.metadata.message_type != MessageType::Response
            || response.metadata.op_code != OpCode::Query
            || response.metadata.id != request.metadata.id
            || response.metadata.truncation
            || response.metadata.response_code != ResponseCode::NoError
            || echo.query_class != query.query_class
            || echo.query_type != query.query_type
            || !echo.name().eq_ignore_root(query.name())
        {
            return;
        }
        let Some((owner, ttl)) = terminal_owner(echo.name(), &response.answers, alias) else {
            return;
        };
        let domain = alias.unwrap_or(query.name()).to_ascii();
        let now = Instant::now();
        for record in &response.answers {
            if record.dns_class != DNSClass::IN || &record.name != owner {
                continue;
            }
            let Some(address) = answer_address(record, query.query_type) else {
                continue;
            };
            let ttl = ttl.min(record.ttl);
            if ttl == 0 || self.is_fake_ip(address) {
                continue;
            }
            let expires = now + Duration::from_secs(u64::from(ttl));
            self.domain_map.insert_until(
                address,
                &domain,
                cached_until.map_or(expires, |until| until.min(expires)),
            );
        }
    }
}

// Answer order is arbitrary. Bound the walk even for cycles, and reject
// conflicting aliases or a CNAME coexisting with address data at its owner.
fn terminal_owner<'a>(
    question: &'a Name,
    answers: &'a [Record],
    alias: Option<&'a Name>,
) -> Option<(&'a Name, u32)> {
    // Include the synthesized hosts CNAME in the same validation and hop budget.
    let mut owner = alias.unwrap_or(question);
    let mut ttl = if alias.is_some() { HOSTS_TTL } else { u32::MAX };
    for hop in 0..=MAX_CNAME_HOPS {
        let mut target = (hop == 0 && alias.is_some()).then_some(question);
        let mut has_address = false;
        for record in answers {
            if record.dns_class != DNSClass::IN || !record.name.eq_ignore_root(owner) {
                continue;
            }
            match &record.data {
                RData::CNAME(CNAME(next)) => {
                    if record.ttl == 0 || target.is_some_and(|name| name != next) {
                        return None;
                    }
                    ttl = ttl.min(record.ttl);
                    target = Some(next);
                }
                RData::A(_) | RData::AAAA(_) => has_address = true,
                _ => {}
            }
        }
        let Some(next) = target else {
            return has_address.then_some((owner, ttl));
        };
        if has_address || alias.is_some_and(|original| original.eq_ignore_root(next)) {
            return None;
        }
        owner = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;
    use crate::DomainCandidates::{Ambiguous, Unique, Unknown};

    fn name(domain: &str) -> Name {
        Name::from_ascii(domain).expect("name")
    }

    fn cname(owner: &str, target: &str, ttl: u32) -> Record {
        Record::from_rdata(name(owner), ttl, RData::CNAME(CNAME(name(target))))
    }

    fn address(owner: &str, last: u8, ttl: u32) -> Record {
        Record::from_rdata(name(owner), ttl, RData::A(A::new(192, 0, 2, last)))
    }

    #[tokio::test]
    async fn wire_answers_learn_only_the_question_and_reachable_addresses() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream");
        let resolver = Resolver::new(ResolverOptions {
            mode: DnsMode::FakeIp,
            fake_ip_filter: vec!["start.test".into()],
            ..ResolverOptions::new([upstream.local_addr().expect("address").to_string()])
        })
        .expect("resolver");
        let serve = async {
            let mut buf = [0; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.expect("query");
            let query = Message::from_vec(&buf[..len]).expect("parse");
            let mut response = synth_response(&query, None);
            let mut other_class = address("end.test.", 4, 60);
            other_class.dns_class = DNSClass::CH;
            response.answers = vec![
                address("end.test.", 1, 60),
                address("unrelated.test.", 2, 60),
                address("end.test.", 3, 0),
                other_class,
                Record::from_rdata(
                    name("end.test."),
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ),
                Record::from_rdata(name("end.test."), 60, RData::A(A::new(198, 18, 0, 1))),
                cname("mid.test.", "end.test.", 7),
                cname("start.test.", "mid.test.", 30),
            ];
            let bytes = response.to_vec().expect("encode");
            upstream.send_to(&bytes, peer).await.expect("send");
            bytes
        };
        let query = support::query_bytes("Start.Test.", RecordType::A, 7);
        let (sent, received) = timeout(Duration::from_secs(2), async {
            tokio::join!(serve, resolver.query(&query))
        })
        .await
        .expect("loopback timeout");
        assert_eq!(received.expect("forwarded reply"), sent);
        let response = Message::from_vec(&sent).expect("response");
        assert_eq!(
            terminal_owner(response.queries[0].name(), &response.answers, None),
            Some((&name("end.test."), 7))
        );
        let map = resolver.domain_map();
        assert_eq!(
            map.candidates(&[192, 0, 2, 1].into()),
            Unique("start.test".into())
        );
        for ip in [
            [192, 0, 2, 2],
            [192, 0, 2, 3],
            [192, 0, 2, 4],
            [198, 18, 0, 1],
        ] {
            assert_eq!(map.candidates(&ip.into()), Unknown);
        }
        assert_eq!(map.candidates(&Ipv6Addr::LOCALHOST.into()), Unknown);
        let fake = resolver.fake_ip_for("fake.test").expect("fake address");
        assert_eq!(map.candidates(&fake), Unknown);
        assert_eq!(resolver.domain_for_ip(fake).as_deref(), Some("fake.test"));
    }

    #[test]
    fn invalid_responses_and_expired_chains_cannot_supply_evidence() {
        let resolver = Resolver::new(ResolverOptions::default()).expect("resolver");
        let request = build_query("client.test.", RecordType::A).expect("question");
        let mut valid = synth_response(&request, Some(address("end.test.", 1, 60)));
        valid.add_answer(cname("client.test.", "end.test.", 30));
        let ip = IpAddr::from([192, 0, 2, 1]);
        let reject = |response: &Message| {
            resolver.learn_answers(&request, response, None, None);
            assert_eq!(resolver.domain_map().candidates(&ip), Unknown);
        };
        let mut wrong = valid.clone();
        wrong.queries[0].set_name(name("end.test."));
        reject(&wrong);
        let mut truncated = valid.clone();
        truncated.metadata.truncation = true;
        reject(&truncated);
        let mut negative = valid.clone();
        negative.metadata.response_code = ResponseCode::NXDomain;
        reject(&negative);
        let mut expired = valid.clone();
        expired.answers[1].ttl = 0;
        reject(&expired);
        let mut conflicting = valid.clone();
        conflicting.add_answer(cname("client.test.", "other.test.", 60));
        reject(&conflicting);
        let mut cycle = valid.clone();
        cycle.answers[1] = cname("client.test.", "client.test.", 30);
        reject(&cycle);
        resolver.learn_answers(&request, &valid, None, Some(Instant::now()));
        assert_eq!(resolver.domain_map().candidates(&ip), Unknown);
        resolver.learn_answers(&request, &valid, None, None);
        assert_eq!(
            resolver.domain_map().candidates(&ip),
            Unique("client.test".into())
        );
    }

    fn cache_answers(
        resolver: &Resolver,
        domain: &str,
        qtype: RecordType,
        answers: Vec<Record>,
        at: Instant,
    ) {
        let request = build_query(domain, qtype).expect("question");
        let mut response = synth_response(&request, None);
        response.answers = answers;
        let key = CacheKey {
            name: normalize_name(request.queries[0].name()),
            qtype: qtype.into(),
            qclass: DNSClass::IN.into(),
            set_id: resolver.normal.id(),
        };
        resolver
            .cache
            .insert_at(key, &response.to_vec().expect("encode"), at);
    }

    #[tokio::test]
    async fn ordinary_cache_hits_restore_expired_evidence_for_both_families() {
        let resolver = Resolver::new(ResolverOptions {
            strict: true,
            ..Default::default()
        })
        .expect("resolver");
        let map = resolver.domain_map();
        let cached = Instant::now() - Duration::from_secs(7170);
        let expires = cached + Duration::from_secs(7200);
        for (qtype, data) in [
            (RecordType::A, RData::A(A::new(192, 0, 2, 1))),
            (RecordType::AAAA, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
        ] {
            let record = Record::from_rdata(name("a.test."), 7200, data);
            let ip = answer_address(&record, qtype).expect("address");
            cache_answers(&resolver, "a.test.", qtype, vec![record], cached);
            map.insert(ip, "b.test", 60);
            assert_eq!(resolver.resolve("a.test", qtype).await.expect("hit"), [ip]);
            assert_eq!(
                map.candidates(&ip),
                Ambiguous {
                    names: vec!["b.test".into(), "a.test".into()],
                    overflow: false,
                }
            );
            assert_eq!(map.candidates_at(&ip, expires), Unique("b.test".into()));
        }
    }

    #[tokio::test]
    async fn hosts_alias_and_upstream_cannot_form_a_cycle_in_evidence() {
        let resolver = Resolver::new(ResolverOptions {
            strict: true,
            use_hosts: true,
            host_aliases: vec![("client.test".into(), "backend.test".into())],
            ..Default::default()
        })
        .expect("resolver");
        cache_answers(
            &resolver,
            "backend.test.",
            RecordType::A,
            vec![
                cname("backend.test.", "CLIENT.test.", 60),
                address("client.test.", 1, 60),
            ],
            Instant::now(),
        );
        let ip = IpAddr::from([192, 0, 2, 1]);
        assert_eq!(
            resolver
                .resolve("client.test", RecordType::A)
                .await
                .expect("unchanged reply"),
            [ip]
        );
        assert_eq!(resolver.domain_map().candidates(&ip), Unknown);
        resolver
            .resolve("backend.test", RecordType::A)
            .await
            .expect("valid direct question");
        assert_eq!(
            resolver.domain_map().candidates(&ip),
            Unique("backend.test".into())
        );
    }

    #[tokio::test]
    async fn idn_evidence_uses_ascii_labels_for_wire_alias_and_static_hosts() {
        let ip = IpAddr::from([192, 0, 2, 1]);
        let resolver = Resolver::new(ResolverOptions {
            strict: true,
            use_hosts: true,
            hosts: vec![("bücher.local".into(), vec![ip])],
            host_aliases: vec![("bücher.alias".into(), "xn--bcher-kva.test".into())],
            ..Default::default()
        })
        .expect("resolver");
        let target = "xn--bcher-kva.test.";
        cache_answers(
            &resolver,
            target,
            RecordType::A,
            vec![address(target, 1, 60)],
            Instant::now(),
        );
        for domain in [target, "xn--bcher-kva.alias.", "xn--bcher-kva.local."] {
            assert_eq!(
                resolver
                    .resolve(domain, RecordType::A)
                    .await
                    .expect("answer"),
                [ip]
            );
        }
        resolver
            .resolve_direct("bücher.local")
            .await
            .expect("static host");
        assert_eq!(
            resolver.domain_map().candidates(&ip),
            Ambiguous {
                names: vec![
                    "xn--bcher-kva.test".into(),
                    "xn--bcher-kva.alias".into(),
                    "xn--bcher-kva.local".into()
                ],
                overflow: false,
            }
        );
    }

    #[tokio::test]
    async fn direct_target_and_hosts_collisions_keep_original_names() {
        let (upstream, server) = support::udp_upstream([192, 0, 2, 1], 1).await;
        let ip = IpAddr::from([192, 0, 2, 1]);
        let resolver = Resolver::new(ResolverOptions {
            use_hosts: true,
            hosts: vec![("*.local.test".into(), vec![ip])],
            host_aliases: vec![("alias.test".into(), "target.test".into())],
            ..ResolverOptions::new([upstream.to_string()])
        })
        .expect("resolver");
        assert_eq!(
            resolver.resolve_direct("Alias.Test").await.expect("direct"),
            [ip]
        );
        server.await.expect("upstream");
        let map = resolver.domain_map();
        assert_eq!(map.candidates(&ip), Unique("alias.test".into()));
        resolver
            .resolve("a.local.test", RecordType::A)
            .await
            .expect("hosts");
        resolver
            .resolve_proxy_target("b.local.test")
            .await
            .expect("hosts");
        assert_eq!(map.lookup(&ip), None);
        assert_eq!(
            map.candidates(&ip),
            Ambiguous {
                names: vec![
                    "alias.test".into(),
                    "a.local.test".into(),
                    "b.local.test".into()
                ],
                overflow: false,
            }
        );
    }
}
