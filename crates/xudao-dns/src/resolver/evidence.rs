use super::*;

const MAX_CNAME_HOPS: usize = 16;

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
        alias: Option<&str>,
        cached_until: Option<Instant>,
    ) {
        let ([query], [echo]) = (request.queries.as_slice(), response.queries.as_slice()) else {
            return;
        };
        if request.metadata.op_code != OpCode::Query
            || response.metadata.message_type != MessageType::Response
            || response.metadata.op_code != OpCode::Query
            || response.metadata.id != request.metadata.id
            || response.metadata.truncation
            || response.metadata.response_code != ResponseCode::NoError
            || query.query_class != DNSClass::IN
            || !matches!(query.query_type, RecordType::A | RecordType::AAAA)
            || echo.query_class != query.query_class
            || echo.query_type != query.query_type
            || !echo.name().eq_ignore_root(query.name())
        {
            return;
        }
        let Some((owner, ttl)) = terminal_owner(echo.name(), &response.answers) else {
            return;
        };
        let (domain, ttl) = match alias {
            Some(original) => (original.to_owned(), ttl.min(HOSTS_TTL)),
            None => (normalize_name(query.name()), ttl),
        };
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
fn terminal_owner<'a>(mut owner: &'a Name, answers: &'a [Record]) -> Option<(&'a Name, u32)> {
    let mut ttl = u32::MAX;
    for _ in 0..=MAX_CNAME_HOPS {
        let mut target = None;
        let mut has_address = false;
        for record in answers {
            if record.dns_class != DNSClass::IN || &record.name != owner {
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
        if has_address {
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
            terminal_owner(response.queries[0].name(), &response.answers),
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
