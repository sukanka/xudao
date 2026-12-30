#![cfg(target_os = "linux")]

use std::ops::ControlFlow::{Break, Continue};
use std::sync::Arc;

use xudao_rules::DomainDecision::{Certain, Consensus, NoMatch, Uncertain};
use xudao_rules::{
    DomainMatcher, Engine, FastPathStopReason, Flow, IpMatcher, Network, Rule, RuleSetBehavior,
    RuleSetMatcher, compile_fast_path_with_endpoints,
};

fn flow() -> Flow<'static> {
    Flow {
        ingress: Default::default(),
        domain: None,
        dst_ip: Some("192.0.2.1".parse().expect("ip")),
        dst_port: 443,
        src_ip: None,
        src_port: 0,
        inbound: None,
        inbound_port: 0,
        network: Network::Tcp,
        process_name: None,
        process_path: None,
        uid: None,
    }
}

fn rule(text: &str) -> Rule {
    Rule::parse_mihomo(text).expect("rule")
}

fn engine(rules: &[&str]) -> Engine {
    Engine::new(rules.iter().map(|text| rule(text)).collect())
}

#[test]
fn domain_predicates_are_unknown_and_stop_fast_path_compilation() {
    let mut domains = DomainMatcher::new();
    domains.push_suffix("example.org");
    let domains = Arc::new(domains.build_with_regexes([r"^a\.test$"]).expect("regex"));
    for predicate in [
        rule("DOMAIN,a.test,proxy"),
        rule("DOMAIN-SUFFIX,example.org,proxy"),
        rule("DOMAIN-KEYWORD,example,proxy"),
        rule("GEOSITE,example,proxy"),
        Rule::GeoSiteSet {
            code: "EXAMPLE".into(),
            matcher: Arc::clone(&domains),
            target: "proxy".into(),
        },
        Rule::RuleSet {
            name: "sites".into(),
            behavior: RuleSetBehavior::Domain,
            matcher: RuleSetMatcher::Domain(Arc::clone(&domains)),
            target: "proxy".into(),
        },
        rule("NOT,((AND,((DOMAIN,a.test),(NETWORK,tcp)))),proxy"),
    ] {
        let engine = Engine::new(vec![
            predicate,
            rule("NETWORK,tcp,DIRECT"),
            rule("MATCH,DIRECT"),
        ]);
        let plan = compile_fast_path_with_endpoints(
            engine.rules(),
            4,
            |_, _| false,
            Some(&Default::default()),
        )
        .expect("plan");
        assert!(matches!(
            plan.stop(),
            Some(FastPathStopReason::Unsupported { rule_id: 0, .. })
        ));
        assert!(!plan.should_attach());

        for name in ["A.test", "www.example.org", "other.net"] {
            let named = Flow {
                domain: Some(name),
                ..flow()
            };
            assert_eq!(
                engine.match_unknown_domain(&named, false),
                Continue(Uncertain)
            );
            let (_, expected) = engine.route_with_rule(&named).expect("fallback");
            assert!(matches!(
                engine.match_domain_candidates(&flow(), &[name.into()], false),
                Continue(Certain(actual)) if std::ptr::eq(actual, expected)
            ));
        }
    }
}

#[test]
fn empty_compiled_domain_sets_always_miss_and_their_negations_always_match() {
    let empty = Arc::new(DomainMatcher::new().build());
    for predicate in [
        Rule::GeoSiteSet {
            code: "EMPTY".into(),
            matcher: Arc::clone(&empty),
            target: "proxy".into(),
        },
        Rule::RuleSet {
            name: "empty".into(),
            behavior: RuleSetBehavior::Domain,
            matcher: RuleSetMatcher::Domain(empty),
            target: "proxy".into(),
        },
    ] {
        let engine = Engine::new(vec![predicate.clone()]);
        assert_eq!(
            engine.match_unknown_domain(&flow(), false),
            Continue(NoMatch)
        );

        let negated = Rule::Not {
            rules: vec![predicate],
            target: "DIRECT".into(),
        };
        let engine = Engine::new(vec![negated, rule("UID,1000,REJECT")]);
        assert_eq!(
            engine.match_unknown_domain(&flow(), true),
            Continue(Certain(&engine.rules()[0]))
        );
    }
}

#[test]
fn ip_matchers_decide_before_later_domain_and_process_rules() {
    let mut ips = IpMatcher::new();
    ips.push("192.0.2.0/24".parse().expect("cidr"));
    let ips = Arc::new(ips);
    let engine = Engine::new(vec![
        Rule::And {
            rules: vec![
                Rule::GeoIpSet {
                    code: "TEST".into(),
                    matcher: Arc::clone(&ips),
                    no_resolve: false,
                    target: String::new(),
                },
                Rule::RuleSet {
                    name: "ips".into(),
                    behavior: RuleSetBehavior::IpCidr,
                    matcher: RuleSetMatcher::Ip(ips),
                    target: String::new(),
                },
            ],
            target: "DIRECT".into(),
        },
        rule("DOMAIN,a.test,proxy"),
        rule("UID,1000,REJECT"),
    ]);
    let expected = Continue(Certain(&engine.rules()[0]));
    assert_eq!(engine.match_unknown_domain(&flow(), true), expected);
    assert_eq!(
        engine.match_domain_candidates(&flow(), &["a.test".into()], true),
        expected
    );
    let missing = Flow {
        dst_ip: None,
        ..flow()
    };
    assert_eq!(
        engine.match_domain_candidates(&missing, &["other.net".into()], false),
        Continue(NoMatch)
    );
}

#[test]
fn unknowns_require_a_definite_fallback_and_agreement_through_it() {
    let mut rules = vec!["DOMAIN,a.test,Pool", "DOMAIN-SUFFIX,example.org,pool"];
    assert_eq!(
        engine(&rules).match_unknown_domain(&flow(), false),
        Continue(Uncertain)
    );
    rules.extend(["DST-PORT,443,POOL", "MATCH,other"]);
    assert_eq!(
        engine(&rules).match_unknown_domain(&flow(), false),
        Continue(Consensus("Pool"))
    );
    rules[1] = "DOMAIN-SUFFIX,example.org,other";
    assert_eq!(
        engine(&rules).match_unknown_domain(&flow(), false),
        Continue(Uncertain)
    );
    assert_eq!(
        engine(&["NETWORK,udp,other"]).match_unknown_domain(&flow(), false),
        Continue(NoMatch)
    );
}

#[test]
fn nested_logic_short_circuits_only_on_decisive_conditions() {
    let engine = engine(&[
        "AND,((DOMAIN,a.test),(NETWORK,udp),(UID,1000)),bad",
        "NOT,((OR,((DOMAIN,b.test),(DST-PORT,443),(PROCESS-NAME,git)))),bad",
        "NOT,((AND,((NETWORK,udp),(PROCESS-PATH,/bin/git)))),good",
        "UID,1000,bad",
    ]);
    let expected = Continue(Certain(&engine.rules()[2]));
    assert_eq!(engine.match_unknown_domain(&flow(), true), expected);
    let names = ["a.test".into(), "b.test".into()];
    assert_eq!(
        engine.match_domain_candidates(&flow(), &names, true),
        expected
    );
}

#[test]
fn negated_unknown_stays_unknown_while_ordinary_missing_domain_stays_false() {
    let engine = engine(&["NOT,((DOMAIN,a.test)),proxy", "MATCH,DIRECT"]);
    assert_eq!(engine.route(&flow()), Some("proxy"));
    assert_eq!(
        engine.match_unknown_domain(&flow(), false),
        Continue(Uncertain)
    );
    let names = ["a.test".into(), "b.test".into()];
    assert_eq!(
        engine.match_domain_candidates(&flow(), &names, false),
        Continue(Uncertain)
    );
}

#[test]
fn candidates_distinguish_rule_identity_policy_and_missing_matches() {
    let engine = engine(&[
        "DOMAIN-SUFFIX,example.org,Pool",
        "DOMAIN,a.test,pool",
        "DOMAIN,b.test,other",
    ]);
    let flow = Flow {
        domain: Some("b.test"),
        ..flow()
    };
    let lookup = |names: &[&str]| {
        let names: Vec<_> = names.iter().map(|name| name.to_string()).collect();
        engine.match_domain_candidates(&flow, &names, false)
    };
    assert_eq!(
        lookup(&["x.example.org", "example.org"]),
        Continue(Certain(&engine.rules()[0]))
    );
    assert_eq!(
        lookup(&["example.org", "a.test", "x.example.org"]),
        Continue(Consensus("Pool"))
    );
    assert_eq!(
        lookup(&["example.org", "a.test", "b.test"]),
        Continue(Uncertain)
    );
    assert_eq!(lookup(&["a.test", "miss"]), Continue(Uncertain));
    assert_eq!(lookup(&["miss", "a.test"]), Continue(Uncertain));
    assert_eq!(lookup(&["miss", "other.net"]), Continue(NoMatch));
    assert_eq!(lookup(&[]), Continue(NoMatch));
}

#[test]
fn a_process_match_can_settle_an_unknown_disjunction() {
    let engine = engine(&[
        "OR,((DOMAIN,a.test),(PROCESS-NAME,git)),proxy",
        "MATCH,DIRECT",
    ]);
    let first = Continue(Certain(&engine.rules()[0]));
    assert_eq!(
        engine.match_domain_candidates(&flow(), &["a.test".into()], true),
        first
    );
    assert_eq!(engine.match_unknown_domain(&flow(), true), Break(()));
    assert_eq!(
        engine.match_unknown_domain(&flow(), false),
        Continue(Uncertain)
    );
    let enriched = Flow {
        process_name: Some("git"),
        ..flow()
    };
    assert_eq!(engine.match_unknown_domain(&enriched, false), first);
}

#[test]
fn only_reached_process_conditions_defer_and_retry_uses_enriched_metadata() {
    let engine = engine(&["AND,((DOMAIN,a.test),(UID,1000)),proxy", "MATCH,DIRECT"]);
    let names = ["b.test".into(), "a.test".into()];
    let fallback = Continue(Certain(&engine.rules()[1]));
    assert_eq!(
        engine.match_domain_candidates(&flow(), &names[..1], true),
        fallback
    );
    assert_eq!(
        engine.match_domain_candidates(&flow(), &names, true),
        Break(())
    );
    assert_eq!(engine.match_unknown_domain(&flow(), true), Break(()));
    assert_eq!(
        engine.match_domain_candidates(&flow(), &names, false),
        fallback
    );
    assert_eq!(engine.match_unknown_domain(&flow(), false), fallback);

    let enriched = Flow {
        uid: Some(1000),
        ..flow()
    };
    assert_eq!(
        engine.match_domain_candidates(&enriched, &names, false),
        Continue(Uncertain)
    );
    assert_eq!(
        engine.match_unknown_domain(&enriched, false),
        Continue(Uncertain)
    );
}
