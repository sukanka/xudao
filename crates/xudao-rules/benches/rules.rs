//! Microbenchmarks for rule matching and fast-path compilation.
//!
//! Setup is deterministic and self-contained: rules are generated in memory,
//! and nothing touches the network, the filesystem, or kernel state.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{Criterion, criterion_group, criterion_main};
use xudao_common::MAX_RULES_DEFAULT;
use xudao_rules::{DomainMatcher, Engine, Flow, IpMatcher, Network, Rule, compile_fast_path};

const DOMAIN_RULES: usize = 500;
const CIDR_RULES: usize = 500;

fn parse_rule(line: &str) -> Rule {
    Rule::parse_mihomo(line).expect("benchmark rule should parse")
}

fn cidr(index: usize) -> String {
    format!("10.{}.{}.0/24", index / 256, index % 256)
}

fn engine_rules() -> Vec<Rule> {
    let mut rules = Vec::with_capacity(DOMAIN_RULES + CIDR_RULES + 1);
    for index in 0..DOMAIN_RULES {
        rules.push(parse_rule(&format!(
            "DOMAIN-SUFFIX,node{index}.bench.example,proxy"
        )));
    }
    for index in 0..CIDR_RULES {
        rules.push(parse_rule(&format!("IP-CIDR,{},DIRECT", cidr(index))));
    }
    rules.push(parse_rule("MATCH,proxy"));
    rules
}

fn flow(domain: &str) -> Flow<'_> {
    Flow {
        ingress: Default::default(),
        domain: Some(domain),
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 243, 7))),
        dst_port: 443,
        src_ip: None,
        src_port: 0,
        inbound: Some("mixed"),
        inbound_port: 7890,
        network: Network::Tcp,
        process_name: None,
        process_path: None,
        uid: None,
    }
}

fn rule_matching(c: &mut Criterion) {
    let engine = Engine::new(engine_rules());
    let request = flow("api.node499.bench.example");

    let mut domain_matcher = DomainMatcher::new();
    for index in 0..512 {
        domain_matcher.push_suffix(format!("node{index}.bench.example"));
    }
    let domain_matcher = domain_matcher.build();

    let mut ip_matcher = IpMatcher::new();
    for index in 0..512 {
        ip_matcher.push(
            cidr(index)
                .parse()
                .expect("benchmark CIDR should parse as an IP network"),
        );
    }

    let mut group = c.benchmark_group("rule_matching");
    group.bench_function("engine/1000_rules", |b| {
        b.iter(|| engine.route(black_box(&request)));
    });
    group.bench_function("domain_suffix/512", |b| {
        b.iter(|| domain_matcher.matches(black_box("api.node511.bench.example")));
    });
    group.bench_function("ip_cidr/512", |b| {
        b.iter(|| ip_matcher.contains(black_box(IpAddr::V4(Ipv4Addr::new(10, 1, 255, 1)))));
    });
    group.finish();
}

fn fast_path_compilation(c: &mut Criterion) {
    let mut rules = Vec::with_capacity(1025);
    for index in 0..1024 {
        rules.push(parse_rule(&format!("IP-CIDR,{},DIRECT", cidr(index))));
    }
    rules.push(parse_rule("MATCH,DIRECT"));

    let mut group = c.benchmark_group("fast_path");
    group.bench_function("compile_v4_1024", |b| {
        b.iter(|| {
            compile_fast_path(black_box(&rules), MAX_RULES_DEFAULT)
                .expect("benchmark plan should compile")
        });
    });
    group.finish();
}

criterion_group!(benches, rule_matching, fast_path_compilation);
criterion_main!(benches);
