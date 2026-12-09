//! Microbenchmarks for native TOML and mihomo YAML configuration parsing.
//!
//! The generated documents are valid, deterministic, and self-contained. They
//! need no provider caches, geo databases, network access, or privileges.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use xudao_config::{parse_mihomo, parse_native};

const RULES: usize = 256;

fn native_config() -> String {
    let mut text = String::from(
        "\
version = 1

[general]
mode = \"rule\"
log_level = \"info\"

[inbounds.mixed]
listen = \"127.0.0.1:17890\"

",
    );
    for index in 0..RULES {
        text.push_str(&format!(
            "[[rules]]\ntype = \"domain-suffix\"\nvalue = \"node{index}.bench.example\"\ntarget = \"DIRECT\"\n\n"
        ));
    }
    text.push_str("[[rules]]\ntype = \"match\"\ntarget = \"DIRECT\"\n");
    text
}

fn mihomo_config() -> String {
    let mut text = String::from(
        "\
mode: rule
mixed-port: 17890

proxies:
  - { name: node, type: direct }

rules:
",
    );
    for index in 0..RULES {
        text.push_str(&format!(
            "  - DOMAIN-SUFFIX,node{index}.bench.example,DIRECT\n"
        ));
    }
    text.push_str("  - MATCH,DIRECT\n");
    text
}

fn config_parsing(c: &mut Criterion) {
    let native = native_config();
    let mihomo = mihomo_config();

    let mut group = c.benchmark_group("config_parsing");
    group.bench_function("native_toml/256_rules", |b| {
        b.iter(|| parse_native(black_box(&native)).expect("benchmark TOML should parse"));
    });
    group.bench_function("mihomo_yaml/256_rules", |b| {
        b.iter(|| parse_mihomo(black_box(&mihomo)).expect("benchmark YAML should parse"));
    });
    group.finish();
}

criterion_group!(benches, config_parsing);
criterion_main!(benches);
