//! GEOSITE regex error handling across engine construction and reload.
//!
//! Both configurations are loaded through the public `xudao-config` loader.
//! `reload-invalid.yaml` loads successfully because routing selects only the
//! valid group; the invalid `GEOSITE-BAD` group is compiled from the DNS
//! `nameserver-policy` entry while the engine builds the next snapshot. That
//! failure must occur before the active snapshot is swapped.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use xudao_config::{PreparedConfig, prepare_from_path};
use xudao_core::Engine;
use xudao_rules::Rule;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests")
        .join("compat")
        .join("mihomo")
        .join("geosite-regex")
}

fn prepare(name: &str) -> PreparedConfig {
    let directory = fixture_dir();
    let mut prepared = prepare_from_path(&directory.join(name), &directory, None)
        .unwrap_or_else(|error| panic!("fixture `{name}` should load: {error}"));
    // Keep the fixture topology but bind an ephemeral loopback port.
    prepared.loaded.config.inbounds[0].listen = ([127, 0, 0, 1], 0).into();
    prepared
}

fn has_regex_rule(rules: &[Rule]) -> bool {
    rules.iter().any(|rule| {
        matches!(
            rule,
            Rule::GeoSiteSet { code, matcher, .. }
                if code.eq_ignore_ascii_case("geosite-test@CN")
                    && matcher.matches("images-7.gog-statics.com")
        )
    })
}

#[tokio::test]
async fn invalid_geosite_regex_reload_keeps_the_active_snapshot() {
    timeout(Duration::from_secs(20), async {
        let initial = prepare("config.yaml");
        let engine = Arc::new(Engine::new(initial.loaded.config.clone()).expect("initial engine"));
        initial.publish().expect("publish initial config");
        let mut server = Arc::clone(&engine).start().await.expect("server");
        let address = server
            .addresses()
            .iter()
            .find(|(name, _)| name == "mixed")
            .map(|(_, address)| *address)
            .expect("mixed address");

        let before = engine.rules();
        assert!(
            has_regex_rule(&before),
            "fixture should expand the regex group: {before:?}"
        );

        // Loading succeeds; snapshot construction rejects the invalid regex.
        let invalid = prepare("reload-invalid.yaml");
        let error = server
            .reload_prepared(invalid)
            .expect_err("invalid GEOSITE regex must reject the reload");
        let message = error.to_string();
        assert!(
            message.contains("E_GEOSITE_REGEX"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("geosite-bad"),
            "unexpected error: {message}"
        );

        // Fail-before-snapshot-swap: the old rules stay published.
        let after = engine.rules();
        assert_eq!(before, after, "reload changed the active rules");
        assert!(
            has_regex_rule(&after),
            "old snapshot must keep routing: {after:?}"
        );

        // The existing listener still handshakes with the old snapshot.
        let mut client = TcpStream::connect(address)
            .await
            .expect("old listener still accepts");
        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("socks greeting");
        let mut greeting = [0u8; 2];
        client
            .read_exact(&mut greeting)
            .await
            .expect("socks greeting reply");
        assert_eq!(greeting, [0x05, 0x00]);
        drop(client);

        server
            .reload_prepared(prepare("config.yaml"))
            .expect("retry after rejected publication");
        server.shutdown();
    })
    .await
    .expect("test timed out");
}
