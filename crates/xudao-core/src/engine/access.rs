//! Engine-side inbound access decisions from the published snapshot.

use std::net::IpAddr;

use xudao_common::inbound::InboundAccess;

use super::Engine;

impl Engine {
    /// Resolve the current snapshot's policy for one accepted connection.
    pub(crate) fn resolve_inbound_access(&self, inbound: &str, source: IpAddr) -> InboundAccess {
        self.current()
            .config
            .resolve_inbound_access(inbound, source)
    }
}

#[cfg(test)]
mod tests {
    use xudao_config::{Config, Inbound, InboundProtocols};

    use super::*;

    fn engine() -> Engine {
        let mut config = Config::default();
        config.inbounds.push(Inbound {
            name: "mixed".to_string(),
            listen: "127.0.0.1:0".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
        config
            .set_inbound_access(
                "mixed",
                &["192.0.2.0/24"],
                &["192.0.2.66/32"],
                &["192.0.2.7/32"],
                &[("alice", "secret")],
                true,
            )
            .expect("policy");
        Engine::new(config).expect("engine")
    }

    #[test]
    fn engine_resolves_snapshot_policy() {
        let engine = engine();
        assert!(matches!(
            engine.resolve_inbound_access("mixed", "192.0.2.66".parse().unwrap()),
            InboundAccess::Deny
        ));
        assert!(matches!(
            engine.resolve_inbound_access("mixed", "192.0.2.7".parse().unwrap()),
            InboundAccess::Exempt
        ));
        let InboundAccess::Authenticate(verifier) =
            engine.resolve_inbound_access("mixed", "192.0.2.8".parse().unwrap())
        else {
            panic!("expected authentication");
        };
        assert!(verifier.verify(b"alice", b"secret"));
        assert!(matches!(
            engine.resolve_inbound_access("other", "192.0.2.8".parse().unwrap()),
            InboundAccess::Deny
        ));
        assert!(matches!(
            Engine::new(Config::default())
                .expect("engine")
                .resolve_inbound_access("mixed", "192.0.2.8".parse().unwrap()),
            InboundAccess::Allow
        ));
    }

    #[test]
    fn engine_udp_flag_follows_snapshot_policy() {
        let engine = engine();
        assert!(engine.current().config.inbound_udp_enabled("mixed"));
        assert!(!engine.current().config.inbound_udp_enabled("unknown"));
    }
}
