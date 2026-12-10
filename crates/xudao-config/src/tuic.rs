use std::net::IpAddr;

use rustls_pki_types::ServerName;
use serde::{Deserialize, Deserializer};
use uuid::Uuid;

use crate::{ConfigError, TuicOutbound};

const MAX_PASSWORD_BYTES: usize = 1024;

// Both frontends pass unprocessed fields here so unsupported configuration is
// rejected before generic conversion can discard it. Never report values or
// forward deserializer errors, which may contain credentials.
pub(crate) fn convert<'de, D>(
    name: &str,
    fields: impl IntoIterator<Item = (String, D)>,
    mut warn: impl FnMut(String),
) -> Result<TuicOutbound, ConfigError>
where
    D: Deserializer<'de>,
{
    let invalid = |field: &str, reason: &str| {
        ConfigError::Invalid(format!(
            "TUIC outbound `{name}` field `{field}` {reason} [tuic-invalid-option]"
        ))
    };

    let mut server = None;
    let mut port = None;
    let mut uuid = None;
    let mut password = None;
    let mut sni = None;
    for (field, value) in fields {
        let supported = match field.replace('_', "-").as_str() {
            "type" => continue,
            "server" | "sni" => {
                let identity = String::deserialize(value)
                    .ok()
                    .filter(|identity| valid_identity(identity))
                    .ok_or_else(|| invalid(&field, "must be a hostname or IP literal"))?;
                if field == "server" {
                    server = Some(identity);
                } else {
                    sni = Some(identity);
                }
                continue;
            }
            "port" => {
                port = Some(
                    u16::deserialize(value)
                        .ok()
                        .filter(|port| *port != 0)
                        .ok_or_else(|| invalid(&field, "must be an integer in 1..=65535"))?,
                );
                continue;
            }
            "uuid" => {
                uuid = Some(
                    String::deserialize(value)
                        .ok()
                        .and_then(|uuid| Uuid::parse_str(&uuid).ok())
                        .filter(|uuid| !uuid.is_nil())
                        .ok_or_else(|| invalid(&field, "must be a non-nil UUID"))?
                        .into_bytes(),
                );
                continue;
            }
            "password" => {
                password = Some(
                    String::deserialize(value)
                        .ok()
                        .filter(|password| (1..=MAX_PASSWORD_BYTES).contains(&password.len()))
                        .ok_or_else(|| {
                            invalid(&field, "must be a string of 1..=1024 UTF-8 bytes")
                        })?,
                );
                continue;
            }
            "alpn" => Vec::<String>::deserialize(value).is_ok_and(|alpn| alpn == ["h3"]),
            "udp-relay-mode" => String::deserialize(value).is_ok_and(|mode| mode == "native"),
            "udp" | "tls" => bool::deserialize(value).ok() == Some(true),
            "skip-cert-verify"
            | "allow-insecure"
            | "disable-sni"
            | "udp-over-stream"
            | "reduce-rtt"
            | "fast-open"
            | "disable-mtu-discovery"
            | "tfo"
            | "mptcp" => bool::deserialize(value).ok() == Some(false),
            "smux" | "ech-opts" => {
                DisabledFeature::deserialize(value).is_ok_and(|feature| !feature.enabled)
            }
            "token" | "ip" | "name-cert-verify" | "fingerprint" | "client-fingerprint"
            | "certificate" | "private-key" | "dialer-proxy" | "interface-name" => {
                String::deserialize(value).is_ok_and(|value| value.is_empty())
            }
            "udp-over-stream-version"
            | "server-name"
            | "servername"
            | "ports"
            | "mport"
            | "hop-interval"
            | "port-hopping"
            | "network"
            | "transport"
            | "ws"
            | "ws-opts"
            | "ws-path"
            | "ws-headers"
            | "http"
            | "http-opts"
            | "h2"
            | "h2-opts"
            | "http2"
            | "grpc"
            | "grpc-opts"
            | "reality-opts"
            | "obfs"
            | "obfs-password"
            | "camouflage"
            | "plugin"
            | "plugin-opts"
            | "congestion-controller"
            | "heartbeat-interval"
            | "request-timeout"
            | "max-open-streams"
            | "max-udp-relay-packet-size"
            | "congestion-control"
            | "congestion"
            | "initial-packet-size"
            | "udp-fragment"
            | "max-idle-time"
            | "receive-window"
            | "receive-window-conn"
            | "udp-over-tcp"
            | "zero-rtt-handshake"
            | "insecure"
            | "ca"
            | "ca-str"
            | "client-cert"
            | "client-key"
            | "auth"
            | "auth-str"
            | "username"
            | "version"
            | "flow"
            | "packet-encoding"
            | "cipher"
            | "method"
            | "protocol"
            | "protocol-param"
            | "alterId"
            | "authenticated-length"
            | "global-padding"
            | "max-datagram-frame-size"
            | "routing-mark"
            | "ip-version"
            | "cwnd"
            | "bbr-profile"
            | "recv-window"
            | "recv-window-conn"
            | "up"
            | "down" => false,
            _ => {
                warn(field);
                continue;
            }
        };
        if !supported {
            return Err(ConfigError::Unsupported(format!(
                "TUIC outbound `{name}` field `{field}` requests an unsupported option [tuic-unsupported-option]"
            )));
        }
    }

    Ok(TuicOutbound {
        server: server.ok_or_else(|| invalid("server", "is required"))?,
        port: port.ok_or_else(|| invalid("port", "is required"))?,
        uuid: uuid.ok_or_else(|| invalid("uuid", "is required"))?,
        password: password.ok_or_else(|| invalid("password", "is required"))?,
        sni,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisabledFeature {
    #[serde(default, alias = "enable")]
    enabled: bool,
}

fn valid_identity(name: &str) -> bool {
    name.parse::<IpAddr>().is_ok()
        || (!name.contains('_') && matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_))))
}
