use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::{
    client::HysteriaClient,
    config::{parse_ports, Config},
    error::{Error, Result},
    protocol::auth_request_padding,
    transport::{build_client_config, build_endpoint, parse_pin, HopConfig, Salamander},
};

/// Hysteria2 auth success HTTP status (intentionally non-standard).
const STATUS_AUTH_OK: u16 = 233;
/// Default port-hop interval when the config leaves it at 0 (Go: 30s).
const DEFAULT_HOP_INTERVAL_SECS: u64 = 30;
/// Minimum hop interval (Go rejects anything below this).
const MIN_HOP_INTERVAL_SECS: u64 = 5;

/// Outcome of the auth handshake (Go `AuthResponse`).
struct AuthResponse {
    udp_enabled: bool,
    /// Server's advertised receive rate (bytes/sec); 0 = unlimited.
    server_rx: u64,
    /// Server asked the client to use its own bandwidth detection.
    rx_auto: bool,
}

/// Connect to a Hysteria2 server and perform the HTTP/3 auth handshake.
pub async fn connect(config: &Config) -> Result<HysteriaClient> {
    let port_spec = if config.hop_ports.is_empty() {
        config
            .server_addr
            .rsplit_once(':')
            .map(|(_, port)| port)
            .ok_or_else(|| {
                Error::Config(format!("server_addr missing port: {}", config.server_addr))
            })?
    } else {
        &config.hop_ports
    };
    let ports = parse_port_spec(port_spec)?;
    let host = config.host_part();
    let peer = tokio::net::lookup_host((host.as_str(), ports[0]))
        .await?
        .next()
        .ok_or_else(|| Error::Config(format!("could not resolve server host: {host}")))?;
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    connect_endpoint(config, peer, &ports, socket).await
}

/// Connect to a resolved server using a bound, unconnected UDP socket supplied
/// by the caller. Hopping reuses this socket for every candidate port.
/// `peer` supplies the address and base port. An explicit hop set takes
/// precedence over the base port. `config` still supplies the TLS server name.
pub async fn connect_with_socket(
    config: &Config,
    peer: SocketAddr,
    socket: UdpSocket,
) -> Result<HysteriaClient> {
    let ports = if config.hop_ports.is_empty() {
        vec![peer.port()]
    } else {
        parse_port_spec(&config.hop_ports)?
    };
    connect_endpoint(config, peer, &ports, socket).await
}

async fn connect_endpoint(
    config: &Config,
    mut canonical: SocketAddr,
    ports: &[u16],
    socket: UdpSocket,
) -> Result<HysteriaClient> {
    // Ensure a rustls crypto provider is installed (idempotent).
    #[allow(deprecated, reason = "The workspace selects ring for Quinn and rustls")]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let server_name = config.resolved_server_name();

    canonical.set_port(ports[0]);
    let hop = hop_config(config, canonical, ports);

    // Optional Salamander obfuscation.
    let obfs = if config.obfs_password.is_empty() {
        None
    } else {
        Some(
            Salamander::new(config.obfs_password.as_bytes())
                .ok_or_else(|| Error::Config("obfs password must be at least 4 bytes".into()))?,
        )
    };

    let pin = parse_pin(&config.pin_sha256)?;
    let crypto = build_client_config(
        config.insecure,
        pin,
        &config.ca_pem,
        config.server_cert_verifier.clone(),
    )?;

    // When an upload cap is configured, the connection uses a switchable
    // Brutal/BBR controller. `rate` drives Brutal; `use_bbr` flips the window
    // over to BBR. Both are tuned after the handshake from the server's CC-RX,
    // mirroring Go's `actualTx = min(serverRx, clientTx)` (and its auto → BBR).
    let brutal = if config.tx_bps > 0 {
        Some((
            Arc::new(AtomicU64::new(config.tx_bps)),
            Arc::new(AtomicBool::new(false)),
        ))
    } else {
        None
    };
    let endpoint = build_endpoint(
        crypto,
        brutal.clone(),
        &config.quic,
        obfs,
        hop,
        canonical,
        socket,
    )?;

    let conn = endpoint.connect(canonical, &server_name)?.await?;

    let auth = authenticate(&conn, config).await?;
    if let Some((rate, use_bbr)) = &brutal {
        if auth.rx_auto {
            // Server refuses to give a rate → use our own congestion control.
            use_bbr.store(true, Ordering::Relaxed);
            tracing::debug!("hysteria2: server CC-RX=auto, switching upload to BBR");
        } else if auth.server_rx > 0 {
            // Clamp the live Brutal rate to min(configured, server Rx).
            let clamped = config.tx_bps.min(auth.server_rx);
            rate.store(clamped, Ordering::Relaxed);
            tracing::debug!(
                "hysteria2: clamped Brutal tx rate to {} B/s (server CC-RX={})",
                clamped,
                auth.server_rx
            );
        }
        // server_rx == 0 → server is unlimited → keep configured rate.
    }

    Ok(HysteriaClient::new(
        conn,
        endpoint,
        config.fast_open,
        auth.udp_enabled,
        auth.server_rx,
    ))
}

fn parse_port_spec(spec: &str) -> Result<Vec<u16>> {
    parse_ports(spec).ok_or_else(|| Error::Config(format!("invalid ports: {spec}")))
}

fn hop_config(config: &Config, peer: SocketAddr, ports: &[u16]) -> Option<HopConfig> {
    if ports.len() <= 1 {
        return None;
    }

    let addrs = ports
        .iter()
        .map(|port| {
            let mut addr = peer;
            addr.set_port(*port);
            addr
        })
        .collect();
    let min = if config.hop_interval_min_secs == 0 {
        DEFAULT_HOP_INTERVAL_SECS
    } else {
        // Go enforces a 5s floor so the server can acknowledge the new path.
        config.hop_interval_min_secs.max(MIN_HOP_INTERVAL_SECS)
    };
    let max = if config.hop_interval_max_secs == 0 {
        min
    } else {
        config.hop_interval_max_secs.max(min)
    };
    Some(HopConfig {
        addrs,
        interval_min: Duration::from_secs(min),
        interval_max: Duration::from_secs(max),
    })
}

/// Perform the `POST https://hysteria/auth` HTTP/3 request and validate it.
async fn authenticate(conn: &quinn::Connection, config: &Config) -> Result<AuthResponse> {
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (driver, mut send_request) = h3::client::new(h3_conn).await?;

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Host", "hysteria")
        .header("Hysteria-Auth", &config.auth)
        .header("Hysteria-CC-RX", config.rx_bps.to_string())
        .header("Hysteria-Padding", auth_request_padding())
        .body(())
        .map_err(|e| Error::Protocol(format!("build auth request: {e}")))?;

    let mut stream = send_request.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;

    // We're done with HTTP/3. The raw QUIC connection (held via `conn`) is
    // reused for proxying, so just drop the h3 driver — that does not close the
    // underlying connection. (Driving it to completion *would* close it.)
    drop(send_request);
    drop(driver);

    let status = resp.status().as_u16();
    if status != STATUS_AUTH_OK {
        return Err(Error::AuthFailed(status));
    }

    let headers = resp.headers();
    let udp_enabled = headers.get("Hysteria-UDP").and_then(|v| v.to_str().ok()) == Some("true");

    // Hysteria-CC-RX is either "auto" or a byte/sec integer (Go `AuthResponse`).
    let (server_rx, rx_auto) = match headers.get("Hysteria-CC-RX").and_then(|v| v.to_str().ok()) {
        Some("auto") => (0, true),
        Some(s) => (s.parse::<u64>().unwrap_or(0), false),
        None => (0, false),
    };

    Ok(AuthResponse {
        udp_enabled,
        server_rx,
        rx_auto,
    })
}
