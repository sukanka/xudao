#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Json, Response};
use axum::routing::{delete, get, put};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use xudao_common::{LogEvent, log_bus};
use xudao_config::{ApiConfig, Mode, Outbound, ProxyProviderKind};
use xudao_core::Engine;
use xudao_core::tracker::{ConnectionRecord, format_rfc3339};

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct ApiState {
    engine: Arc<Engine>,
    secret: Option<String>,
}

pub struct ApiServer {
    address: SocketAddr,
    handle: JoinHandle<()>,
}

impl ApiServer {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn start(engine: Arc<Engine>, config: ApiConfig) -> Result<ApiServer, ApiError> {
    let listener = TcpListener::bind(config.listen).await?;
    let address = listener.local_addr()?;
    let state = Arc::new(ApiState {
        engine,
        secret: config.secret,
    });

    let app = Router::new()
        .route("/version", get(version))
        .route("/configs", get(configs).patch(update_configs))
        .route("/proxies", get(proxies))
        .route("/proxies/{name}", put(select_proxy))
        .route("/proxies/{name}/delay", get(proxy_delay))
        .route("/providers/proxies", get(provider_proxies))
        .route("/providers/rules", get(provider_rules))
        .route("/rules", get(rules))
        .route("/connections", get(connections).delete(close_connections))
        .route("/connections/{id}", delete(close_connection))
        .route("/traffic", get(traffic))
        .route("/logs", get(logs))
        .with_state(state);

    let handle = tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "API server stopped");
        }
    });

    Ok(ApiServer { address, handle })
}

fn authorize(state: &ApiState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let Some(secret) = &state.secret else {
        return Ok(());
    };
    let expected = format!("Bearer {secret}");
    if headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
    {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn version(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "meta": true,
    })))
}

async fn configs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut mixed_port = 0;
    let mut socks_port = 0;
    let mut http_port = 0;
    for inbound in &config.inbounds {
        if inbound.transparent {
            continue;
        }
        if inbound.protocols.socks && inbound.protocols.http {
            mixed_port = inbound.listen.port();
        } else if inbound.protocols.socks {
            socks_port = inbound.listen.port();
        } else if inbound.protocols.http {
            http_port = inbound.listen.port();
        }
    }

    Ok(Json(json!({
        "mode": state.engine.mode().as_str(),
        "log-level": config.log_level.as_filter(),
        "mixed-port": mixed_port,
        "socks-port": socks_port,
        "port": http_port,
    })))
}

#[derive(Debug, Deserialize)]
struct UpdateConfigs {
    #[serde(default)]
    mode: Option<String>,
}

async fn update_configs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(request): Json<UpdateConfigs>,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    let mode = request.mode.ok_or(StatusCode::BAD_REQUEST)?;
    let mode = Mode::parse(&mode).ok_or(StatusCode::BAD_REQUEST)?;
    state
        .engine
        .set_mode(mode)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut proxies = Map::new();

    for (name, outbound) in &config.outbounds {
        let health = state.engine.health_entry(name);
        proxies.insert(
            name.clone(),
            json!({
                "name": name,
                "type": outbound_type(outbound),
                "alive": state.engine.is_alive(name),
                "delay": health.as_ref().and_then(|entry| entry.delay).unwrap_or(0),
                "history": history_json(health.as_ref()),
            }),
        );
    }
    for (name, group) in &config.groups {
        let now = state.engine.group_now(name).unwrap_or_default();
        let mut value = json!({
            "name": name,
            "type": group.kind.clash_type(),
            "now": now,
            "all": group.members,
            "alive": state.engine.is_alive(name),
        });
        if let Some(icon) = &group.icon {
            if let Some(object) = value.as_object_mut() {
                object.insert("icon".to_string(), json!(icon));
            }
        }
        proxies.insert(name.clone(), value);
    }

    Ok(Json(json!({ "proxies": proxies })))
}

async fn provider_proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut providers = Map::new();
    for (name, provider) in &config.proxy_providers {
        let mut nodes = Vec::with_capacity(provider.nodes.len());
        for node in &provider.nodes {
            let health = state.engine.health_entry(node);
            let proxy_type = config
                .outbounds
                .get(node)
                .map(outbound_type)
                .unwrap_or("Unknown");
            nodes.push(json!({
                "name": node,
                "type": proxy_type,
                "alive": state.engine.is_alive(node),
                "delay": health.as_ref().and_then(|entry| entry.delay).unwrap_or(0),
                "history": history_json(health.as_ref()),
            }));
        }
        providers.insert(
            name.clone(),
            json!({
                "name": name,
                "type": "Proxy",
                "vehicleType": provider_vehicle_type(provider.kind),
                "proxies": nodes,
            }),
        );
    }
    Ok(Json(json!({ "providers": providers })))
}

async fn provider_rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut providers = Map::new();
    for (name, provider) in &config.rule_providers {
        providers.insert(
            name.clone(),
            json!({
                "name": name,
                "type": "Rule",
                "vehicleType": provider_vehicle_type(provider.kind),
                "behavior": provider.behavior,
                "format": provider.format,
                "ruleCount": provider.rule_count,
            }),
        );
    }
    Ok(Json(json!({ "providers": providers })))
}

fn history_json(health: Option<&xudao_core::health::MemberHealth>) -> Vec<Value> {
    health
        .map(|entry| {
            entry
                .history
                .iter()
                .map(|item| {
                    json!({
                        "time": format_rfc3339(item.time),
                        "delay": item.delay.unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn provider_vehicle_type(kind: ProxyProviderKind) -> &'static str {
    match kind {
        ProxyProviderKind::Http => "HTTP",
        ProxyProviderKind::File => "File",
    }
}

#[derive(Debug, Deserialize)]
struct SelectRequest {
    name: String,
}

async fn select_proxy(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(request): Json<SelectRequest>,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    state
        .engine
        .select_group(&name, &request.name)
        .map_err(|error| {
            tracing::debug!(%name, %error, "proxy group selection failed");
            StatusCode::BAD_REQUEST
        })?;
    Ok(Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct DelayQuery {
    #[serde(default)]
    url: Option<String>,
}

async fn proxy_delay(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    if !state.engine.knows_proxy(&name) {
        return Err(StatusCode::NOT_FOUND);
    }
    let url = query
        .url
        .unwrap_or_else(|| xudao_core::health::DEFAULT_HEALTH_URL.to_string());
    let delay = state
        .engine
        .probe_delay(&name, &url)
        .await
        .map_err(|error| {
            tracing::debug!(%name, %error, "latency probe failed");
            StatusCode::GATEWAY_TIMEOUT
        })?;
    Ok(Json(json!({ "delay": delay })))
}

async fn rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let rules: Vec<Value> = state
        .engine
        .rules()
        .iter()
        .map(|rule| {
            json!({
                "type": rule.kind(),
                "payload": rule.payload(),
                "proxy": rule.target(),
                "no-resolve": rule.no_resolve(),
            })
        })
        .collect();
    Ok(Json(json!({ "rules": rules })))
}

async fn connections(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let snapshot = state.engine.tracker().snapshot();
    let connections: Vec<Value> = snapshot
        .connections
        .iter()
        .map(|record| connection_json(record))
        .collect();
    Ok(Json(json!({
        "downloadTotal": snapshot.download_total,
        "uploadTotal": snapshot.upload_total,
        "memory": 0,
        "connections": connections,
    })))
}

async fn close_connections(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    state.engine.tracker().close_all();
    Ok(StatusCode::NO_CONTENT)
}

async fn close_connection(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    let id = id.parse::<u64>().map_err(|_| StatusCode::BAD_REQUEST)?;
    if state.engine.tracker().close(id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

fn connection_json(record: &ConnectionRecord) -> Value {
    let destination_ip = record
        .destination_ip
        .map(|address| address.to_string())
        .unwrap_or_default();
    json!({
        "id": record.id.to_string(),
        "metadata": {
            "network": record.network.as_str(),
            "sourceIP": record.source.ip().to_string(),
            "sourcePort": record.source.port().to_string(),
            "destinationIP": destination_ip,
            "destinationPort": record.destination_port.to_string(),
            "host": record.host.clone().unwrap_or_default(),
            "remoteDestination": record.destination,
            "inboundName": record.inbound,
            "inboundPort": record.inbound_port,
            "uid": record.uid.unwrap_or(0),
            "process": record.process_name.as_deref().unwrap_or_default(),
            "processPath": record.process_path.as_deref().unwrap_or_default(),
        },
        "upload": record.upload(),
        "download": record.download(),
        "start": format_rfc3339(record.started),
        "chains": [record.outbound],
        "rule": record.rule.clone().unwrap_or_default(),
        "rulePayload": "",
    })
}

async fn traffic(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize(&state, &headers)?;
    let (response, request) = accept_websocket(&headers, request)?;

    let engine = Arc::clone(&state.engine);
    tokio::spawn(async move {
        match hyper::upgrade::on(request).await {
            Ok(upgraded) => {
                let upgraded = hyper_util::rt::TokioIo::new(upgraded);
                if let Err(error) = stream_traffic(upgraded, engine).await {
                    tracing::debug!(%error, "traffic WebSocket closed");
                }
            }
            Err(error) => tracing::debug!(%error, "WebSocket upgrade failed"),
        }
    });

    Ok(response)
}

async fn logs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize(&state, &headers)?;
    let receiver = log_bus().subscribe();
    let (response, request) = accept_websocket(&headers, request)?;

    tokio::spawn(async move {
        match hyper::upgrade::on(request).await {
            Ok(upgraded) => {
                let upgraded = hyper_util::rt::TokioIo::new(upgraded);
                if let Err(error) = stream_logs(upgraded, receiver).await {
                    tracing::debug!(%error, "log WebSocket closed");
                }
            }
            Err(error) => tracing::debug!(%error, "WebSocket upgrade failed"),
        }
    });

    Ok(response)
}

fn accept_websocket(
    headers: &HeaderMap,
    request: Request,
) -> Result<(Response, Request), StatusCode> {
    if !header_contains(headers, CONNECTION, "upgrade")
        || !header_contains(headers, UPGRADE, "websocket")
    {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    if headers
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|value| value.to_str().ok())
        != Some("13")
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let accept = websocket_accept(key);
    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(Body::empty())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((response, request))
}

async fn stream_logs<S>(
    stream: S,
    mut receiver: broadcast::Receiver<LogEvent>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        loop {
            match receiver.recv().await {
                Ok(event) => {
                    let payload = json!({
                        "type": event.level,
                        "payload": event.message,
                    })
                    .to_string();
                    write_text_frame(&mut writer, payload.as_bytes()).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            }
        }
    };
    let receive = read_websocket(&mut reader);

    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}

fn header_contains(
    headers: &HeaderMap,
    name: axum::http::header::HeaderName,
    needle: &str,
) -> bool {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(needle))
        })
}

fn websocket_accept(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

async fn stream_traffic<S>(stream: S, engine: Arc<Engine>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut last = engine.tracker().totals();

    let send = async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let total = engine.tracker().totals();
            let upload = total.0.saturating_sub(last.0);
            let download = total.1.saturating_sub(last.1);
            last = total;
            let payload = format!("{{\"up\":{upload},\"down\":{download}}}");
            write_text_frame(&mut writer, payload.as_bytes()).await?;
        }
    };
    let receive = read_websocket(&mut reader);

    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}

async fn write_text_frame<W>(writer: &mut W, payload: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&[0x81]).await?;
    if payload.len() < 126 {
        writer.write_all(&[payload.len() as u8]).await?;
    } else if payload.len() <= u16::MAX as usize {
        writer.write_all(&[126]).await?;
        writer
            .write_all(&(payload.len() as u16).to_be_bytes())
            .await?;
    } else {
        writer.write_all(&[127]).await?;
        writer
            .write_all(&(payload.len() as u64).to_be_bytes())
            .await?;
    }
    writer.write_all(payload).await?;
    writer.flush().await
}

async fn read_websocket<R>(reader: &mut R) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).await?;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = u64::from(header[1] & 0x7f);
        if length == 126 {
            let mut extended = [0u8; 2];
            reader.read_exact(&mut extended).await?;
            length = u64::from(u16::from_be_bytes(extended));
        } else if length == 127 {
            let mut extended = [0u8; 8];
            reader.read_exact(&mut extended).await?;
            length = u64::from_be_bytes(extended);
        }
        if length > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WebSocket frame is too large",
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; length as usize];
        reader.read_exact(&mut payload).await?;
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        if opcode == 0x08 {
            return Ok(());
        }
    }
}

fn outbound_type(outbound: &Outbound) -> &'static str {
    match outbound {
        Outbound::Direct => "Direct",
        Outbound::Reject => "Reject",
        Outbound::Socks5(_) => "Socks5",
        Outbound::Http(_) => "Http",
        Outbound::Shadowsocks(_) => "Shadowsocks",
        Outbound::Trojan(_) => "Trojan",
        Outbound::Vless(_) => "Vless",
        Outbound::Vmess(_) => "Vmess",
        Outbound::Hysteria2(_) => "Hysteria2",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use xudao_config::{
        Config, GroupKind, HealthCheckConfig, Outbound, ProxyGroup, ProxyProvider,
        ProxyProviderKind, RuleProvider,
    };
    use xudao_core::tracker::ConnectionInfo;
    use xudao_rules::{DomainMatcher, IpMatcher, Rule, RuleSetBehavior, RuleSetMatcher};

    async fn request(address: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(address).await.expect("connect API");
        stream
            .write_all(raw.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await
        .expect("response timeout")
        .expect("read response");
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn version_endpoint_works_and_requires_secret() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: Some("test-secret".to_string()),
            },
        )
        .await
        .expect("API server");
        let address = server.address();

        let unauthorized = request(
            address,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauthorized.starts_with("HTTP/1.1 401"));

        let authorized = request(
            address,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(authorized.starts_with("HTTP/1.1 200"), "{authorized}");
        assert!(authorized.contains("\"meta\":true"));
    }

    #[tokio::test]
    async fn configs_mode_can_be_changed() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");
        let address = server.address();

        let before = request(
            address,
            "GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(before.starts_with("HTTP/1.1 200"), "{before}");
        assert!(before.contains("\"mode\":\"rule\""), "{before}");

        let body = r#"{"mode":"global"}"#;
        let patch = format!(
            "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let response = request(address, &patch).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");

        let after = request(
            address,
            "GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(after.contains("\"mode\":\"global\""), "{after}");

        let body = r#"{"mode":"nonsense"}"#;
        let bad = format!(
            "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let response = request(address, &bad).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }

    #[tokio::test]
    async fn connections_endpoint_reports_tracked_connections() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let tracked = engine
            .track_connection(ConnectionInfo {
                source: "127.0.0.1:34567".parse().expect("source"),
                inbound: "mixed".to_string(),
                inbound_port: 7890,
                destination: "example.com:443".to_string(),
                host: Some("example.com".to_string()),
                destination_ip: None,
                destination_port: 443,
                outbound: "proxy".to_string(),
                rule: Some("DomainSuffix,example.com".to_string()),
                uid: Some(1000),
                process_name: Some("curl".to_string()),
                process_path: Some("/usr/bin/curl".to_string()),
            })
            .expect("track connection");
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let response = request(
            server.address(),
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.contains("\"destinationPort\":\"443\""),
            "{response}"
        );
        assert!(response.contains("\"chains\":[\"proxy\"]"), "{response}");
        assert!(response.contains("DomainSuffix,example.com"), "{response}");
        assert!(response.contains("\"uid\":1000"), "{response}");
        assert!(response.contains("\"process\":\"curl\""), "{response}");
        assert!(
            response.contains("\"processPath\":\"/usr/bin/curl\""),
            "{response}"
        );

        let id = tracked.record().id;
        let closed = request(
            server.address(),
            &format!(
                "DELETE /connections/{id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(closed.starts_with("HTTP/1.1 204"), "{closed}");
        tokio::time::timeout(std::time::Duration::from_secs(1), tracked.closed())
            .await
            .expect("close notification");
        drop(tracked);
    }

    #[tokio::test]
    async fn connections_endpoint_renders_missing_process_metadata_as_empty() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let tracked = engine
            .track_connection(ConnectionInfo {
                source: "127.0.0.1:34568".parse().expect("source"),
                inbound: "mixed".to_string(),
                inbound_port: 7890,
                destination: "example.com:443".to_string(),
                host: Some("example.com".to_string()),
                destination_ip: None,
                destination_port: 443,
                outbound: "proxy".to_string(),
                rule: Some("DomainSuffix,example.com".to_string()),
                uid: None,
                process_name: None,
                process_path: None,
            })
            .expect("track connection");
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let response = request(
            server.address(),
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("\"uid\":0"), "{response}");
        assert!(response.contains("\"process\":\"\""), "{response}");
        assert!(response.contains("\"processPath\":\"\""), "{response}");
        drop(tracked);
    }

    #[tokio::test]
    async fn provider_endpoints_report_metadata_and_group_icons() {
        let mut config = Config::default();
        config
            .outbounds
            .insert("node".to_string(), Outbound::Direct);
        let mut group = ProxyGroup::new("manual", GroupKind::Select, vec!["node".to_string()]);
        group.icon = Some("https://example.invalid/manual.png".to_string());
        config.groups.insert("manual".to_string(), group);
        config.proxy_providers.insert(
            "sub".to_string(),
            ProxyProvider {
                kind: ProxyProviderKind::File,
                url: None,
                path: PathBuf::from("sub.yaml"),
                interval_secs: Some(300),
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                health_check: HealthCheckConfig::default(),
                proxy: None,
                nodes: vec!["node".to_string()],
            },
        );
        config.rule_providers.insert(
            "ads".to_string(),
            RuleProvider {
                kind: ProxyProviderKind::File,
                behavior: "domain".to_string(),
                format: "yaml".to_string(),
                rule_count: 2,
            },
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let proxies = request(
            server.address(),
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(proxies.starts_with("HTTP/1.1 200"), "{proxies}");
        assert!(
            proxies.contains("\"icon\":\"https://example.invalid/manual.png\""),
            "{proxies}"
        );

        let providers = request(
            server.address(),
            "GET /providers/proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(providers.starts_with("HTTP/1.1 200"), "{providers}");
        let body = response_body(&providers);
        let value: Value = serde_json::from_str(body).expect("provider JSON");
        let provider = &value["providers"]["sub"];
        assert_eq!(provider["type"], "Proxy");
        assert_eq!(provider["vehicleType"], "File");
        let node = &provider["proxies"][0];
        assert_eq!(node["name"], "node");
        assert_eq!(node["type"], "Direct");
        assert_eq!(node["alive"], true);
        assert_eq!(node["delay"], 0);
        assert_eq!(node["history"], json!([]));

        let rules = request(
            server.address(),
            "GET /providers/rules HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(rules.starts_with("HTTP/1.1 200"), "{rules}");
        let value: Value = serde_json::from_str(response_body(&rules)).expect("rule JSON");
        let provider = &value["providers"]["ads"];
        assert_eq!(provider["type"], "Rule");
        assert_eq!(provider["vehicleType"], "File");
        assert_eq!(provider["behavior"], "domain");
        assert_eq!(provider["ruleCount"], 2);
    }

    #[tokio::test]
    async fn rules_endpoint_reports_compiled_rule_sets() {
        let mut domains = DomainMatcher::new();
        domains.push_suffix("ads.example.invalid");
        let mut ips = IpMatcher::new();
        ips.push("203.0.113.0/24".parse().expect("cidr"));
        let config = Config {
            rules: vec![
                Rule::RuleSet {
                    name: "ads".to_string(),
                    behavior: RuleSetBehavior::Domain,
                    matcher: RuleSetMatcher::Domain(Arc::new(domains.build())),
                    target: "REJECT".to_string(),
                },
                Rule::GeoSiteSet {
                    code: "STEAM@CN".to_string(),
                    matcher: Arc::new(DomainMatcher::new()),
                    target: "DIRECT".to_string(),
                },
                Rule::GeoIpSet {
                    code: "CN".to_string(),
                    matcher: Arc::new(ips),
                    no_resolve: true,
                    target: "DIRECT".to_string(),
                },
                Rule::Match {
                    target: "DIRECT".to_string(),
                },
            ],
            ..Config::default()
        };
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let response = request(
            server.address(),
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response_body(&response).len() < 16 * 1024,
            "configured rule response should stay small"
        );
        let value: Value = serde_json::from_str(response_body(&response)).expect("rule JSON");
        let rules = value["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0]["type"], "RuleSet");
        assert_eq!(rules[0]["payload"], "ads");
        assert_eq!(rules[0]["proxy"], "REJECT");
        assert_eq!(rules[0]["no-resolve"], false);
        assert_eq!(rules[1]["type"], "GeoSite");
        assert_eq!(rules[1]["payload"], "STEAM@CN");
        assert_eq!(rules[2]["type"], "GeoIP");
        assert_eq!(rules[2]["payload"], "CN");
        assert_eq!(rules[2]["no-resolve"], true);
        assert_eq!(rules[3]["type"], "Match");
    }

    fn response_body(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }

    async fn health_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("health bind");
        let address = listener.local_addr().expect("health address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 1024];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn proxy_delay_probes_outbound() {
        let health = health_server().await;
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let url = format!("http://{health}/generate_204");
        let response = request(
            server.address(),
            &format!(
                "GET /proxies/DIRECT/delay?url={url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("\"delay\":"), "{response}");

        let missing = request(
            server.address(),
            "GET /proxies/missing/delay HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }

    async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.expect("read head");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return head;
            }
        }
    }

    #[tokio::test]
    async fn traffic_websocket_upgrades_and_streams() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let mut stream = TcpStream::connect(server.address())
            .await
            .expect("connect API");
        stream
            .write_all(
                b"GET /traffic HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .expect("write handshake");

        let head = read_head(&mut stream).await;
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
            "{head}"
        );

        let mut header = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_exact(&mut header),
        )
        .await
        .expect("frame timeout")
        .expect("read frame header");
        assert_eq!(header[0], 0x81);
        let length = header[1] as usize;
        assert!(length < 126);
        let mut payload = vec![0u8; length];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_exact(&mut payload),
        )
        .await
        .expect("payload timeout")
        .expect("read frame payload");
        let payload = String::from_utf8(payload).expect("frame payload");
        assert!(payload.contains("\"up\":"), "{payload}");
        assert!(payload.contains("\"down\":"), "{payload}");
    }

    #[tokio::test]
    async fn logs_websocket_streams_events() {
        let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let mut stream = TcpStream::connect(server.address())
            .await
            .expect("connect API");
        stream
            .write_all(
                b"GET /logs HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .expect("write handshake");

        let head = read_head(&mut stream).await;
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        xudao_common::log_bus().publish("info", "hello from test");

        let mut header = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_exact(&mut header),
        )
        .await
        .expect("frame timeout")
        .expect("read frame header");
        assert_eq!(header[0], 0x81);
        let length = header[1] as usize;
        assert!(length < 126);
        let mut payload = vec![0u8; length];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_exact(&mut payload),
        )
        .await
        .expect("payload timeout")
        .expect("read frame payload");
        let payload = String::from_utf8(payload).expect("frame payload");
        assert!(payload.contains("\"type\":\"info\""), "{payload}");
        assert!(payload.contains("hello from test"), "{payload}");
    }
}
