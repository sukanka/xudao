#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
use axum::response::Json;
use axum::routing::{get, put};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use xudao_config::{ApiConfig, Outbound};
use xudao_core::Engine;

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
        .route("/configs", get(configs))
        .route("/proxies", get(proxies))
        .route("/proxies/{name}", put(select_proxy))
        .route("/rules", get(rules))
        .route("/connections", get(connections))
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
        "mode": config.mode.as_str(),
        "log-level": config.log_level.as_filter(),
        "mixed-port": mixed_port,
        "socks-port": socks_port,
        "port": http_port,
    })))
}

async fn proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut proxies = Map::new();

    for (name, outbound) in &config.outbounds {
        proxies.insert(
            name.clone(),
            json!({
                "name": name,
                "type": outbound_type(outbound),
                "alive": true,
            }),
        );
    }
    for (name, group) in &config.groups {
        let now = state.engine.group_now(name).unwrap_or_default();
        proxies.insert(
            name.clone(),
            json!({
                "name": name,
                "type": group.kind.clash_type(),
                "now": now,
                "all": group.members,
                "alive": true,
            }),
        );
    }

    Ok(Json(json!({ "proxies": proxies })))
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

async fn rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let rules: Vec<Value> = config
        .rules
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
    Ok(Json(json!({
        "downloadTotal": 0,
        "uploadTotal": 0,
        "connections": [],
    })))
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
        Outbound::Hysteria2(_) => "Hysteria2",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use xudao_config::Config;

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
}
