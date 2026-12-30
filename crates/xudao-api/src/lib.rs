#![forbid(unsafe_code)]

mod dns;
mod live;
mod mutation;
mod provider_update;

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD, AUTHORIZATION, CONNECTION, HOST, ORIGIN,
    SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use axum::{RequestExt, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use xudao_config::{
    ApiConfig, Config, ExternalControllerCors, FindProcessMode, GroupKind, Mode, Outbound,
    ProviderSource, ProxyGroup, ProxyProvider, ProxyProviderKind, RuleProvider, TunConfig,
};
use xudao_core::health::{
    DEFAULT_HEALTH_TIMEOUT_MS, DEFAULT_HEALTH_URL, MAX_CONCURRENT_HEALTH_PROBES,
    MAX_HEALTH_TIMEOUT_MS,
};
use xudao_core::tracker::format_rfc3339;
use xudao_core::{DashboardError, Engine, ProxyView, RuntimeSettings};

static ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-request-private-network");
static ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct ApiState {
    engine: Arc<Engine>,
    secret: Option<String>,
    dns_queries: Semaphore,
    mutation_slots: Arc<Semaphore>,
    live: live::Streams,
}

pub struct ApiServer {
    address: SocketAddr,
    handle: JoinHandle<()>,
    _controller_lifetime: watch::Sender<()>,
    #[cfg(test)]
    state: Arc<ApiState>,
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
    let (controller_lifetime, controller_closed) = watch::channel(());
    let state = Arc::new(ApiState {
        engine,
        secret: config.secret,
        dns_queries: Semaphore::new(dns::MAX_CONCURRENT_QUERIES),
        mutation_slots: Arc::new(Semaphore::new(mutation::MAX_CONCURRENT_MUTATIONS)),
        live: live::Streams::new(controller_closed),
    });

    let proxy_routes = get(proxy)
        .put(update_group_selection)
        .delete(update_group_selection);
    let app = Router::new()
        .route("/version", get(version))
        .route(
            "/configs",
            get(configs).put(reload_configs).patch(update_configs),
        )
        .route("/configs/geo", post(update_geo))
        .route("/dns/query", get(dns::query))
        .route("/cache/dns/flush", post(dns::flush))
        .route("/cache/fakeip/flush", post(flush_fake_ip))
        .route("/proxies", get(proxies))
        .route("/proxies/{name}", proxy_routes.clone())
        .route("/proxies/{name}/", proxy_routes)
        .route("/proxies/{name}/delay", get(proxy_delay))
        .route("/group", get(groups))
        .route("/group/", get(groups))
        .route("/group/{name}", get(group))
        .route("/group/{name}/", get(group))
        .route("/group/{name}/delay", get(group_delay))
        .route("/providers/proxies", get(provider_proxies))
        .route(
            "/providers/proxies/{name}",
            get(provider_proxy).put(provider_update::proxy),
        )
        .route(
            "/providers/proxies/{name}/healthcheck",
            get(provider_healthcheck),
        )
        .route("/providers/rules", get(provider_rules))
        .route(
            "/providers/rules/{name}",
            get(provider_rule).put(provider_update::rule),
        )
        .route("/rules", get(rules))
        .route(
            "/connections",
            get(live::connections).delete(close_connections),
        )
        .route("/connections/{id}", delete(close_connection))
        .route("/traffic", get(live::traffic))
        .route("/logs", get(live::logs))
        .route("/memory", get(live::memory))
        .with_state(Arc::clone(&state))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), cors));

    let handle = tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "API server stopped");
        }
    });

    Ok(ApiServer {
        address,
        handle,
        _controller_lifetime: controller_lifetime,
        #[cfg(test)]
        state,
    })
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

const MAX_WEBSOCKET_QUERY_BYTES: usize = 8 * 1024;

fn websocket_query<T: serde::de::DeserializeOwned>(uri: &Uri) -> Result<T, StatusCode> {
    if uri
        .query()
        .is_some_and(|query| query.len() > MAX_WEBSOCKET_QUERY_BYTES)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Query(query) = Query::try_from_uri(uri).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(query)
}

fn authorize_websocket(state: &ApiState, request: &Request) -> Result<(), StatusCode> {
    #[derive(Deserialize)]
    struct TokenQuery {
        token: Option<String>,
    }

    if let Some(secret) = &state.secret
        && is_websocket_upgrade(request)
    {
        let query: TokenQuery = websocket_query(request.uri())?;
        if let Some(token) = query.token.filter(|token| !token.is_empty()) {
            return if token == *secret {
                Ok(())
            } else {
                Err(StatusCode::UNAUTHORIZED)
            };
        }
    }
    authorize(state, request.headers())
}

fn is_websocket_upgrade(request: &Request) -> bool {
    request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && header_contains(request.headers(), UPGRADE, "websocket")
        && header_contains(request.headers(), CONNECTION, "upgrade")
}

/// Apply `external-controller-cors` to API responses.
///
/// Preflight requests are answered before authentication because browsers do
/// not attach `Authorization` to them; they carry no data and mutate no state.
/// The API never sets `Access-Control-Allow-Credentials`.
async fn cors(State(state): State<Arc<ApiState>>, request: Request, next: Next) -> Response {
    let Some(config) = state.engine.config().external_controller_cors.clone() else {
        return next.run(request).await;
    };
    let Some(origin) = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
    else {
        return next.run(request).await;
    };
    let Some(allowed_origin) = allowed_cors_origin(&config, &origin) else {
        return next.run(request).await;
    };

    let preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(ACCESS_CONTROL_REQUEST_METHOD);
    if preflight {
        let mut response = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(&mut response, &allowed_origin);
        response.headers_mut().insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, PUT, PATCH, DELETE, POST"),
        );
        response.headers_mut().insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type"),
        );
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("300"));
        if config.allow_private_network
            && request
                .headers()
                .get(&ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("true"))
        {
            response.headers_mut().insert(
                ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK.clone(),
                HeaderValue::from_static("true"),
            );
        }
        return response;
    }

    let mut response = next.run(request).await;
    apply_cors_headers(&mut response, &allowed_origin);
    response
}

fn allowed_cors_origin(cors: &ExternalControllerCors, origin: &str) -> Option<String> {
    cors.allow_origins.iter().find_map(|allowed| {
        if allowed == "*" {
            Some("*".to_string())
        } else if allowed.eq_ignore_ascii_case(origin) {
            Some(origin.to_string())
        } else {
            None
        }
    })
}

fn apply_cors_headers(response: &mut Response, origin: &str) {
    if let Ok(value) = HeaderValue::from_str(origin) {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    if origin != "*" {
        response
            .headers_mut()
            .append(VARY, HeaderValue::from_static("Origin"));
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

fn authorize_flush(state: &ApiState, headers: &HeaderMap) -> Result<(), StatusCode> {
    authorize(state, headers)?;
    // Browsers can send a bodyless cross-origin POST without a CORS preflight.
    authorize_browser_origin(state, headers)
}

fn authorize_browser_origin(state: &ApiState, headers: &HeaderMap) -> Result<(), StatusCode> {
    // A valid bearer secret authenticates the caller without browser metadata.
    if state.secret.is_some() {
        return Ok(());
    }
    let mut origins = headers.get_all(ORIGIN).iter();
    let origin = origins.next();
    if origins.next().is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut sites = headers.get_all("sec-fetch-site").iter();
    let site = sites.next();
    if sites.next().is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let site = site
        .map(|value| value.to_str().map_err(|_| StatusCode::FORBIDDEN))
        .transpose()?;
    if let Some(site) = site
        && !matches!(
            site.to_ascii_lowercase().as_str(),
            "same-origin" | "same-site" | "cross-site" | "none"
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(origin) = origin {
        let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        if origin.trim().is_empty() {
            return Err(StatusCode::FORBIDDEN);
        }
        // A local-file or WebView dashboard can send the opaque origin
        // literally as lowercase `null`. Only an explicit list or wildcard
        // opt-in admits it; it never establishes same-authority trust.
        if origin == "null" {
            let config = state.engine.config();
            let allowed = config
                .external_controller_cors
                .as_ref()
                .is_some_and(|cors| allowed_cors_origin(cors, origin).is_some());
            return if allowed {
                Ok(())
            } else {
                Err(StatusCode::FORBIDDEN)
            };
        }
        // An origin is a serialized scheme and authority only. Wildcard CORS
        // must not turn a malformed authority into an accepted origin.
        let Some((scheme, authority)) = strict_origin(origin) else {
            return Err(StatusCode::FORBIDDEN);
        };
        // Implicit same-authority matching needs one unambiguous Host header.
        // Explicit CORS entries do not depend on it and keep precedence.
        let mut hosts = headers.get_all(HOST).iter();
        let host = hosts.next();
        let duplicate_host = hosts.next().is_some();
        let host = if duplicate_host {
            None
        } else {
            host.and_then(|host| host.to_str().ok())
        };
        // Plaintext same-origin stays narrow. An https origin on the same
        // authority is only accepted for a credible same-origin reverse-proxy
        // handshake, or through the explicit allowlist.
        let same_host = host.is_some_and(|host| same_authority(scheme, authority, host));
        let http_same = scheme.eq_ignore_ascii_case("http") && same_host;
        let https_same = scheme.eq_ignore_ascii_case("https") && same_host;
        let config = state.engine.config();
        let cors = config.external_controller_cors.as_ref();
        // Reuse the same allowlist semantics as HTTP and preflight responses.
        // Every admitted value reached here through strict origin validation.
        let cors_allowed = cors.is_some_and(|cors| allowed_cors_origin(cors, origin).is_some());
        // Implicit plaintext same-origin stays narrow and cannot rely on
        // contradictory fetch metadata. Explicit CORS entries take precedence.
        let same_metadata = site.is_none_or(|site| {
            site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none")
        });
        let implicit = (http_same && same_metadata)
            || (https_same && site.is_some_and(|site| site.eq_ignore_ascii_case("same-origin")));
        let allowed = cors_allowed || implicit;
        if !allowed {
            return Err(StatusCode::FORBIDDEN);
        }
        return Ok(());
    }
    if let Some(site) = site
        && (site.eq_ignore_ascii_case("cross-site") || site.eq_ignore_ascii_case("same-site"))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// Split a serialized origin into its scheme and authority, rejecting paths,
/// queries, fragments, userinfo, lists and malformed host or port fields.
fn strict_origin(value: &str) -> Option<(&str, &str)> {
    // A serialized origin is scheme://authority only. Reject paths (including
    // a trailing slash), backslashes, queries, fragments, whitespace, userinfo
    // and comma-joined values before the URL parser normalizes anything.
    let (scheme, authority) = value.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        || authority.is_empty()
        || authority.ends_with(':')
        || authority.bytes().any(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@' | b',')
        })
    {
        return None;
    }
    // Validate the original spelling first, so a malformed authority cannot be
    // repaired by stripping a default port.
    let url = url::Url::parse(value).ok()?;
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    // Standard web origins must round-trip exactly so a default port or other
    // normalized spelling is not smuggled through. Custom schemes may have an
    // opaque origin, so validate their parts here and let the explicit
    // allowlist decide acceptance.
    let serialized = url.origin().ascii_serialization();
    let canonical = strip_default_port(scheme, value).unwrap_or(value);
    if serialized != "null" && !serialized.eq_ignore_ascii_case(canonical) {
        return None;
    }
    Some((scheme, authority))
}

/// Compare an origin authority with a Host header, treating the scheme default
/// port as equivalent to an omitted port on either side.
fn same_authority(scheme: &str, authority: &str, host: &str) -> bool {
    if !valid_host_authority(host) {
        return false;
    }
    let origin = strip_default_port(scheme, authority).unwrap_or(authority);
    let host = strip_default_port(scheme, host).unwrap_or(host);
    origin.eq_ignore_ascii_case(host)
}

/// Strip only the exact textual default port for HTTP or HTTPS.
fn strip_default_port<'a>(scheme: &str, value: &'a str) -> Option<&'a str> {
    let suffix = if scheme.eq_ignore_ascii_case("http") {
        ":80"
    } else if scheme.eq_ignore_ascii_case("https") {
        ":443"
    } else {
        return None;
    };
    value.strip_suffix(suffix)
}

/// Validate one Host authority without removing brackets or allocating.
fn valid_host_authority(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(port) = tail.strip_prefix(':') else {
            return false;
        };
        return !port.is_empty() && port.parse::<u16>().is_ok();
    }
    if value.matches(':').count() > 1 {
        return false;
    }
    match value.split_once(':') {
        Some((host, port)) => !host.is_empty() && !port.is_empty() && port.parse::<u16>().is_ok(),
        None => true,
    }
}

async fn flush_fake_ip(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize_flush(&state, &headers)?;
    let engine = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || engine.flush_fake_ip())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|error| {
            tracing::error!(code = error.code(), %error, "fake-IP cache flush failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn configs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    // One published generation supplies the configuration, mode and runtime
    // evidence so a reload cannot mix two snapshots in one response.
    let view = state
        .engine
        .dashboard()
        .and_then(|dashboard| dashboard.view());
    let (config, mode, runtime) = match view {
        Some(view) => (view.config, view.mode, Some(view.runtime)),
        None => {
            let (config, mode) = state.engine.config_and_mode();
            (config, mode, None)
        }
    };
    let mut mixed_port = 0;
    let mut socks_port = 0;
    let mut http_port = 0;
    for inbound in &config.inbounds {
        if inbound.transparent {
            continue;
        }
        // Prefer the actual bound port; a configured 0 may have bound an
        // ephemeral address.
        let port = runtime
            .as_ref()
            .and_then(|runtime| runtime.listener_ports.get(&inbound.name).copied())
            .unwrap_or_else(|| inbound.listen.port());
        if inbound.protocols.socks && inbound.protocols.http {
            mixed_port = port;
        } else if inbound.protocols.socks {
            socks_port = port;
        } else if inbound.protocols.http {
            http_port = port;
        }
    }

    let mut value = json!({
        "mode": mode.as_str(),
        "log-level": config.log_level.as_filter(),
        "mixed-port": mixed_port,
        "socks-port": socks_port,
        "http-port": http_port,
        "port": http_port,
        "allow-lan": config.allow_lan,
        "bind-address": config.bind_address.clone().unwrap_or_else(|| "*".to_string()),
        "ipv6": config.ipv6,
        "unified-delay": config.unified_delay.unwrap_or(false),
        "tcp-concurrent": config.tcp_concurrent.unwrap_or(false),
        "find-process-mode": config.find_process_mode.unwrap_or_default().as_str(),
        "interface-name": config.interface_name.clone().unwrap_or_default(),
        "routing-mark": config.routing_mark.unwrap_or(0),
        "sniffing": config.sniffer.enable,
    });
    let Some(fields) = value.as_object_mut() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    fields.insert(
        "tun".to_string(),
        tun_json(config.tun.as_ref(), runtime.as_ref()),
    );
    // Only a live daemon can prove whether a transparent listener is bound.
    // Report 0 for disabled capture; omit the fields when there is no evidence.
    if let Some(runtime) = &runtime {
        if let Some(port) = runtime.redir_port {
            fields.insert("redir-port".to_string(), json!(port));
        }
        if let Some(port) = runtime.tproxy_port {
            fields.insert("tproxy-port".to_string(), json!(port));
        }
    }
    Ok(Json(value))
}

/// Report configured TUN intent separately from runtime evidence. A socket-only
/// capture has no TUN device even when the configuration requests one.
fn tun_json(
    tun: Option<&TunConfig>,
    runtime: Option<&xudao_core::DashboardRuntimeStatus>,
) -> Value {
    let defaults = TunConfig::default();
    let tun = tun.unwrap_or(&defaults);
    let route_exclude = tun
        .route_exclude_address
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    json!({
        "enable": tun.enable,
        "device": tun.device.clone().unwrap_or_default(),
        "stack": tun.stack.clone().unwrap_or_default(),
        "auto-route": tun.auto_route,
        "auto-redirect": tun.auto_redirect,
        "auto-detect-interface": tun.auto_detect_interface,
        "strict-route": tun.strict_route,
        "dns-hijack": tun.dns_hijack.clone(),
        "mtu": tun.mtu,
        "route-exclude-address": route_exclude,
        "active": runtime.and_then(|runtime| runtime.tun_active),
        "active-device": runtime.and_then(|runtime| runtime.tun_device.clone()),
    })
}

#[derive(Deserialize)]
struct ReloadConfigs {
    path: Option<String>,
    payload: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Force a reload without validating topology. xudao never applies topology
/// changes in process, so accepting `force` would only hide the refusal.
fn force_requested(uri: &Uri) -> bool {
    uri.query().is_some_and(|query| {
        query.split('&').any(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            key.eq_ignore_ascii_case("force")
                && !matches!(value.to_ascii_lowercase().as_str(), "" | "0" | "false")
        })
    })
}

fn control_unavailable() -> mutation::Error {
    mutation::error(
        StatusCode::SERVICE_UNAVAILABLE,
        "E_API_CONTROL_UNAVAILABLE",
        "Runtime controller is unavailable",
    )
}

fn invalid_setting(message: &'static str) -> mutation::Error {
    mutation::error(StatusCode::BAD_REQUEST, "E_API_INVALID_SETTING", message)
}

fn restart_required(setting: &str) -> mutation::Error {
    mutation::error(
        StatusCode::CONFLICT,
        "E_API_RESTART_REQUIRED",
        &format!("{setting} changes require a process restart"),
    )
}

fn setting_unsupported(setting: &str) -> mutation::Error {
    mutation::error(
        StatusCode::CONFLICT,
        "E_API_SETTING_UNSUPPORTED",
        &format!(
            "{setting} is not applied by the runtime API; change it in the configuration file"
        ),
    )
}

fn dashboard_error(error: DashboardError) -> mutation::Error {
    match error {
        DashboardError::Unavailable => control_unavailable(),
        DashboardError::Busy => mutation::error(
            StatusCode::TOO_MANY_REQUESTS,
            "E_API_MUTATION_BUSY",
            "Too many concurrent dashboard updates",
        ),
        DashboardError::GenerationChanged => mutation::error(
            StatusCode::CONFLICT,
            "E_API_GENERATION_CHANGED",
            "The active configuration changed; retry the request",
        ),
        DashboardError::RestartRequired(name) => restart_required(name),
        DashboardError::ReloadInvalid => mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_RELOAD_INVALID",
            "Reloaded configuration is invalid",
        ),
        DashboardError::ReloadFailed => mutation::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_API_RELOAD_FAILED",
            "Could not apply the reloaded configuration",
        ),
        DashboardError::InvalidSettings => invalid_setting("The requested settings are invalid"),
        DashboardError::SettingsFailed => mutation::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_API_SETTINGS_FAILED",
            "Could not apply the requested settings",
        ),
        DashboardError::ModeConflict => mutation::error(
            StatusCode::CONFLICT,
            "E_API_MODE_CONFLICT",
            "The requested mode is incompatible with required eBPF",
        ),
        DashboardError::GeoUnsupported => mutation::error(
            StatusCode::CONFLICT,
            "E_API_GEO_UNSUPPORTED",
            "Managed geo updates are not configured",
        ),
        DashboardError::GeoDisabled => mutation::error(
            StatusCode::CONFLICT,
            "E_API_GEO_DISABLED",
            "Managed geo auto-update is not enabled",
        ),
        DashboardError::GeoDownload(_) => mutation::error(
            StatusCode::BAD_GATEWAY,
            "E_API_GEO_DOWNLOAD",
            "Geo database download failed",
        ),
        DashboardError::GeoFailed => mutation::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_API_GEO_FAILED",
            "Geo database update failed",
        ),
        DashboardError::NoEffect(setting) => mutation::error(
            StatusCode::CONFLICT,
            "E_API_SETTING_UNSUPPORTED",
            &format!("{setting} has no effect with the current configuration"),
        ),
    }
}

/// Reload the installed configuration file. Client-supplied paths must name the
/// exact active profile, and inline payloads are rejected because they could
/// reference private files or weaken access controls.
async fn reload_configs(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<StatusCode, mutation::Error> {
    mutation::authorize(&state, request.headers())?;
    if force_requested(request.uri()) {
        return Err(mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_FORCE_UNSUPPORTED",
            "force is not supported; topology changes require a process restart",
        ));
    }
    let ReloadConfigs {
        path,
        payload,
        extra,
    } = mutation::json(request).await?;
    if !extra.is_empty() {
        return Err(mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_INVALID_JSON",
            "Expected only path and payload",
        ));
    }
    if payload
        .as_deref()
        .is_some_and(|payload| !payload.is_empty())
    {
        return Err(mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_PAYLOAD_UNSUPPORTED",
            "Configuration payloads are not supported",
        ));
    }
    let dashboard = state.engine.dashboard().ok_or_else(control_unavailable)?;
    if let Some(path) = path.as_deref().filter(|path| !path.is_empty())
        && std::path::Path::new(path) != dashboard.profile_path()
    {
        return Err(mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_UNSAFE_PATH",
            "Only the active configuration path can be reloaded",
        ));
    }
    mutation::run_async(&state, async move {
        dashboard.reload().await.map_err(dashboard_error)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UpdateConfigs {
    mode: Option<String>,
    #[serde(rename = "log-level")]
    log_level: Option<String>,
    #[serde(rename = "allow-lan")]
    allow_lan: Option<bool>,
    #[serde(rename = "bind-address")]
    bind_address: Option<String>,
    ipv6: Option<bool>,
    sniffing: Option<bool>,
    #[serde(rename = "tcp-concurrent")]
    tcp_concurrent: Option<bool>,
    #[serde(rename = "unified-delay")]
    unified_delay: Option<bool>,
    #[serde(rename = "find-process-mode")]
    find_process_mode: Option<String>,
    #[serde(rename = "interface-name")]
    interface_name: Option<String>,
    #[serde(rename = "routing-mark")]
    routing_mark: Option<u32>,
    port: Option<u16>,
    #[serde(rename = "socks-port")]
    socks_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    mixed_port: Option<u16>,
    #[serde(rename = "redir-port")]
    redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    tproxy_port: Option<u16>,
    tun: Option<Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

fn runtime_interface_name(name: &str) -> bool {
    let trimmed = name.trim();
    // An empty value clears the pin; a nonempty one must already be canonical.
    trimmed.is_empty()
        || (trimmed == name
            && name.len() <= 15
            && !matches!(name, "." | "..")
            && !name
                .bytes()
                .any(|byte| matches!(byte, 0 | b'/' | b':' | b' ' | b'\t'..=b'\r')))
}

async fn update_configs(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<StatusCode, mutation::Error> {
    mutation::authorize(&state, request.headers())?;
    let update = mutation::json::<UpdateConfigs>(request).await?;
    if !update.extra.is_empty() {
        return Err(invalid_setting("Unknown configuration field"));
    }
    let mode = match update.mode.as_deref() {
        Some(value) => Some(Mode::parse(value).ok_or_else(|| {
            mutation::error(
                StatusCode::BAD_REQUEST,
                "E_API_INVALID_MODE",
                "Mode must be rule, global or direct",
            )
        })?),
        None => None,
    };
    let find_process_mode =
        match update.find_process_mode.as_deref() {
            Some(value) => Some(FindProcessMode::parse(value).ok_or_else(|| {
                invalid_setting("find-process-mode must be strict, always or off")
            })?),
            None => None,
        };
    if let Some(name) = update.interface_name.as_deref()
        && !runtime_interface_name(name)
    {
        return Err(invalid_setting(
            "interface-name must be a valid Linux interface name of 1 to 15 bytes",
        ));
    }

    // Validate every requested field before publishing anything. Settings that
    // cannot take effect are refused instead of returning a misleading 204.
    if update.tun.is_some() {
        return Err(restart_required("TUN"));
    }
    if update.port.is_some()
        || update.socks_port.is_some()
        || update.mixed_port.is_some()
        || update.redir_port.is_some()
        || update.tproxy_port.is_some()
    {
        return Err(restart_required("Inbound listener"));
    }
    if update.log_level.is_some() {
        return Err(restart_required("log level"));
    }
    if update.allow_lan.is_some() {
        return Err(setting_unsupported("allow-lan"));
    }
    if update.bind_address.is_some() {
        return Err(setting_unsupported("bind-address"));
    }
    if update.ipv6.is_some() {
        return Err(setting_unsupported("ipv6"));
    }
    if update.routing_mark.is_some() {
        return Err(setting_unsupported("routing-mark"));
    }

    let settings = RuntimeSettings {
        mode,
        sniffing: update.sniffing,
        tcp_concurrent: update.tcp_concurrent,
        unified_delay: update.unified_delay,
        find_process_mode,
        interface_name: update.interface_name,
    };
    if settings.is_empty() {
        return Err(mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_INVALID_MODE",
            "Mode must be rule, global or direct",
        ));
    }
    // A mode-only update keeps the existing engine fallback, which also works
    // when no listening server has been started.
    if !settings.rebuilds_snapshot() {
        let mode = settings.mode.ok_or_else(|| {
            mutation::error(
                StatusCode::BAD_REQUEST,
                "E_API_INVALID_MODE",
                "Mode must be rule, global or direct",
            )
        })?;
        return mutation::run(state, move |engine| {
            engine.set_mode(mode).map_err(|message| {
                mutation::error(StatusCode::CONFLICT, "E_API_MODE_CONFLICT", &message)
            })
        })
        .await
        .map(|()| StatusCode::NO_CONTENT);
    }
    let dashboard = state.engine.dashboard().ok_or_else(control_unavailable)?;
    mutation::run_async(&state, async move {
        dashboard
            .apply_settings(settings)
            .await
            .map(|_| StatusCode::NO_CONTENT)
            .map_err(dashboard_error)
    })
    .await
}

/// Apply a managed geo refresh through the same serialized transaction as the
/// scheduled updater. Unsupported sources and failed downloads are errors.
async fn update_geo(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<StatusCode, mutation::Error> {
    mutation::authorize(&state, &headers)?;
    let dashboard = state.engine.dashboard().ok_or_else(control_unavailable)?;
    mutation::run_async(&state, async move {
        dashboard
            .refresh_geo()
            .await
            .map(|_| StatusCode::NO_CONTENT)
            .map_err(dashboard_error)
    })
    .await
}

const GLOBAL: &str = "GLOBAL";

// Take each live declaration once, then fill gaps in deterministic map order.
fn configured_group_names(config: &Config) -> impl Iterator<Item = &str> {
    let mut remaining: HashSet<_> = config.groups.keys().map(String::as_str).collect();
    config
        .group_order
        .iter()
        .chain(config.groups.keys())
        .filter_map(move |name| remaining.take(name.as_str()))
}

fn group_entries<'a>(
    state: &'a ApiState,
    view: &'a ProxyView,
) -> impl Iterator<Item = (&'a str, Value)> {
    let config = view.config();
    let implicit_global = (!config.groups.contains_key(GLOBAL)).then_some(GLOBAL);
    configured_group_names(config)
        .chain(implicit_global)
        .filter_map(move |name| {
            let group = view.groups().get(name)?;
            Some((name, group_json(state, view, name, group)))
        })
}

#[derive(Serialize)]
struct ProxyList<T> {
    proxies: T,
}

// Serializing the map directly avoids copying every provider Value through json!.
#[derive(Serialize)]
struct ProviderList {
    providers: Map<String, Value>,
}

struct ProxyMap(Arc<ApiState>);

impl Serialize for ProxyMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let state = &self.0;
        let view = state.engine.proxy_view();
        let outbounds = view.config().outbounds.iter().map(|(name, outbound)| {
            (
                name.as_str(),
                outbound_json(state, &view, name, Some(outbound)),
            )
        });
        // Going through serde_json::Value here would sort the keys again.
        serializer.collect_map(outbounds.chain(group_entries(state, &view)))
    }
}

async fn proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<ProxyList<ProxyMap>>, StatusCode> {
    authorize(&state, &headers)?;
    Ok(Json(ProxyList {
        proxies: ProxyMap(state),
    }))
}

async fn groups(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<ProxyList<Vec<Value>>>, StatusCode> {
    authorize(&state, &headers)?;
    let view = state.engine.proxy_view();
    let proxies = group_entries(&state, &view)
        .map(|(_, group)| group)
        .collect();
    Ok(Json(ProxyList { proxies }))
}

async fn group(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    authorize(&state, &headers)?;
    let view = state.engine.proxy_view();
    // The singular group endpoint otherwise requires the exact configured spelling.
    let found = view
        .find_group(&name)
        .filter(|(canonical, _)| *canonical == name || name.eq_ignore_ascii_case(GLOBAL));
    Ok(match found {
        Some((canonical, group)) => {
            Json(group_json(&state, &view, canonical, group)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "Resource not found" })),
        )
            .into_response(),
    })
}

async fn proxy(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let view = state.engine.proxy_view();
    if let Some((canonical, outbound)) = find_outbound(view.config(), &name) {
        return Ok(Json(outbound_json(
            &state,
            &view,
            canonical,
            Some(outbound),
        )));
    }
    let (canonical, group) = view.find_group(&name).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(group_json(&state, &view, canonical, group)))
}

fn outbound_json(
    state: &ApiState,
    view: &ProxyView,
    name: &str,
    outbound: Option<&Outbound>,
) -> Value {
    let health = state.engine.health_entry(name);
    let mut value = json!({
        "name": name,
        "type": outbound.map(outbound_type).unwrap_or("Unknown"),
        "alive": health.as_ref().map_or(outbound.is_some(), |entry| entry.alive),
        "delay": health.as_ref().and_then(|entry| entry.delay).unwrap_or(0),
        "udp": view.outbound_udp(name),
    });
    value["history"] = Value::Array(history_json(health.as_ref()));
    value
}

fn group_json(state: &ApiState, view: &ProxyView, name: &str, group: &ProxyGroup) -> Value {
    let config = view.config();
    let (now, delay, health, udp) = view
        .group_view(name)
        .unwrap_or_else(|| (String::new(), 0, None, false));
    let mut value = json!({
        "name": name,
        "type": group.kind.clash_type(),
        "now": now,
        "alive": state.engine.is_alive(name),
        "delay": delay,
        "hidden": group.hidden,
        "udp": udp,
    });
    value["history"] = Value::Array(history_json(health.as_ref()));
    value["all"] = if name == GLOBAL && !config.groups.contains_key(GLOBAL) {
        // Only reorder the display: the first runtime member sets the default route.
        let nodes = group
            .members
            .iter()
            .map(String::as_str)
            .filter(|name| !config.groups.contains_key(*name));
        configured_group_names(config).chain(nodes).collect()
    } else {
        json!(group.members)
    };
    if matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback) {
        value["fixed"] = Value::String(view.group_fixed(name).unwrap_or_default());
    }
    if let Some(icon) = &group.icon
        && let Some(object) = value.as_object_mut()
    {
        object.insert("icon".to_string(), json!(icon));
    }
    value
}

fn find_outbound<'a>(config: &'a Config, name: &str) -> Option<(&'a str, &'a Outbound)> {
    config
        .outbounds
        .get_key_value(name)
        .or_else(|| {
            config
                .outbounds
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
        })
        .map(|(key, outbound)| (key.as_str(), outbound))
}

fn find_proxy_provider<'a>(config: &'a Config, name: &str) -> Option<(&'a str, &'a ProxyProvider)> {
    config
        .proxy_providers
        .get_key_value(name)
        .or_else(|| {
            config
                .proxy_providers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
        })
        .map(|(key, provider)| (key.as_str(), provider))
}

fn find_rule_provider<'a>(config: &'a Config, name: &str) -> Option<(&'a str, &'a RuleProvider)> {
    config
        .rule_providers
        .get_key_value(name)
        .or_else(|| {
            config
                .rule_providers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
        })
        .map(|(key, provider)| (key.as_str(), provider))
}

async fn provider_proxies(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<ProviderList>, StatusCode> {
    authorize(&state, &headers)?;
    let view = state.engine.proxy_view();
    let config = view.config();
    let mut providers = Map::new();
    for (name, provider) in &config.proxy_providers {
        providers.insert(
            name.clone(),
            proxy_provider_json(&state, &view, name, provider),
        );
    }
    Ok(Json(ProviderList { providers }))
}

async fn provider_proxy(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let view = state.engine.proxy_view();
    let config = view.config();
    let Some((canonical, provider)) = find_proxy_provider(config, &name) else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(proxy_provider_json(
        &state, &view, canonical, provider,
    )))
}

fn proxy_provider_json(
    state: &ApiState,
    view: &ProxyView,
    name: &str,
    provider: &ProxyProvider,
) -> Value {
    let config = view.config();
    let nodes: Vec<Value> = provider
        .nodes
        .iter()
        .map(|node| {
            let outbound = find_outbound(config, node).map(|(_, outbound)| outbound);
            outbound_json(state, view, node, outbound)
        })
        .collect();
    let mut json = json!({
        "name": name,
        "type": "Proxy",
        "vehicleType": provider_vehicle_type(provider.kind),
    });
    json["proxies"] = Value::Array(nodes);
    if provider.kind == ProxyProviderKind::Http
        && let Some(info) = config.subscription_info(name)
    {
        json["subscriptionInfo"] = json!({
            "Upload": info.upload,
            "Download": info.download,
            "Total": info.total,
            "Expire": info.expire,
        });
    }
    add_provider_initial_status(&mut json, config, ProviderSource::Proxy, name);
    json
}

async fn provider_healthcheck(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    authorize_browser_origin(&state, &headers)?;
    let view = state.engine.proxy_view();
    let Some((_, provider)) = find_proxy_provider(view.config(), &name) else {
        return Err(StatusCode::NOT_FOUND);
    };
    let probe = BatchProbe::Provider(provider.health_check.clone());
    probe_members(&view, &provider.nodes, probe).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn provider_rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<ProviderList>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let mut providers = Map::new();
    for (name, provider) in &config.rule_providers {
        providers.insert(name.clone(), rule_provider_json(&config, name, provider));
    }
    Ok(Json(ProviderList { providers }))
}

async fn provider_rule(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    let config = state.engine.config();
    let Some((canonical, provider)) = find_rule_provider(&config, &name) else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(rule_provider_json(&config, canonical, provider)))
}

fn rule_provider_json(config: &Config, name: &str, provider: &RuleProvider) -> Value {
    let mut json = json!({
        "name": name,
        "type": "Rule",
        "vehicleType": provider_vehicle_type(provider.kind),
        "behavior": provider.behavior,
        "format": provider.format,
        "ruleCount": provider.rule_count,
    });
    add_provider_initial_status(&mut json, config, ProviderSource::Rule, name);
    json
}

fn add_provider_initial_status(
    json: &mut Value,
    config: &Config,
    kind: ProviderSource,
    name: &str,
) {
    if let Some(source) = &config.provider_source {
        if source.provider_initialization_pending(kind, name) {
            json["initializationPending"] = json!(true);
        } else if let Some(code) = source.provider_initial_failure(kind, name) {
            json["initialFailureCode"] = json!(code);
        }
    }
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
        ProxyProviderKind::Inline => "Inline",
    }
}

#[derive(Deserialize)]
struct SelectRequest {
    name: String,
}

async fn update_group_selection(
    State(state): State<Arc<ApiState>>,
    mut request: Request,
) -> Result<Response, mutation::Error> {
    mutation::authorize(&state, request.headers())?;
    let invalid_selection = || {
        mutation::error(
            StatusCode::BAD_REQUEST,
            "E_API_INVALID_SELECTION",
            "Invalid proxy selector or member",
        )
    };
    let Path(group) = request
        .extract_parts::<Path<String>>()
        .await
        .map_err(|_| invalid_selection())?;
    if request.method() == Method::DELETE {
        mutation::run(state, move |engine| {
            engine
                .clear_group_selection(&group)
                .map_err(|_| invalid_selection())
        })
        .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let SelectRequest { name } = mutation::json(request).await?;
    mutation::run(state, move |engine| {
        engine
            .select_group(&group, &name)
            .map_err(|_| invalid_selection())
    })
    .await?;
    Ok(Json(json!({})).into_response())
}

const MAX_DELAY_QUERY_BYTES: usize = 8 * 1024;
const MAX_EXPECTED_RANGES: usize = 28;

#[derive(Deserialize)]
struct DelayQuery {
    url: Option<String>,
    timeout: Option<u64>,
    expected: Option<String>,
}

struct DelayOptions {
    deadline: Instant,
    expected: Vec<RangeInclusive<u16>>,
}

impl DelayQuery {
    fn parse(uri: &Uri) -> Result<(String, DelayOptions), StatusCode> {
        if uri
            .query()
            .is_some_and(|query| query.len() > MAX_DELAY_QUERY_BYTES)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let Query(query) = Query::<Self>::try_from_uri(uri).map_err(|_| StatusCode::BAD_REQUEST)?;
        let timeout = query.timeout.unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS);
        if !(1..=MAX_HEALTH_TIMEOUT_MS).contains(&timeout) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let url = query.url.unwrap_or_else(|| DEFAULT_HEALTH_URL.to_string());
        if url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let expected = match query.expected.as_deref() {
            Some(value) => parse_expected_statuses(value)?,
            None => std::iter::once(200..=299).collect(),
        };
        Ok((
            url,
            DelayOptions {
                deadline: Instant::now() + Duration::from_millis(timeout),
                expected,
            },
        ))
    }
}

fn parse_expected_statuses(value: &str) -> Result<Vec<RangeInclusive<u16>>, StatusCode> {
    let value = value.trim();
    if value.is_empty() || value == "*" {
        return Ok(Vec::new());
    }

    let parse_code = |code: &str| {
        let code = code.trim();
        if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let code = code.parse::<u16>().map_err(|_| StatusCode::BAD_REQUEST)?;
        if !(100..=599).contains(&code) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(code)
    };

    let mut ranges = Vec::new();
    for term in value.split(['/', ',']) {
        if ranges.len() == MAX_EXPECTED_RANGES {
            return Err(StatusCode::BAD_REQUEST);
        }
        let term = term.trim();
        let term = term
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(term);
        let range = if let Some((start, end)) = term.split_once('-') {
            let start = parse_code(start)?;
            let end = parse_code(end)?;
            start.min(end)..=start.max(end)
        } else {
            let code = parse_code(term)?;
            code..=code
        };
        ranges.push(range);
    }
    Ok(ranges)
}

async fn proxy_delay(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    authorize(&state, &headers)?;
    authorize_browser_origin(&state, &headers)?;
    let view = state.engine.proxy_view();
    if !view.knows_proxy(&name) {
        return Err(StatusCode::NOT_FOUND);
    }
    let (url, options) = DelayQuery::parse(&uri)?;
    let delay = view
        .probe_delay_with_options(&name, &url, options.deadline, &options.expected)
        .await
        .map_err(|error| {
            tracing::debug!(%name, %error, "latency probe failed");
            StatusCode::GATEWAY_TIMEOUT
        })?;
    Ok(Json(json!({ "delay": delay })))
}

async fn group_delay(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<BTreeMap<String, u32>>, StatusCode> {
    authorize(&state, &headers)?;
    authorize_browser_origin(&state, &headers)?;
    let view = state.engine.proxy_view();
    let Some((_, group)) = view.find_group(&name) else {
        return Err(StatusCode::NOT_FOUND);
    };
    let (url, options) = DelayQuery::parse(&uri)?;
    Ok(Json(
        probe_members(&view, &group.members, BatchProbe::Group(url, options)).await,
    ))
}

enum BatchProbe {
    Group(String, DelayOptions),
    Provider(xudao_config::HealthCheckConfig),
}

/// Probe members concurrently and report failed or untested members as `0`.
async fn probe_members(
    view: &ProxyView,
    members: &[String],
    probe: BatchProbe,
) -> BTreeMap<String, u32> {
    let probe = Arc::new(probe);
    let mut delays = BTreeMap::new();
    let mut members = members.iter();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < MAX_CONCURRENT_HEALTH_PROBES {
            let Some(member) = members.next() else {
                break;
            };
            if matches!(&*probe, BatchProbe::Group(_, options) if options.deadline <= Instant::now())
            {
                delays.insert(member.clone(), 0);
                continue;
            }
            let view = view.clone();
            let member = member.clone();
            let probe = Arc::clone(&probe);
            tasks.spawn(async move {
                let delay = match &*probe {
                    BatchProbe::Group(url, options) => {
                        view.probe_delay_with_options(
                            &member,
                            url,
                            options.deadline,
                            &options.expected,
                        )
                        .await
                    }
                    BatchProbe::Provider(check) => view.probe_provider_node(&member, check).await,
                };
                (member, delay)
            });
        }
        let Some(joined) = tasks.join_next().await else {
            break;
        };
        if let Ok((member, delay)) = joined {
            delays.insert(member, delay.unwrap_or(0));
        }
    }
    delays
}

// Serializing borrowed rows avoids building one serde_json::Value per rule.
#[derive(Serialize)]
struct RuleRow<'a> {
    #[serde(rename = "no-resolve")]
    no_resolve: bool,
    payload: String,
    proxy: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
}

struct RuleRows(Arc<Engine>);

impl Serialize for RuleRows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let rules = self.0.rules();
        serializer.collect_seq(rules.iter().map(|rule| RuleRow {
            no_resolve: rule.no_resolve(),
            payload: rule.payload(),
            proxy: rule.target(),
            kind: rule.kind(),
        }))
    }
}

#[derive(Serialize)]
struct RuleList {
    rules: RuleRows,
}

async fn rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<Json<RuleList>, StatusCode> {
    authorize(&state, &headers)?;
    Ok(Json(RuleList {
        rules: RuleRows(Arc::clone(&state.engine)),
    }))
}

async fn close_connections(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    authorize_browser_origin(&state, &headers)?;
    state.engine.tracker().close_all();
    Ok(StatusCode::NO_CONTENT)
}

async fn close_connection(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize(&state, &headers)?;
    authorize_browser_origin(&state, &headers)?;
    let id = id.parse::<u64>().map_err(|_| StatusCode::BAD_REQUEST)?;
    if state.engine.tracker().close(id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

fn accept_websocket(request: &Request) -> Result<Response, StatusCode> {
    let headers = request.headers();
    if !is_websocket_upgrade(request) {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    if base64::engine::general_purpose::STANDARD.decode_slice(key, &mut [0; 18]) != Ok(16) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if headers
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|value| value.to_str().ok())
        != Some("13")
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let accept = websocket_accept(key);
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(Body::empty())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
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

async fn write_websocket_frame<W>(writer: &mut W, opcode: u8, payload: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&[0x80 | opcode]).await?;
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

enum WebSocketControl {
    Ping(Vec<u8>),
    Close(Vec<u8>),
}

fn close_reply(payload: Vec<u8>) -> Vec<u8> {
    // Echo a valid status and UTF-8 reason. Reserved codes cannot go on the wire.
    if payload.is_empty() {
        return payload;
    }
    let [hi, lo, reason @ ..] = payload.as_slice() else {
        return 1002u16.to_be_bytes().to_vec();
    };
    let status = u16::from_be_bytes([*hi, *lo]);
    if !matches!(status, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return 1002u16.to_be_bytes().to_vec();
    }
    if std::str::from_utf8(reason).is_err() {
        return 1007u16.to_be_bytes().to_vec();
    }
    payload
}

async fn read_websocket_control<R>(reader: &mut R) -> std::io::Result<WebSocketControl>
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).await?;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = u64::from(header[1] & 0x7f);
        if opcode >= 0x08 && (!masked || header[0] & 0xf0 != 0x80 || length > 125 || opcode > 0x0a)
        {
            return Ok(WebSocketControl::Close(1002u16.to_be_bytes().to_vec()));
        }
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
        match opcode {
            0x08 => return Ok(WebSocketControl::Close(close_reply(payload))),
            0x09 => return Ok(WebSocketControl::Ping(payload)),
            _ => continue,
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
        Outbound::Tuic(_) => "Tuic",
        Outbound::Ssh(_) => "Ssh",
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
        Config, ExternalControllerCors, FindProcessMode, GroupKind, HealthCheckConfig, Inbound,
        InboundProtocols, LogLevel, Outbound, ProxyGroup, ProxyProvider, ProxyProviderKind,
        RuleProvider, SnifferConfig,
    };
    use xudao_core::tracker::ConnectionInfo;
    use xudao_rules::{DomainMatcher, IpMatcher, Rule, RuleSetBehavior, RuleSetMatcher};

    #[test]
    fn tuic_and_ssh_type_names_match_mihomo() {
        let nodes = include_str!("../../../tests/compat/mihomo/tuic-v5/local.yaml");
        let tuic = xudao_config::parse_mihomo(&format!("mixed-port: 7890\n{nodes}"))
            .expect("TUIC fixture");
        assert_eq!(outbound_type(&tuic.config.outbounds["peer"]), "Tuic");

        let profile = include_str!("../../xudao-config/tests/fixtures/ssh/native.toml");
        match xudao_config::parse_native(profile) {
            Ok(ssh) => assert_eq!(outbound_type(&ssh.config.outbounds["ssh-peer"]), "Ssh"),
            Err(xudao_config::ConfigError::Unsupported(reason)) => {
                assert!(reason.contains("[ssh-feature]"));
            }
            Err(error) => panic!("SSH fixture: {error}"),
        }
    }

    pub(super) async fn request(address: SocketAddr, raw: &str) -> String {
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

    async fn cached_fake_ip(dns: SocketAddr) -> std::net::Ipv4Addr {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RData, RecordType};
        use tokio::net::UdpSocket;

        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("cached.test.").expect("name"),
            RecordType::A,
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("DNS client");
        client.connect(dns).await.expect("connect DNS");
        client
            .send(&query.to_vec().expect("encode query"))
            .await
            .expect("send DNS query");
        let mut bytes = [0; 512];
        let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut bytes))
            .await
            .expect("DNS timeout")
            .expect("receive answer");
        let reply = Message::from_vec(&bytes[..len]).expect("parse answer");
        match &reply.answers.first().expect("one fake answer").data {
            RData::A(address) => address.0,
            answer => panic!("expected A answer, got {answer:?}"),
        }
    }

    async fn flush_request(server: &ApiServer, method: &str, headers: &str) -> String {
        let raw = format!(
            "{method} /cache/fakeip/flush HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n"
        );
        request(server.address(), &raw).await
    }

    #[tokio::test]
    async fn fake_ip_flush_authorizes_before_clearing_the_reloaded_resolver() {
        let listen = "127.0.0.1:0".parse().expect("listen");
        let mut config = Config {
            external_controller_cors: Some(ExternalControllerCors {
                allow_origins: vec!["https://dashboard.example".to_string()],
                allow_private_network: false,
            }),
            ..Config::default()
        };
        config.inbounds.push(Inbound {
            name: "mixed".to_string(),
            listen,
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
        config.dns.enable = true;
        config.dns.listen = Some(listen);
        config.dns.mode = xudao_config::DnsMode::FakeIp;
        config.dns.fake_ip_range = Some("198.18.0.0/24".parse().expect("first range"));
        config.dns.use_hosts = false;
        config.dns.use_system_hosts = false;
        let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
        let mut running = Arc::clone(&engine).start().await.expect("DNS listener");
        let dns = running
            .addresses()
            .iter()
            .find(|(name, _)| name == "dns")
            .expect("DNS address")
            .1;
        let api = start(
            Arc::clone(&engine),
            ApiConfig {
                listen,
                secret: Some("test-secret".to_string()),
            },
        )
        .await
        .expect("API");
        let initial = cached_fake_ip(dns).await;
        config.dns.fake_ip_range = Some("198.19.0.0/24".parse().expect("second range"));
        running.reload(config.clone()).expect("reload range");
        let before = cached_fake_ip(dns).await;
        assert_ne!(initial, before);

        let bearer = "Authorization: Bearer test-secret\r\n";
        for (method, headers, expected) in [
            ("POST", "", "401"),
            ("POST", "Authorization: Bearer wrong\r\n", "401"),
            ("GET", bearer, "405"),
            (
                "OPTIONS",
                "Origin: https://dashboard.example\r\nAccess-Control-Request-Method: POST\r\n",
                "204",
            ),
        ] {
            let response = flush_request(&api, method, headers).await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{response}"
            );
            assert_eq!(cached_fake_ip(dns).await, before);
        }

        let local_api = start(
            engine,
            ApiConfig {
                listen,
                secret: None,
            },
        )
        .await
        .expect("secretless API");
        let response =
            flush_request(&local_api, "POST", "Origin: https://untrusted.example\r\n").await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(cached_fake_ip(dns).await, before);

        let response = flush_request(&api, "POST", bearer).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        assert!(response_body(&response).is_empty());
        assert_ne!(cached_fake_ip(dns).await, before);
        for headers in [
            "",
            "Origin: http://localhost\r\n",
            "Origin: https://dashboard.example\r\n",
        ] {
            let response = flush_request(&local_api, "POST", headers).await;
            assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        }

        config.dns.mode = xudao_config::DnsMode::RedirHost;
        running.reload(config).expect("disable fake-IP mode");
        let response = flush_request(&api, "POST", bearer).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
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
        #[cfg(target_os = "linux")]
        {
            assert!(
                response.contains("\"domainSource\":\"unknown\""),
                "{response}"
            );
            assert!(
                response.contains("\"domainStatus\":\"unknown\""),
                "{response}"
            );
        }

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
    async fn configs_reports_dashboard_fields() {
        let config = Config {
            log_level: LogLevel::Debug,
            allow_lan: true,
            bind_address: Some("0.0.0.0".to_string()),
            ipv6: true,
            unified_delay: Some(true),
            tcp_concurrent: Some(true),
            find_process_mode: Some(FindProcessMode::Always),
            interface_name: Some("eth0".to_string()),
            routing_mark: Some(100),
            sniffer: SnifferConfig {
                enable: true,
                ..SnifferConfig::default()
            },
            inbounds: vec![
                Inbound {
                    name: "mixed".to_string(),
                    listen: "127.0.0.1:7890".parse().expect("listen"),
                    protocols: InboundProtocols::MIXED,
                    transparent: false,
                    block_quic: false,
                },
                Inbound {
                    name: "http".to_string(),
                    listen: "127.0.0.1:8080".parse().expect("listen"),
                    protocols: InboundProtocols::HTTP,
                    transparent: false,
                    block_quic: false,
                },
                Inbound {
                    name: "socks".to_string(),
                    listen: "127.0.0.1:1080".parse().expect("listen"),
                    protocols: InboundProtocols::SOCKS,
                    transparent: false,
                    block_quic: false,
                },
                Inbound {
                    name: "tproxy".to_string(),
                    listen: "127.0.0.1:7893".parse().expect("listen"),
                    protocols: InboundProtocols::MIXED,
                    transparent: true,
                    block_quic: false,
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
            "GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let value: Value = serde_json::from_str(response_body(&response)).expect("config JSON");
        assert_eq!(value["mode"], "rule");
        assert_eq!(value["log-level"], "debug");
        assert_eq!(value["mixed-port"], 7890);
        assert_eq!(value["socks-port"], 1080);
        assert_eq!(value["http-port"], 8080);
        assert_eq!(value["port"], 8080);
        assert_eq!(value["allow-lan"], true);
        assert_eq!(value["bind-address"], "0.0.0.0");
        assert_eq!(value["ipv6"], true);
        assert_eq!(value["unified-delay"], true);
        assert_eq!(value["tcp-concurrent"], true);
        assert_eq!(value["find-process-mode"], "always");
        assert_eq!(value["interface-name"], "eth0");
        assert_eq!(value["routing-mark"], 100);
        assert_eq!(value["sniffing"], true);
    }

    #[test]
    fn group_order_skips_stale_and_duplicate_names_then_fills_gaps() {
        let mut config = Config::default();
        for name in ["c", "a", "b"] {
            config.groups.insert(
                name.into(),
                ProxyGroup::new(name, GroupKind::Select, vec!["DIRECT".into()]),
            );
        }
        assert_eq!(
            configured_group_names(&config).collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        config.group_order = ["missing", "c", GLOBAL, "c"].map(String::from).into();
        assert_eq!(
            configured_group_names(&config).collect::<Vec<_>>(),
            ["c", "a", "b"]
        );
    }

    #[test]
    fn proxy_view_pins_now_and_udp_to_one_selection() {
        let config = xudao_config::parse_mihomo(
            r#"
mixed-port: 7890
proxies:
  - {name: Silent, type: socks5, server: 127.0.0.1, port: 1, udp: false}
  - {name: Active, type: socks5, server: 127.0.0.1, port: 2, udp: true}
proxy-groups:
  - {name: manual, type: select, proxies: [Silent, Active]}
rules: ['MATCH,manual']
"#,
        )
        .expect("config")
        .config;
        let engine = Engine::new(config).expect("engine");
        let old = engine.proxy_view();
        let before = old.group_view("manual").expect("group");
        assert_eq!(before.0, "Silent");
        assert!(!before.3);

        engine.select_group("manual", "Active").unwrap();
        let before_again = old.group_view("manual").expect("old group");
        assert_eq!(before_again.0, "Silent");
        assert!(!before_again.3);

        let fresh = engine.proxy_view();
        let after = fresh.group_view("manual").expect("fresh group");
        assert_eq!(after.0, "Active");
        assert!(after.3);
    }

    #[test]
    fn proxy_view_honors_depth_global_exemption_and_disabled_kinds() {
        let chain = |count: usize| {
            let mut groups = String::new();
            for index in 0..count {
                let tail = if index + 1 == count {
                    "a".to_string()
                } else {
                    format!("g{}", index + 1)
                };
                groups.push_str(&format!(
                    "  - {{name: g{index}, type: select, proxies: [{tail}]}}\n"
                ));
            }
            xudao_config::parse_mihomo(&format!(
                "mixed-port: 7890\nproxies: [{{name: a, type: socks5, server: 127.0.0.1, port: 1, udp: true}}]\nproxy-groups:\n{groups}rules: ['MATCH,g0']\n"
            ))
            .expect("config")
            .config
        };
        let sixteen = Engine::new(chain(16)).unwrap().proxy_view();
        assert!(sixteen.group_view("g0").expect("group").3);
        let seventeen = Engine::new(chain(17)).unwrap().proxy_view();
        assert!(!seventeen.group_view("g0").expect("group").3);
        assert!(sixteen.group_view(GLOBAL).expect("global").3);

        let mut explicit = chain(16);
        explicit.groups.insert(
            "gLoBaL".to_string(),
            ProxyGroup::new("gLoBaL", GroupKind::Select, vec!["g0".to_string()]),
        );
        let explicit = Engine::new(explicit).unwrap().proxy_view();
        assert!(!explicit.group_view("gLoBaL").expect("mixed global").3);

        let mut explicit = chain(15);
        explicit.groups.insert(
            "gLoBaL".to_string(),
            ProxyGroup::new("gLoBaL", GroupKind::Select, vec!["g0".to_string()]),
        );
        let explicit = Engine::new(explicit).unwrap().proxy_view();
        assert!(explicit.group_view("gLoBaL").expect("mixed global").3);

        let mut config = Config::default();
        config.outbounds.insert("node".into(), Outbound::Direct);
        for (name, kind) in [
            ("off-select", GroupKind::Select),
            ("off-lb", GroupKind::LoadBalance),
            ("off-fallback", GroupKind::Fallback),
            ("off-urltest", GroupKind::UrlTest),
        ] {
            let mut group = ProxyGroup::new(name, kind, vec!["node".into()]);
            group.disable_udp = true;
            config.groups.insert(name.into(), group);
        }
        let view = Engine::new(config).unwrap().proxy_view();
        for name in ["off-select", "off-lb", "off-fallback", "off-urltest"] {
            assert!(!view.group_view(name).expect("kind").3, "{name}");
        }
    }

    #[tokio::test]
    async fn proxy_endpoint_reports_single_proxy_and_group() {
        let mut config = Config::default();
        config
            .outbounds
            .insert("node".to_string(), Outbound::Direct);
        config.isolated_udp_disabled.insert("node".to_string());
        let mut group = ProxyGroup::new("manual", GroupKind::Select, vec!["node".to_string()]);
        group.icon = Some("https://example.invalid/manual.png".to_string());
        group.hidden = true;
        config.groups.insert("manual".to_string(), group);
        let mut disabled = ProxyGroup::new("Disabled", GroupKind::Select, vec!["node".to_string()]);
        disabled.disable_udp = true;
        config.groups.insert("Disabled".to_string(), disabled);
        config.groups.insert(
            "Pool".to_string(),
            ProxyGroup::new("Pool", GroupKind::LoadBalance, vec!["node".to_string()]),
        );
        let mut pool_off =
            ProxyGroup::new("PoolOff", GroupKind::LoadBalance, vec!["node".to_string()]);
        pool_off.disable_udp = true;
        config.groups.insert("PoolOff".to_string(), pool_off);
        let engine = Arc::new(Engine::new(config).expect("engine"));
        engine.health().record("node", Some(37));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let all = request(
            server.address(),
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(all.starts_with("HTTP/1.1 200"), "{all}");
        let value: Value = serde_json::from_str(response_body(&all)).expect("proxies JSON");
        let proxy = &value["proxies"]["node"];
        assert_eq!(proxy["name"], "node");
        assert_eq!(proxy["type"], "Direct");
        assert_eq!(proxy["alive"], true);
        assert_eq!(proxy["delay"], 37);
        assert_eq!(proxy["history"].as_array().map(Vec::len), Some(1));
        let group = &value["proxies"]["manual"];
        assert_eq!(group["name"], "manual");
        assert_eq!(group["type"], "Selector");
        assert_eq!(group["now"], "node");
        assert_eq!(group["all"], json!(["node"]));
        assert_eq!(group["alive"], true);
        assert_eq!(group["delay"], 37);
        assert_eq!(group["history"].as_array().map(Vec::len), Some(1));
        assert_eq!(group["icon"], "https://example.invalid/manual.png");
        assert_eq!(group["hidden"], true);
        assert_eq!(group["udp"], false);
        assert_eq!(value["proxies"]["Disabled"]["udp"], false);
        assert_eq!(value["proxies"]["Pool"]["udp"], true);
        assert_eq!(value["proxies"]["PoolOff"]["udp"], false);

        let single = request(
            server.address(),
            "GET /proxies/node HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(single.starts_with("HTTP/1.1 200"), "{single}");
        let value: Value = serde_json::from_str(response_body(&single)).expect("proxy JSON");
        assert_eq!(value["name"], "node");
        assert_eq!(value["type"], "Direct");
        assert_eq!(value["delay"], 37);

        let group_single = request(
            server.address(),
            "GET /proxies/MANUAL HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(group_single.starts_with("HTTP/1.1 200"), "{group_single}");
        let value: Value = serde_json::from_str(response_body(&group_single)).expect("group JSON");
        assert_eq!(value["name"], "manual");
        assert_eq!(value["type"], "Selector");
        assert_eq!(value["hidden"], true);
        assert!(value["udp"].is_boolean());

        let groups = request(
            server.address(),
            "GET /group HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(groups.starts_with("HTTP/1.1 200"), "{groups}");
        let value: Value = serde_json::from_str(response_body(&groups)).expect("groups JSON");
        let listed = value["proxies"].as_array().expect("group list");
        let manual = listed
            .iter()
            .find(|group| group["name"] == "manual")
            .expect("hidden group stays listed");
        assert_eq!(manual["hidden"], true);
        let global = listed
            .iter()
            .find(|group| group["name"] == GLOBAL)
            .expect("implicit GLOBAL stays listed");
        assert_eq!(global["hidden"], false);

        let missing = request(
            server.address(),
            "GET /proxies/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }

    #[tokio::test]
    async fn select_proxy_still_works_with_get_route() {
        let mut config = Config::default();
        config
            .outbounds
            .insert("node".to_string(), Outbound::Direct);
        config.groups.insert(
            "manual".to_string(),
            ProxyGroup::new(
                "manual",
                GroupKind::Select,
                vec!["node".to_string(), "DIRECT".to_string()],
            ),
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

        let body = r#"{"name":"DIRECT"}"#;
        let response = request(
            server.address(),
            &format!(
                "PUT /proxies/manual HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");

        let group = request(
            server.address(),
            "GET /proxies/manual HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(group.starts_with("HTTP/1.1 200"), "{group}");
        let value: Value = serde_json::from_str(response_body(&group)).expect("group JSON");
        assert_eq!(value["now"], "DIRECT");
    }

    #[tokio::test]
    async fn group_delay_probes_every_member() {
        let health = health_server().await;
        let mut config = Config::default();
        config
            .outbounds
            .insert("fast".to_string(), Outbound::Direct);
        config.groups.insert(
            "manual".to_string(),
            ProxyGroup::new(
                "manual",
                GroupKind::Select,
                vec!["fast".to_string(), "DIRECT".to_string()],
            ),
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

        let url = format!("http://{health}/generate_204");
        let response = request(
            server.address(),
            &format!(
                "GET /group/manual/delay?url={url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let value: Value = serde_json::from_str(response_body(&response)).expect("delay JSON");
        assert!(value["fast"].as_u64().unwrap_or(0) >= 1, "{response}");
        assert!(value["DIRECT"].as_u64().unwrap_or(0) >= 1, "{response}");

        let missing = request(
            server.address(),
            "GET /group/missing/delay HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }

    fn provider_config(health: SocketAddr) -> Config {
        let mut config = Config::default();
        config
            .outbounds
            .insert("fast".to_string(), Outbound::Direct);
        config.proxy_providers.insert(
            "sub".to_string(),
            ProxyProvider {
                kind: ProxyProviderKind::File,
                url: None,
                path: PathBuf::from("sub.yaml"),
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: HealthCheckConfig {
                    enabled: true,
                    url: Some(format!("http://{health}/generate_204")),
                    ..HealthCheckConfig::default()
                },
                proxy: None,
                nodes: vec!["fast".to_string()],
            },
        );
        config
    }

    async fn probe_api(engine: &Arc<Engine>) -> ApiServer {
        start(
            Arc::clone(engine),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server")
    }

    #[tokio::test]
    async fn provider_healthcheck_probes_provider_nodes() {
        let config = provider_config(health_server().await);
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = probe_api(&engine).await;

        let response = request(
            server.address(),
            "GET /providers/proxies/sub/healthcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");

        let proxy = request(
            server.address(),
            "GET /proxies/fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(proxy.starts_with("HTTP/1.1 200"), "{proxy}");
        let value: Value = serde_json::from_str(response_body(&proxy)).expect("proxy JSON");
        assert!(value["delay"].as_u64().unwrap_or(0) >= 1, "{proxy}");
        assert_eq!(value["history"].as_array().map(Vec::len), Some(1));

        let missing = request(
            server.address(),
            "GET /providers/proxies/missing/healthcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }

    #[tokio::test]
    async fn provider_healthcheck_honors_status_and_timeout_without_recording_failures() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for (response, delay, timeout_ms, success) in [
            (TEAPOT_RESPONSE, 0, 0, true),
            (ok, 0, 0, false),
            (TEAPOT_RESPONSE, 300, 50, false),
        ] {
            let health = health_server_with_response(response, Duration::from_millis(delay)).await;
            let mut config = provider_config(health);
            let check = &mut config.proxy_providers.get_mut("sub").unwrap().health_check;
            check.expected_status = Some(418);
            check.timeout_ms = Some(timeout_ms);
            let engine = Arc::new(Engine::new(config).unwrap());
            engine.health().record("fast", None);
            let server = probe_api(&engine).await;
            let result =
                delay_request(server.address(), "/providers/proxies/sub/healthcheck", "").await;
            assert!(result.starts_with("HTTP/1.1 204"), "{result}");
            let entry = engine.health_entry("fast").unwrap();
            assert_eq!(entry.alive, success);
            assert_eq!(entry.history.len(), 1 + usize::from(success));
        }
    }

    fn add_probe_group(config: &mut Config, queued: &[&str]) {
        let mut members: Vec<_> = (0..MAX_CONCURRENT_HEALTH_PROBES)
            .map(|i| format!("n{i}"))
            .collect();
        for member in &members {
            config.outbounds.insert(member.clone(), Outbound::Direct);
        }
        members.extend(queued.iter().map(|name| name.to_string()));
        config.groups.insert(
            "manual".into(),
            ProxyGroup::new("manual", GroupKind::Select, members),
        );
    }

    async fn pending_probes(listener: &TcpListener) -> Vec<TcpStream> {
        let mut pending = Vec::new();
        for _ in 0..MAX_CONCURRENT_HEALTH_PROBES {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            pending.push(stream);
        }
        pending
    }

    #[tokio::test]
    async fn provider_healthcheck_shares_the_group_probe_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let health = listener.local_addr().unwrap();
        let mut config = provider_config(health);
        add_probe_group(&mut config, &[]);
        let engine = Arc::new(Engine::new(config).unwrap());
        let api = probe_api(&engine).await;
        let query = format!("url=http://{health}/group");
        let upstream = async {
            let mut pending = pending_probes(&listener).await;
            let check = delay_request(api.address(), "/providers/proxies/sub/healthcheck", "");
            let release = async {
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), listener.accept())
                        .await
                        .is_err()
                );
                pending[0].write_all(TEAPOT_RESPONSE).await.unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(
                    read_head(&mut stream)
                        .await
                        .starts_with(b"GET /generate_204 ")
                );
                stream.write_all(TEAPOT_RESPONSE).await.unwrap();
            };
            let (response, ()) = tokio::join!(check, release);
            assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        };
        let (response, result) = tokio::join!(
            delay_request(api.address(), "/group/manual/delay", &query),
            tokio::time::timeout(Duration::from_secs(2), upstream)
        );
        result.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn memory_endpoint_reports_resident_memory() {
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

        let response = request(
            server.address(),
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let value: Value = serde_json::from_str(response_body(&response)).expect("memory JSON");
        assert!(value["inuse"].as_u64().unwrap_or(0) >= 1, "{response}");
        assert_eq!(value["oslimit"], 0);
    }

    #[tokio::test]
    async fn cors_allows_configured_dashboard_origins_and_preflight() {
        let config = Config {
            external_controller_cors: Some(ExternalControllerCors {
                allow_origins: vec!["*".to_string()],
                allow_private_network: true,
            }),
            ..Config::default()
        };
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: Some("test-secret".to_string()),
            },
        )
        .await
        .expect("API server");

        let response = request(
            server.address(),
            "GET /version HTTP/1.1\r\nHost: localhost\r\nOrigin: https://dashboard.example\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let lower = response.to_ascii_lowercase();
        assert!(
            lower.contains("access-control-allow-origin: *"),
            "{response}"
        );

        let preflight = request(
            server.address(),
            "OPTIONS /configs HTTP/1.1\r\nHost: localhost\r\nOrigin: https://dashboard.example\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Private-Network: true\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(preflight.starts_with("HTTP/1.1 204"), "{preflight}");
        let lower = preflight.to_ascii_lowercase();
        assert!(
            lower.contains("access-control-allow-origin: *"),
            "{preflight}"
        );
        assert!(
            lower.contains("access-control-allow-methods: get, put, patch, delete, post"),
            "{preflight}"
        );
        assert!(
            lower.contains("access-control-allow-headers: authorization, content-type"),
            "{preflight}"
        );
        assert!(
            lower.contains("access-control-allow-private-network: true"),
            "{preflight}"
        );
    }

    #[tokio::test]
    async fn cors_reflects_allowed_origin_and_stays_off_by_default() {
        let config = Config {
            external_controller_cors: Some(ExternalControllerCors {
                allow_origins: vec!["https://ok.example".to_string()],
                allow_private_network: false,
            }),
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

        let allowed = request(
            server.address(),
            "GET /version HTTP/1.1\r\nHost: localhost\r\nOrigin: https://ok.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
        let lower = allowed.to_ascii_lowercase();
        assert!(
            lower.contains("access-control-allow-origin: https://ok.example"),
            "{allowed}"
        );
        assert!(lower.contains("vary: origin"), "{allowed}");

        let denied = request(
            server.address(),
            "GET /version HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 200"), "{denied}");
        assert!(
            !denied
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"),
            "{denied}"
        );

        let plain_engine = Arc::new(Engine::new(Config::default()).expect("engine"));
        let plain_server = start(
            plain_engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");
        let plain = request(
            plain_server.address(),
            "GET /version HTTP/1.1\r\nHost: localhost\r\nOrigin: https://ok.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(plain.starts_with("HTTP/1.1 200"), "{plain}");
        assert!(
            !plain
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"),
            "{plain}"
        );
    }

    #[tokio::test]
    async fn dashboard_endpoints_require_secret() {
        let mut config = Config::default();
        config.groups.insert(
            "group".to_string(),
            ProxyGroup::new("group", GroupKind::Select, vec!["DIRECT".to_string()]),
        );
        config.proxy_providers.insert(
            "sub".to_string(),
            ProxyProvider {
                kind: ProxyProviderKind::File,
                url: None,
                path: PathBuf::from("sub.yaml"),
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: HealthCheckConfig::default(),
                proxy: None,
                nodes: Vec::new(),
            },
        );
        config.rule_providers.insert(
            "ads".to_string(),
            RuleProvider {
                kind: ProxyProviderKind::File,
                behavior: "domain".to_string(),
                format: "yaml".to_string(),
                rule_count: 1,
            },
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = start(
            engine,
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: Some("test-secret".to_string()),
            },
        )
        .await
        .expect("API server");

        for path in [
            "/configs",
            "/proxies/DIRECT",
            "/group/group/delay",
            "/providers/proxies",
            "/providers/proxies/sub",
            "/providers/proxies/sub/healthcheck",
            "/providers/rules",
            "/providers/rules/ads",
            "/memory",
        ] {
            let response = request(
                server.address(),
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 401"), "{path}: {response}");
        }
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
                additional_suffix: None,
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
        config
            .outbounds
            .insert("inline-node".to_string(), Outbound::Direct);
        config.proxy_providers.insert(
            "inline_sub".to_string(),
            ProxyProvider {
                kind: ProxyProviderKind::Inline,
                url: None,
                path: PathBuf::new(),
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: HealthCheckConfig::default(),
                proxy: None,
                nodes: vec!["inline-node".to_string()],
            },
        );
        config.rule_providers.insert(
            "inline_ads".to_string(),
            RuleProvider {
                kind: ProxyProviderKind::Inline,
                behavior: "domain".to_string(),
                format: "mrs".to_string(),
                rule_count: 3,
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
        let inline = &value["providers"]["inline_sub"];
        assert_eq!(inline["type"], "Proxy");
        assert_eq!(inline["vehicleType"], "Inline");
        assert_eq!(inline["proxies"][0]["name"], "inline-node");
        assert!(inline.get("subscriptionInfo").is_none());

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
        let inline = &value["providers"]["inline_ads"];
        assert_eq!(inline["type"], "Rule");
        assert_eq!(inline["vehicleType"], "Inline");
        assert_eq!(inline["behavior"], "domain");
        assert_eq!(inline["ruleCount"], 3);

        let provider_detail = request(
            server.address(),
            "GET /providers/proxies/sub HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            provider_detail.starts_with("HTTP/1.1 200"),
            "{provider_detail}"
        );
        let value: Value =
            serde_json::from_str(response_body(&provider_detail)).expect("provider detail JSON");
        assert_eq!(value["name"], "sub");
        assert_eq!(value["type"], "Proxy");
        assert_eq!(value["vehicleType"], "File");
        assert_eq!(value["proxies"][0]["name"], "node");

        let missing_provider = request(
            server.address(),
            "GET /providers/proxies/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            missing_provider.starts_with("HTTP/1.1 404"),
            "{missing_provider}"
        );

        let rule_detail = request(
            server.address(),
            "GET /providers/rules/ads HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(rule_detail.starts_with("HTTP/1.1 200"), "{rule_detail}");
        let value: Value =
            serde_json::from_str(response_body(&rule_detail)).expect("rule detail JSON");
        assert_eq!(value["name"], "ads");
        assert_eq!(value["type"], "Rule");
        assert_eq!(value["behavior"], "domain");
        assert_eq!(value["ruleCount"], 2);

        let missing_rule = request(
            server.address(),
            "GET /providers/rules/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing_rule.starts_with("HTTP/1.1 404"), "{missing_rule}");

        for path in [
            "/providers/proxies/inline_sub",
            "/providers/rules/inline_ads",
        ] {
            let response = request(
                server.address(),
                &format!("PUT {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 204"), "{path}: {response}");
        }
    }

    #[tokio::test]
    async fn provider_puts_resolve_the_same_canonical_provider_as_get() {
        fn provider(kind: ProxyProviderKind, node: &str) -> ProxyProvider {
            ProxyProvider {
                kind,
                url: None,
                path: PathBuf::new(),
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: HealthCheckConfig::default(),
                proxy: None,
                nodes: vec![node.to_string()],
            }
        }

        let mut config = Config::default();
        for node in ["one-node", "local-inline", "file-node"] {
            config.outbounds.insert(node.to_string(), Outbound::Direct);
        }
        config.proxy_providers.insert(
            "One".into(),
            provider(ProxyProviderKind::Inline, "one-node"),
        );
        config.proxy_providers.insert(
            "Local".into(),
            provider(ProxyProviderKind::Inline, "local-inline"),
        );
        let mut file = provider(ProxyProviderKind::File, "file-node");
        file.path = PathBuf::from("local.yaml");
        config.proxy_providers.insert("local".into(), file);
        for (name, kind) in [
            ("Rules", ProxyProviderKind::Inline),
            ("rules", ProxyProviderKind::File),
        ] {
            config.rule_providers.insert(
                name.into(),
                RuleProvider {
                    kind,
                    behavior: "domain".into(),
                    format: "yaml".into(),
                    rule_count: 0,
                },
            );
        }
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

        for path in [
            "/providers/proxies/ONE",
            "/providers/proxies/LOCAL",
            "/providers/rules/RULES",
        ] {
            let get = request(
                server.address(),
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(get.starts_with("HTTP/1.1 200"), "{path}: {get}");
            let value: Value = serde_json::from_str(response_body(&get)).expect("provider JSON");
            assert_eq!(value["vehicleType"], "Inline");

            let put = request(
                server.address(),
                &format!("PUT {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(put.starts_with("HTTP/1.1 204"), "{path}: {put}");
        }

        let missing = request(
            server.address(),
            "PUT /providers/proxies/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            !missing.starts_with("HTTP/1.1 204"),
            "unknown provider must fail: {missing}"
        );
    }

    #[tokio::test]
    async fn proxy_list_and_detail_endpoints_share_scheduled_provider_health() {
        let health = health_server().await;
        let mut config = Config::default();
        config.inbounds.push(Inbound {
            name: "mixed".to_string(),
            listen: "127.0.0.1:0".parse().expect("listen"),
            protocols: InboundProtocols::MIXED,
            transparent: false,
            block_quic: false,
        });
        config
            .outbounds
            .insert("node".to_string(), Outbound::Direct);
        config
            .outbounds
            .insert("broken".to_string(), Outbound::Reject);
        config.proxy_providers.insert(
            "sub".to_string(),
            ProxyProvider {
                kind: ProxyProviderKind::File,
                url: None,
                path: PathBuf::from("sub.yaml"),
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: HealthCheckConfig {
                    enabled: true,
                    url: Some(format!("http://{health}/generate_204")),
                    lazy: Some(true),
                    ..HealthCheckConfig::default()
                },
                proxy: None,
                nodes: vec!["node".to_string(), "broken".to_string()],
            },
        );
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let proxy = Arc::clone(&engine).start().await.expect("proxy server");
        let api = start(
            Arc::clone(&engine),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");
        assert!(engine.health().snapshot().is_empty());

        let providers_request =
            "GET /providers/proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let response = request(api.address(), providers_request).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        tokio::time::timeout(Duration::from_secs(2), async {
            while engine.health().snapshot().len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("provider query activates checks");

        let providers = request(api.address(), providers_request).await;
        let providers: Value =
            serde_json::from_str(response_body(&providers)).expect("provider JSON");
        let proxies = request(
            api.address(),
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let proxies: Value = serde_json::from_str(response_body(&proxies)).expect("proxy JSON");
        let provider_detail = request(
            api.address(),
            "GET /providers/proxies/sub HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            provider_detail.starts_with("HTTP/1.1 200"),
            "{provider_detail}"
        );
        let provider_detail: Value =
            serde_json::from_str(response_body(&provider_detail)).expect("provider detail JSON");
        assert_eq!(&provider_detail, &providers["providers"]["sub"]);
        for (index, name, alive) in [(0, "node", true), (1, "broken", false)] {
            let node = &providers["providers"]["sub"]["proxies"][index];
            assert_eq!(node, &proxies["proxies"][name]);
            let proxy_detail = request(
                api.address(),
                &format!(
                    "GET /proxies/{name} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(proxy_detail.starts_with("HTTP/1.1 200"), "{proxy_detail}");
            let proxy_detail: Value =
                serde_json::from_str(response_body(&proxy_detail)).expect("proxy detail JSON");
            assert_eq!(node, &proxy_detail);
            assert_eq!(node["name"], name);
            assert_eq!(node["alive"], alive);
            let delay = node["delay"].as_u64().expect("numeric delay");
            assert_eq!(delay > 0, alive);
            let history = node["history"].as_array().expect("history array");
            assert_eq!(history.len(), 1);
            assert_eq!(history[0]["delay"], delay);
            assert!(
                history[0]["time"]
                    .as_str()
                    .is_some_and(|time| time.ends_with('Z'))
            );
        }
        proxy.shutdown();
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

    pub(super) fn response_body(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }

    const TEAPOT_RESPONSE: &[u8] =
        b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    async fn delay_request(address: SocketAddr, endpoint: &str, query: &str) -> String {
        request(
            address,
            &format!(
                "GET {endpoint}?{query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await
    }

    async fn health_server() -> SocketAddr {
        health_server_with_response(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Duration::ZERO,
        )
        .await
    }

    async fn health_server_with_response(response: &'static [u8], delay: Duration) -> SocketAddr {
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
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = stream.write_all(response).await;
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

    #[tokio::test]
    async fn proxy_delay_honors_expected_status_and_timeout() {
        let health = health_server_with_response(TEAPOT_RESPONSE, Duration::from_millis(150)).await;
        let server = start(
            Arc::new(Engine::new(Config::default()).expect("engine")),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");
        let endpoint = "/proxies/DIRECT/delay";
        for (options, status) in [
            ("timeout=1000&expected=418", 200),
            ("timeout=1000&expected=200%2F204%2C418-429", 200),
            ("timeout=60000&expected=%5B429-418%5D", 200),
            ("timeout=1000&expected=%2A", 200),
            ("timeout=1000&expected=", 200),
            ("timeout=1000&expected=419-429/200", 504),
            ("timeout=1000", 504),
            ("timeout=25&expected=418", 504),
        ] {
            let response = delay_request(
                server.address(),
                endpoint,
                &format!("url=http://{health}/status&{options}"),
            )
            .await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{options}: {response}"
            );
            if status == 200 {
                let value: Value =
                    serde_json::from_str(response_body(&response)).expect("delay JSON");
                assert!(
                    value["delay"].as_u64().is_some_and(|delay| delay > 0),
                    "{response}"
                );
            }
        }
    }

    #[tokio::test]
    async fn delay_endpoints_reject_invalid_queries() {
        let mut config = Config::default();
        config.groups.insert(
            "manual".to_string(),
            ProxyGroup::new("manual", GroupKind::Select, vec!["DIRECT".to_string()]),
        );
        let server = start(
            Arc::new(Engine::new(config).expect("engine")),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");
        let too_many_ranges = format!("expected={}418", "200/".repeat(MAX_EXPECTED_RANGES));
        let oversized_query = format!("ignored={}", "x".repeat(MAX_DELAY_QUERY_BYTES));
        for endpoint in ["/proxies/DIRECT/delay", "/group/manual/delay"] {
            for options in [
                "timeout=",
                "timeout=0",
                "timeout=-1",
                "timeout=60001",
                "timeout=18446744073709551616",
                "timeout=10ms",
                "timeout=100&timeout=200",
                "expected=99",
                "expected=600",
                "expected=65954",
                "expected=418-",
                "expected=418-429-500",
                "expected=418//429",
                "expected=2xx",
                "expected=*,418",
                "url=http://127.0.0.1:1/%0D%0A",
                &too_many_ranges,
                &oversized_query,
            ] {
                let query = if options.starts_with("url=") {
                    options.to_string()
                } else {
                    format!("url=http://127.0.0.1:1/&{options}")
                };
                let response = delay_request(server.address(), endpoint, &query).await;
                assert!(
                    response.starts_with("HTTP/1.1 400 "),
                    "{endpoint}: {response}"
                );
            }
        }
    }

    #[tokio::test]
    async fn queued_group_delay_keeps_its_routes_and_cannot_publish_after_reload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let health = listener.local_addr().unwrap();
        let mut config = Config::default();
        add_probe_group(&mut config, &["old", "new"]);
        config.outbounds.insert("old".into(), Outbound::Direct);
        config.outbounds.insert("new".into(), Outbound::Reject);
        let engine = Arc::new(Engine::new(config.clone()).unwrap());
        let mut core = Arc::clone(&engine).start_embedded().await.unwrap();
        let api = probe_api(&engine).await;
        let upstream = async {
            let pending = pending_probes(&listener).await;
            config.groups.remove("manual");
            config.outbounds.insert("old".into(), Outbound::Reject);
            config.outbounds.insert("new".into(), Outbound::Direct);
            core.reload(config).unwrap();
            for mut stream in pending {
                stream.write_all(TEAPOT_RESPONSE).await.unwrap();
            }
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            stream.write_all(TEAPOT_RESPONSE).await.unwrap();
        };
        let query = format!("url=http://{health}/group&expected=418");
        let (response, result) = tokio::join!(
            delay_request(api.address(), "/group/manual/delay", &query),
            tokio::time::timeout(Duration::from_secs(2), upstream)
        );
        result.unwrap();
        let delays: BTreeMap<String, u32> = serde_json::from_str(response_body(&response)).unwrap();
        assert!(delays["old"] > 0);
        assert_eq!(delays["new"], 0);
        assert!(engine.health().snapshot().is_empty());
    }

    #[tokio::test]
    async fn group_delay_shares_deadline_across_bounded_probes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("health bind");
        let health = listener.local_addr().expect("health address");
        let count = MAX_CONCURRENT_HEALTH_PROBES + 2;
        let members: Vec<_> = (0..count).map(|index| format!("node-{index}")).collect();
        let mut config = Config::default();
        for member in &members {
            config.outbounds.insert(member.clone(), Outbound::Direct);
        }
        config.groups.insert(
            "manual".to_string(),
            ProxyGroup::new("manual", GroupKind::Select, members.clone()),
        );
        let server = start(
            Arc::new(Engine::new(config).expect("engine")),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: None,
            },
        )
        .await
        .expect("API server");

        let upstream = async {
            let mut pending = Vec::new();
            for _ in 0..MAX_CONCURRENT_HEALTH_PROBES {
                let (mut stream, _) = listener.accept().await.expect("accept probe");
                let _ = read_head(&mut stream).await;
                pending.push(stream);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(25), listener.accept())
                    .await
                    .is_err()
            );
            pending[0]
                .write_all(TEAPOT_RESPONSE)
                .await
                .expect("complete one probe");
            let (mut stream, _) = listener.accept().await.expect("accept queued probe");
            let _ = read_head(&mut stream).await;
            pending.push(stream);
            assert!(
                tokio::time::timeout(Duration::from_millis(950), listener.accept())
                    .await
                    .is_err()
            );
        };
        let query = format!("url=http://{health}/status&timeout=750&expected=410-418");
        let (response, upstream) = tokio::join!(
            delay_request(server.address(), "/group/manual/delay", &query),
            tokio::time::timeout(Duration::from_secs(2), upstream),
        );
        upstream.expect("upstream fixture timeout");
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let delays: BTreeMap<String, u32> =
            serde_json::from_str(response_body(&response)).expect("delay JSON");
        assert_eq!(delays.len(), count);
        assert!(members.iter().all(|member| delays.contains_key(member)));
        assert_eq!(delays.values().filter(|&&delay| delay > 0).count(), 1);
    }

    pub(super) async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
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
