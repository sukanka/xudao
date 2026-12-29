use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde_json::json;
use xudao_core::ProviderSource;

use crate::{ApiState, authorize};

pub(super) async fn proxy(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    update(&state, &headers, ProviderSource::Proxy, &name).await
}

pub(super) async fn rule(
    State(state): State<Arc<ApiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    update(&state, &headers, ProviderSource::Rule, &name).await
}

async fn update(
    state: &ApiState,
    headers: &HeaderMap,
    source: ProviderSource,
    name: &str,
) -> Response {
    if let Err(status) = authorize(state, headers) {
        return status.into_response();
    }
    if let Err(status) = crate::authorize_browser_origin(state, headers) {
        return status.into_response();
    }
    match state.engine.refresh_provider(source, name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => {
            let code = error.code();
            let status = match code {
                "provider-not-found" => StatusCode::NOT_FOUND,
                "provider-candidate-invalid" | "provider-candidate-engine-invalid" => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                "provider-cache-conflict"
                | "provider-generation-conflict"
                | "provider-refresh-retired"
                | "provider-path-shared" => StatusCode::CONFLICT,
                "provider-refresh-unavailable" | "provider-refresh-busy" => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                "provider-route-unavailable" => StatusCode::BAD_GATEWAY,
                code if code.starts_with("fetch-") => StatusCode::BAD_GATEWAY,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            // Paths, URLs, headers and untrusted provider content stay off the wire.
            let message = match status {
                StatusCode::NOT_FOUND => "Unknown provider",
                StatusCode::UNPROCESSABLE_ENTITY => "Provider candidate failed validation",
                StatusCode::CONFLICT => {
                    "Provider update conflicts with the current generation or cache"
                }
                StatusCode::BAD_GATEWAY => "Provider download failed",
                StatusCode::SERVICE_UNAVAILABLE => "Provider updater is unavailable",
                _ => "Provider update failed",
            };
            (status, Json(json!({"code": code, "message": message}))).into_response()
        }
    }
}
