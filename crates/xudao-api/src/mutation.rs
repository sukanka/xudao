use std::future::Future;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Json;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::OwnedSemaphorePermit;
use xudao_core::Engine;

use crate::ApiState;

pub(super) const MAX_CONCURRENT_MUTATIONS: usize = 8;
const MAX_BODY_BYTES: usize = 8 * 1024;

pub(super) type Error = (StatusCode, Json<Value>);

pub(super) fn error(status: StatusCode, code: &'static str, message: &str) -> Error {
    (status, Json(json!({ "code": code, "message": message })))
}

pub(super) fn slot(state: &ApiState) -> Result<OwnedSemaphorePermit, Error> {
    Arc::clone(&state.mutation_slots)
        .try_acquire_owned()
        .map_err(|_| {
            error(
                StatusCode::TOO_MANY_REQUESTS,
                "E_API_MUTATION_BUSY",
                "Too many concurrent dashboard updates",
            )
        })
}

pub(super) async fn run(
    state: Arc<ApiState>,
    update: impl FnOnce(&Engine) -> Result<(), Error> + Send + 'static,
) -> Result<(), Error> {
    let permit = slot(&state)?;
    // Dashboard writes take the generation lock. Keep queued and running work counted
    // even if the HTTP request is cancelled before the worker finishes.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        update(&state.engine)
    })
    .await
    .map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_API_MUTATION_FAILED",
            "Could not complete the dashboard update",
        )
    })?
}

/// Run an asynchronous mutation in a detached task so its mutation slot is
/// held until the operation exits, even when the HTTP future is cancelled.
pub(super) async fn run_async<T, F>(state: &ApiState, operation: F) -> Result<T, Error>
where
    T: Send + 'static,
    F: Future<Output = Result<T, Error>> + Send + 'static,
{
    let permit = slot(state)?;
    tokio::spawn(async move {
        let _permit = permit;
        operation.await
    })
    .await
    .map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_API_MUTATION_FAILED",
            "Could not complete the dashboard update",
        )
    })?
}

pub(super) fn authorize(state: &ApiState, headers: &HeaderMap) -> Result<(), Error> {
    crate::authorize(state, headers)
        .map_err(|status| error(status, "E_API_UNAUTHORIZED", "Unauthorized"))?;
    crate::authorize_browser_origin(state, headers)
        .map_err(|status| error(status, "E_API_FORBIDDEN", "Origin is not allowed"))
}

fn unsupported_media_type() -> Error {
    error(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "E_API_CONTENT_TYPE",
        "Expected application/json or text/plain",
    )
}

pub(super) async fn json<T: DeserializeOwned>(mut request: Request) -> Result<T, Error> {
    let mut types = request.headers().get_all(CONTENT_TYPE).iter();
    let content_type = types.next();
    if types.next().is_some() {
        return Err(unsupported_media_type());
    }
    // Fetch labels string bodies as text/plain. Keep Axum's JSON and +json checks otherwise.
    if content_type.is_none_or(|value| {
        value
            .to_str()
            .ok()
            .and_then(|s| s.split(';').next())
            .is_some_and(|ty| ty.trim().eq_ignore_ascii_case("text/plain"))
    }) {
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    DefaultBodyLimit::max(MAX_BODY_BYTES).apply(&mut request);

    // A bare Serde struct also accepts positional arrays. Require a JSON object.
    #[derive(Deserialize)]
    struct Object<T> {
        #[serde(flatten)]
        fields: T,
    }
    let Json(object) = Json::<Object<T>>::from_request(request, &())
        .await
        .map_err(|rejection| match rejection.status() {
            StatusCode::UNSUPPORTED_MEDIA_TYPE => unsupported_media_type(),
            StatusCode::PAYLOAD_TOO_LARGE => error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "E_API_BODY_TOO_LARGE",
                "Request body exceeds 8 KiB",
            ),
            _ => error(
                StatusCode::BAD_REQUEST,
                "E_API_INVALID_JSON",
                "Expected a valid JSON request object",
            ),
        })?;
    Ok(object.fields)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use tokio::sync::oneshot;
    use tokio::time::{Duration, timeout};
    use xudao_config::{
        ApiConfig, Config, ExternalControllerCors, GroupKind, Mode, Outbound, ProxyGroup,
    };
    use xudao_core::Engine;
    use xudao_rules::Rule;

    use super::MAX_BODY_BYTES;
    use crate::tests::{request, response_body};
    use crate::{ApiServer, start};

    const ORIGIN: &str = "https://yacd.askk.cc";
    const AUTH: &str = "Authorization: Bearer test-secret\r\n";
    const PLAIN: &str = "Content-Type: text/plain;charset=UTF-8\r\n";
    const JSON: &str = "Content-Type: application/json\r\n";
    const GROUP: &str = "/proxies/%F0%9F%8C%90%20EU%2FWest";
    const AUTO: &str = "/proxies/auto";
    const NODE: &str = "Zürich 🇨🇭";

    fn config() -> Config {
        let mut config = Config {
            external_controller_cors: Some(ExternalControllerCors {
                allow_origins: vec![ORIGIN.to_string()],
                allow_private_network: true,
            }),
            ..Config::default()
        };
        config.outbounds.insert(NODE.to_string(), Outbound::Direct);
        for (group, kind) in [
            ("🌐 EU/West", GroupKind::Select),
            ("auto", GroupKind::UrlTest),
            ("backup", GroupKind::Fallback),
            ("balance", GroupKind::LoadBalance),
        ] {
            config.groups.insert(
                group.to_string(),
                ProxyGroup::new(group, kind, vec!["DIRECT".into(), NODE.into()]),
            );
        }
        config
    }

    async fn dashboard(config: Config, secret: Option<&str>) -> ApiServer {
        start(
            Arc::new(Engine::new(config).expect("engine")),
            ApiConfig {
                listen: "127.0.0.1:0".parse().expect("listen"),
                secret: secret.map(str::to_string),
            },
        )
        .await
        .expect("API server")
    }

    async fn send(
        server: &ApiServer,
        method: &str,
        path: &str,
        headers: &str,
        body: &str,
    ) -> String {
        let address = server.address();
        let response = request(
            address,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {ORIGIN}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(
            response
                .to_ascii_lowercase()
                .contains(&format!("access-control-allow-origin: {ORIGIN}")),
            "{response}"
        );
        response
    }

    async fn get(server: &ApiServer, path: &str) -> Value {
        let response = send(server, "GET", path, AUTH, "").await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        serde_json::from_str(response_body(&response)).expect("dashboard JSON")
    }

    fn assert_error(response: &str, status: u16, code: &str) -> Value {
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{response}"
        );
        assert!(!response.contains("test-secret"), "{response}");
        let value: Value = serde_json::from_str(response_body(response)).expect("error JSON");
        assert_eq!(value["code"], code);
        assert!(
            value["message"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        value
    }

    #[tokio::test]
    async fn cancelled_request_keeps_the_last_shared_slot_until_its_worker_exits() {
        let server = dashboard(config(), Some("test-secret")).await;
        let slots = &server.state.mutation_slots;
        let _reserved = slots.try_acquire_many(7).expect("reserve seven slots");
        let (started, running) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let caller = tokio::spawn(super::run(Arc::clone(&server.state), move |_| {
            started.send(()).expect("signal worker start");
            let _ = wait.blocking_recv();
            Ok(())
        }));
        running.await.expect("eighth worker admitted");
        caller.abort();
        assert!(caller.await.expect_err("cancelled caller").is_cancelled());

        let headers = format!("{AUTH}{PLAIN}");
        let patch = r#"{"mode":"direct"}"#;
        for (method, path, body) in [
            ("PUT", GROUP, r#"{"name":"Zürich 🇨🇭"}"#),
            ("DELETE", AUTO, ""),
            ("PATCH", "/configs", patch),
        ] {
            let response = send(&server, method, path, &headers, body).await;
            let busy = assert_error(&response, 429, "E_API_MUTATION_BUSY");
            assert_eq!(busy["message"], "Too many concurrent dashboard updates");
        }
        let unauthorized = send(&server, "PATCH", "/configs", PLAIN, patch).await;
        assert_error(&unauthorized, 401, "E_API_UNAUTHORIZED");
        let malformed = send(&server, "PUT", GROUP, &headers, "{").await;
        assert_error(&malformed, 400, "E_API_INVALID_JSON");
        assert_eq!(get(&server, GROUP).await["now"], "DIRECT");
        assert_eq!(get(&server, "/configs").await["mode"], "rule");

        let other = dashboard(config(), Some("test-secret")).await;
        let response = send(&other, "PATCH", "/configs", &headers, patch).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");

        release.send(()).expect("release worker");
        let permit = timeout(Duration::from_secs(2), slots.acquire())
            .await
            .expect("worker returned its slot")
            .expect("open semaphore");
        drop(permit);
        let response = send(&server, "PATCH", "/configs", &headers, patch).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        assert_eq!(get(&server, "/configs").await["mode"], "direct");
    }

    #[tokio::test]
    async fn dashboard_switches_nodes_and_modes_after_preflight() {
        let server = dashboard(config(), Some("test-secret")).await;
        for (method, path) in [("PUT", GROUP), ("DELETE", AUTO), ("PATCH", "/configs")] {
            let headers = format!(
                "Access-Control-Request-Method: {method}\r\nAccess-Control-Request-Headers: authorization,content-type\r\nAccess-Control-Request-Private-Network: true\r\n"
            );
            let response = send(&server, "OPTIONS", path, &headers, "").await;
            assert!(response.starts_with("HTTP/1.1 204"), "{response}");
            let lower = response.to_ascii_lowercase();
            assert!(lower.contains("access-control-allow-headers: authorization, content-type"));
            assert!(lower.contains("access-control-allow-methods: get, put, patch, delete"));
            assert!(lower.contains("access-control-allow-private-network: true"));
        }
        assert_eq!(get(&server, GROUP).await["now"], "DIRECT");
        assert_eq!(get(&server, "/configs").await["mode"], "rule");

        let vendor = "Content-Type: application/vnd.example+json; charset=UTF-8\r\n";
        for (put_type, member, patch_type, mode) in [
            (PLAIN, NODE, JSON, "global"),
            (JSON, "DIRECT", PLAIN, "direct"),
            (vendor, NODE, vendor, "rule"),
            ("", "DIRECT", "", "global"),
        ] {
            let body = json!({"name": member}).to_string();
            let put = send(&server, "PUT", GROUP, &format!("{AUTH}{put_type}"), &body).await;
            assert!(put.starts_with("HTTP/1.1 200"), "{put}");
            assert_eq!(response_body(&put), "{}");
            assert_eq!(get(&server, GROUP).await["now"], member);

            let body = json!({"mode": mode}).to_string();
            let patch = send(
                &server,
                "PATCH",
                "/configs",
                &format!("{AUTH}{patch_type}"),
                &body,
            )
            .await;
            assert!(patch.starts_with("HTTP/1.1 204"), "{patch}");
            assert_eq!(response_body(&patch), "");
            assert_eq!(get(&server, "/configs").await["mode"], mode);
        }
    }

    #[tokio::test]
    async fn automatic_groups_require_authorization_to_clear_a_fixed_member() {
        let server = dashboard(config(), Some("test-secret")).await;
        let body = json!({"name": NODE}).to_string();
        for (path, clear_path) in [(AUTO, AUTO), ("/proxies/backup", "/proxies/backup/")] {
            assert_eq!(get(&server, path).await["fixed"], "");
            let put = send(&server, "PUT", path, AUTH, &body).await;
            assert!(put.starts_with("HTTP/1.1 200"), "{put}");
            assert_eq!(response_body(&put), "{}");

            let denied = send(&server, "DELETE", clear_path, "", "").await;
            assert_error(&denied, 401, "E_API_UNAUTHORIZED");
            let group = get(&server, path).await;
            assert_eq!(group["fixed"], NODE);
            assert_eq!(group["now"], NODE);

            let cleared = send(&server, "DELETE", clear_path, AUTH, "").await;
            assert!(cleared.starts_with("HTTP/1.1 204"), "{cleared}");
            assert_eq!(response_body(&cleared), "");
            let group = get(&server, path).await;
            assert_eq!(group["fixed"], "");
            assert_eq!(group["now"], "DIRECT");
        }
    }

    #[tokio::test]
    async fn mutations_check_bearer_and_browser_origin_before_reading_the_body() {
        for (secret, origin, status, code) in [
            (Some("test-secret"), ORIGIN, 401, "E_API_UNAUTHORIZED"),
            (None, "https://other.example", 403, "E_API_FORBIDDEN"),
        ] {
            let server = dashboard(config(), secret).await;
            for (method, path) in [("PUT", GROUP), ("DELETE", AUTO), ("PATCH", "/configs")] {
                let headers = format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\n{JSON}Expect: 100-continue\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
                );
                let response = request(server.address(), &headers).await;
                assert_error(&response, status, code);
            }
            assert_eq!(get(&server, GROUP).await["now"], "DIRECT");
            assert_eq!(get(&server, "/configs").await["mode"], "rule");
        }
    }

    #[tokio::test]
    async fn mutations_require_bounded_json_objects() {
        let server = dashboard(config(), Some("test-secret")).await;
        for (method, path, field, target) in [
            ("PUT", GROUP, "name", NODE),
            ("PATCH", "/configs", "mode", "direct"),
        ] {
            let body = json!({(field): target}).to_string();
            let response = send(&server, method, path, PLAIN, &body).await;
            assert_error(&response, 401, "E_API_UNAUTHORIZED");
            let response = send(
                &server,
                method,
                path,
                "Authorization: Bearer wrong\r\nContent-Type: text/html\r\n",
                "{",
            )
            .await;
            assert_error(&response, 401, "E_API_UNAUTHORIZED");

            for content_type in [
                "Content-Type: application/x-www-form-urlencoded\r\n",
                &format!("{PLAIN}{JSON}"),
            ] {
                let response = send(
                    &server,
                    method,
                    path,
                    &format!("{AUTH}{content_type}"),
                    &body,
                )
                .await;
                assert_error(&response, 415, "E_API_CONTENT_TYPE");
            }
            for invalid in [
                "",
                "{",
                &json!([target]).to_string(),
                &format!("{body} test-secret"),
                &format!(r#"{{"{field}":"test-secret","{field}":"{target}"}}"#),
                &json!({(field): {"test-secret": true}}).to_string(),
            ] {
                let response =
                    send(&server, method, path, &format!("{AUTH}{PLAIN}"), invalid).await;
                assert_error(&response, 400, "E_API_INVALID_JSON");
            }
            let padding = " ".repeat(MAX_BODY_BYTES + 1 - body.len());
            let response = send(&server, method, path, AUTH, &format!("{body}{padding}")).await;
            assert_error(&response, 413, "E_API_BODY_TOO_LARGE");
            let chunked = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\n{AUTH}{PLAIN}\
                 Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                 {:x}\r\n{body}\r\n{:x}\r\n{padding}\r\n0\r\n\r\n",
                body.len(),
                padding.len()
            );
            let response = request(server.address(), &chunked).await;
            assert_error(&response, 413, "E_API_BODY_TOO_LARGE");
        }
        assert_eq!(get(&server, GROUP).await["now"], "DIRECT");
        assert_eq!(get(&server, "/configs").await["mode"], "rule");
    }

    #[tokio::test]
    async fn invalid_selections_and_modes_are_redacted_and_leave_state_unchanged() {
        let server = dashboard(config(), Some("test-secret")).await;
        let headers = format!("{AUTH}{JSON}");
        for (path, member) in [
            ("/proxies/test-secret", "DIRECT"),
            ("/proxies/%FF", "DIRECT"),
            ("/proxies/DIRECT", "DIRECT"),
            ("/proxies/balance", "DIRECT"),
            (AUTO, "test-secret"),
            (GROUP, "test-secret"),
        ] {
            let body = json!({"name": member}).to_string();
            let response = send(&server, "PUT", path, &headers, &body).await;
            assert_error(&response, 400, "E_API_INVALID_SELECTION");
        }
        for path in [
            GROUP,
            "/proxies/balance",
            "/proxies/DIRECT",
            "/proxies/test-secret",
            "/proxies/%FF",
        ] {
            let response = send(&server, "DELETE", path, AUTH, "").await;
            assert_error(&response, 400, "E_API_INVALID_SELECTION");
        }
        for body in [r#"{"mode":"test-secret"}"#, "{}", r#"{"mode":null}"#] {
            let response = send(&server, "PATCH", "/configs", &headers, body).await;
            assert_error(&response, 400, "E_API_INVALID_MODE");
        }
        assert_eq!(get(&server, GROUP).await["now"], "DIRECT");
        assert_eq!(get(&server, "/configs").await["mode"], "rule");
    }

    #[tokio::test]
    async fn required_ebpf_returns_the_engine_refusal_without_changing_mode() {
        let mut config = config();
        config.ebpf.enable = true;
        config.ebpf.require = true;
        config.ebpf.interfaces.push("lan0".into());
        config.rules.push(Rule::Match {
            target: "DIRECT".into(),
        });
        let engine = Engine::new(config.clone()).expect("engine");
        let reason = engine.set_mode(Mode::Global).expect_err("required eBPF");
        let server = dashboard(config, Some("test-secret")).await;
        let response = send(
            &server,
            "PATCH",
            "/configs",
            &format!("{AUTH}{JSON}"),
            r#"{"mode":"global"}"#,
        )
        .await;
        let error = assert_error(&response, 409, "E_API_MODE_CONFLICT");
        assert_eq!(error["message"], reason);
        assert_eq!(get(&server, "/configs").await["mode"], "rule");
    }
}
