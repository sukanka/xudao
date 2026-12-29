use std::cell::Cell;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use xudao_config::{ConfigError, GeoDatabase, GeoFetcher, MAX_GEO_FILE_BYTES};
use xudao_proxy::http_download::get_geo_via;

use crate::engine::{EngineState, RunningGeneration};
use crate::{CoreError, Engine};

const POLL: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(300);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

pub(crate) struct GeoRefreshTask {
    cancelled: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl GeoRefreshTask {
    pub(crate) fn spawn(engine: Weak<Engine>, generation: Weak<Mutex<RunningGeneration>>) -> Self {
        let (cancelled, stop) = watch::channel(false);
        let task = tokio::spawn(run(engine, generation, stop));
        Self { cancelled, task }
    }
}

impl Drop for GeoRefreshTask {
    fn drop(&mut self) {
        // Aborting the scheduler alone cannot interrupt a blocking worker's download.
        self.cancelled.send_replace(true);
        self.task.abort();
    }
}

struct Retry {
    db: GeoDatabase,
    due: Instant,
    backoff: Duration,
}

impl Retry {
    fn reschedule(&mut self) -> Duration {
        let delay = self.backoff;
        self.due = Instant::now() + delay;
        self.backoff = (delay * 2).min(MAX_BACKOFF);
        delay
    }
}

async fn run(
    engine: Weak<Engine>,
    generation: Weak<Mutex<RunningGeneration>>,
    stop: watch::Receiver<bool>,
) {
    let mut poll = Instant::now();
    let mut retries = GeoDatabase::ALL.map(|db| Retry {
        db,
        due: poll,
        backoff: INITIAL_BACKOFF,
    });
    // All updates stage the same bundle. Run the earliest deadline first and
    // take a fresh snapshot after every publication, including provider updates.
    loop {
        let Some(state) = engine.upgrade().map(|engine| engine.current()) else {
            return;
        };
        let periodic = state.config.geo_refresh_enabled().then_some(poll);
        let retry = retries
            .iter_mut()
            .filter(|retry| state.config.geo_pending(retry.db))
            .min_by_key(|retry| retry.due)
            .filter(|retry| periodic.is_none_or(|due| retry.due <= due));
        let Some(deadline) = retry.as_ref().map(|retry| retry.due).or(periodic) else {
            return;
        };
        if deadline > Instant::now() {
            drop(state);
            sleep_until(deadline).await;
            continue;
        }

        let db = retry.as_ref().map(|retry| retry.db);
        let generation = generation.clone();
        let stop = stop.clone();
        let result = tokio::task::spawn_blocking(move || refresh(state, db, generation, stop))
            .await
            .unwrap_or_else(|error| Err(("geo-worker-failed", CoreError::ConfigWorker(error))));
        if let Some(retry) = retry {
            match result {
                Ok(true) => tracing::info!(
                    code = "geo-retry-succeeded",
                    database = retry.db.key(),
                    "managed geo database activated"
                ),
                // A provider update can win publication or remove the last dependent rule.
                Ok(false) => {
                    retry.reschedule();
                }
                Err((reason, _)) => {
                    let delay = retry.reschedule();
                    tracing::warn!(
                        code = "geo-retry-failed",
                        database = retry.db.key(),
                        reason,
                        retry_secs = delay.as_secs(),
                        "managed geo retry failed"
                    );
                }
            }
            continue;
        }
        let delay = match result {
            Ok(changed) => {
                if changed {
                    tracing::info!("managed geo databases refreshed");
                }
                POLL
            }
            Err((_, error)) => {
                tracing::warn!(code = "geo-refresh-failed", %error, "scheduled geo refresh failed");
                RETRY
            }
        };
        poll = Instant::now() + delay;
    }
}

fn refresh(
    state: Arc<EngineState>,
    db: Option<GeoDatabase>,
    generation: Weak<Mutex<RunningGeneration>>,
    stop: watch::Receiver<bool>,
) -> Result<bool, (&'static str, CoreError)> {
    if *stop.borrow() {
        return Ok(false);
    }
    // Keep only public error codes for retries. Validation errors can contain
    // operator input, and the synchronous config callback requires ConfigError.
    let reason = Cell::new("geo-stage-failed");
    let fetch: &GeoFetcher<'_> = &|url, _| {
        let mut stop = stop.clone();
        tokio::runtime::Handle::current()
            .block_on(async {
                let host = url.host_str().ok_or("geo-url")?;
                let port = url.port_or_known_default().ok_or("geo-url")?;
                let (outbound, dialer) = state.geo_route(host, port)?;
                tokio::select! {
                    biased;
                    _ = stop.changed() => Err("geo-retry-cancelled"),
                    result = get_geo_via(outbound, &dialer, url, MAX_GEO_FILE_BYTES) => {
                        result.map_err(|error| error.code())
                    }
                }
            })
            .map_err(|code| {
                reason.set(code);
                if db.is_some() {
                    ConfigError::Invalid(format!("managed geo download failed [{code}]"))
                } else {
                    ConfigError::Invalid(format!(
                        "could not download a managed geo database [geo-download:{code}]"
                    ))
                }
            })
    };
    let Some((prepared, candidate)) = state
        .stage_geo_refresh(db, fetch)
        .map_err(|error| (reason.get(), error))?
    else {
        return Ok(false);
    };
    let Some(generation) = generation.upgrade() else {
        return Ok(false);
    };
    let mut live = generation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Shutdown and reload retire the task under this lock.
    if *stop.borrow() {
        return Ok(false);
    }
    live.install_geo(&state, prepared, &candidate)
        .map_err(|error| ("geo-install-failed", error))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use xudao_config::{Config, Mode, REJECT};
    use xudao_proxy::Outbound;
    use xudao_rules::Rule;

    use super::*;

    #[test]
    fn geo_route_uses_live_mode_selectors_and_only_origin_metadata() {
        let loaded = xudao_config::parse_mihomo(
            r#"
mixed-port: 7890
proxies:
  - {name: mirror, type: http, server: 192.0.2.1, port: 3128}
proxy-groups:
  - {name: fetch, type: select, proxies: [mirror, REJECT]}
rules:
  - SRC-IP-CIDR,0.0.0.0/0,REJECT
  - AND,((DOMAIN,mirror.test),(NETWORK,tcp),(DST-PORT,443)),fetch
  - IP-CIDR,192.0.2.0/24,fetch
  - IP-CIDR6,2001:db8::/32,fetch
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let engine = Engine::new(loaded.config).unwrap();
        let state = engine.current();
        let route = |host, port| state.geo_route(host, port).map(|(outbound, _)| outbound);
        for host in ["mirror.test", "192.0.2.5", "[2001:db8::5]"] {
            assert!(matches!(route(host, 443), Ok(Outbound::Http { .. })));
        }
        assert_eq!(route("mirror.test", 80).err(), Some("geo-route-rejected"));
        engine.select_group("fetch", REJECT).unwrap();
        assert_eq!(route("mirror.test", 443).err(), Some("geo-route-rejected"));
        engine.set_mode(Mode::Global).unwrap();
        engine.select_group("GLOBAL", "mirror").unwrap();
        assert!(matches!(route("other.test", 80), Ok(Outbound::Http { .. })));
        engine.select_group("GLOBAL", REJECT).unwrap();
        assert_eq!(route("other.test", 80).err(), Some("geo-route-rejected"));
        engine.set_mode(Mode::Direct).unwrap();
        assert!(matches!(route("other.test", 80), Ok(Outbound::Direct)));
    }

    #[tokio::test]
    async fn strict_direct_retry_keeps_the_engine_resolver() {
        let loaded = xudao_config::parse_mihomo(
            r#"
mixed-port: 7890
dns: {strict: true, use-system-hosts: false, nameserver: ['127.0.0.1']}
hosts: {mirror.invalid: 192.0.2.8}
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let engine = Engine::new(loaded.config).unwrap();
        let state = engine.current();
        let (outbound, dialer) = state.geo_route("mirror.invalid", 443).unwrap();
        assert!(matches!(outbound, Outbound::Direct));
        assert_eq!(
            dialer
                .resolve_direct_addresses("mirror.invalid", 443)
                .await
                .unwrap(),
            ["192.0.2.8:443".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert!(
            dialer
                .resolve_direct_addresses("localhost", 443)
                .await
                .is_err()
        );
    }

    #[test]
    fn geo_route_does_not_bypass_missing_rules_or_outbounds() {
        let engine = Engine::new(Config {
            rules: vec![Rule::parse_mihomo("DOMAIN,mirror.test,missing").unwrap()],
            ..Config::default()
        })
        .unwrap();
        let state = engine.current();
        assert!(matches!(
            state.geo_route("other.test", 443),
            Err("geo-route-unmatched")
        ));
        assert!(matches!(
            state.geo_route("mirror.test", 443),
            Err("geo-route-unavailable")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_backoff_is_capped_from_completion() {
        let mut retry = Retry {
            db: GeoDatabase::Ip,
            due: Instant::now(),
            backoff: INITIAL_BACKOFF,
        };
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            tokio::time::advance(Duration::from_secs(45)).await;
            assert_eq!(retry.reschedule(), Duration::from_secs(seconds));
            assert_eq!(retry.due - Instant::now(), Duration::from_secs(seconds));
        }
    }

    async fn accept(origin: &TcpListener, path: &str) -> TcpStream {
        let mut stream = BufReader::new(origin.accept().await.unwrap().0);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(stream.read_line(&mut head).await.unwrap() > 0);
        }
        assert!(head.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        stream.into_inner()
    }

    #[tokio::test]
    async fn invalid_geoip_does_not_block_geosite_and_shutdown_closes_the_retry() {
        let data = tempfile::tempdir().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let path = data.path().join("profile.yaml");
        std::fs::write(
            &path,
            format!(
                r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geo-auto-update: false
geox-url:
  geoip: http://{addr}/ip
  geosite: http://{addr}/site
rules: ['GEOIP,TEST,REJECT', 'GEOSITE,GEOSITE-TEST,REJECT', 'MATCH,DIRECT']
"#
            ),
        )
        .unwrap();
        let mut config = xudao_config::prepare_daemon_config(&path, data.path(), None, &|_, _| {
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        })
        .unwrap()
        .publish()
        .unwrap()
        .config;
        config.inbounds[0].listen.set_port(0);
        let engine = Arc::new(Engine::new(config).unwrap());
        let server = Arc::clone(&engine).start().await.unwrap();
        let site = include_bytes!("../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");
        tokio::time::timeout(Duration::from_secs(5), async {
            for (path, body) in [("/ip", b"\x0a\x80".as_slice()), ("/site", site.as_slice())] {
                let mut stream = accept(&origin, path).await;
                if path == "/site" {
                    engine.set_mode(Mode::Direct).unwrap();
                    engine.select_group("GLOBAL", REJECT).unwrap();
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                stream.write_all(body).await.unwrap();
            }
            let mut retry = accept(&origin, "/ip").await;
            assert!(!engine.config().geo_pending(GeoDatabase::Site));
            assert!(engine.config().geo_pending(GeoDatabase::Ip));
            assert!(matches!(engine.rules()[0], Rule::GeoSiteSet { .. }));
            assert_eq!(engine.mode(), Mode::Direct);
            assert_eq!(engine.group_now("GLOBAL").as_deref(), Some(REJECT));
            server.shutdown();
            assert_eq!(retry.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("pending download must close without an origin response");
    }
}
