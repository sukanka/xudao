use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{StatusCode, Uri, header::UPGRADE};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::time::{MissedTickBehavior, interval, timeout};
use xudao_common::{LogEvent, log_bus};
use xudao_core::Engine;
use xudao_core::tracker::{ConnectionRecord, format_rfc3339};

use super::{
    ApiState, accept_websocket, authorize, authorize_browser_origin, authorize_websocket,
    header_contains, read_websocket, websocket_query, write_text_frame,
};

const MAX_STREAMS: usize = 8;
const MIN_INTERVAL_MS: u64 = 250;
const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);
const MAX_INTERVAL_MS: u64 = 60_000;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "android"))]
const RSS_MAX_AGE: Duration = Duration::from_millis(500);

pub(super) struct Streams {
    snapshots: Subscribers,
    traffic: Subscribers,
    logs: Subscribers,
    rss: RssSampler,
}

impl Streams {
    pub(super) fn new(controller_closed: watch::Receiver<()>) -> Self {
        Self {
            snapshots: Subscribers::new(controller_closed.clone()),
            traffic: Subscribers::new(controller_closed.clone()),
            logs: Subscribers::new(controller_closed),
            rss: RssSampler::default(),
        }
    }
}

pub(super) async fn traffic(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize_websocket(&state, &request)?;
    state
        .live
        .traffic
        .upgrade(request, || Feed::Traffic(Arc::clone(&state.engine)))
}

pub(super) async fn logs(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize_websocket(&state, &request)?;
    state
        .live
        .logs
        .upgrade(request, || Feed::Logs(log_bus().subscribe()))
}

pub(super) async fn connections(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    if header_contains(request.headers(), UPGRADE, "websocket") {
        authorize_websocket(&state, &request)?;
        let interval = connection_interval(request.uri())?;
        upgrade_snapshot(&state, request, Snapshot::Connections, interval)
    } else {
        authorize(&state, request.headers())?;
        Ok(Json(Snapshot::Connections.read(&state).await?).into_response())
    }
}

pub(super) async fn memory(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    if header_contains(request.headers(), UPGRADE, "websocket") {
        authorize_websocket(&state, &request)?;
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(StatusCode::NOT_IMPLEMENTED);
        }
        upgrade_snapshot(&state, request, Snapshot::Memory, DEFAULT_INTERVAL)
    } else {
        authorize(&state, request.headers())?;
        Ok(Json(Snapshot::Memory.read(&state).await?).into_response())
    }
}

fn connection_interval(uri: &Uri) -> Result<Duration, StatusCode> {
    #[derive(Deserialize)]
    struct ConnectionQuery {
        interval: Option<String>,
    }

    let query: ConnectionQuery = websocket_query(uri)?;
    let Some(raw) = query.interval.filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_INTERVAL);
    };
    let millis = raw.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&millis) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Duration::from_millis(millis))
}

fn upgrade_snapshot(
    state: &Arc<ApiState>,
    request: Request,
    snapshot: Snapshot,
    period: Duration,
) -> Result<Response, StatusCode> {
    // Browsers do not enforce HTTP CORS on WebSocket handshakes.
    authorize_browser_origin(state, request.headers())?;
    state.live.snapshots.upgrade(request, || {
        Feed::Snapshots(Arc::clone(state), snapshot, period)
    })
}

struct Subscribers {
    slots: Arc<Semaphore>,
    controller_closed: watch::Receiver<()>,
}

impl Subscribers {
    fn new(controller_closed: watch::Receiver<()>) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_STREAMS)),
            controller_closed,
        }
    }

    fn upgrade(
        &self,
        request: Request,
        subscribe: impl FnOnce() -> Feed,
    ) -> Result<Response, StatusCode> {
        let response = accept_websocket(&request)?;
        let permit = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        // Subscribe after admission but before the client can act on the 101.
        let feed = subscribe();
        let mut controller_closed = self.controller_closed.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let run = async {
                match hyper::upgrade::on(request).await {
                    Ok(upgraded) => feed.serve(hyper_util::rt::TokioIo::new(upgraded)).await,
                    Err(error) => tracing::debug!(%error, "WebSocket upgrade failed"),
                }
            };
            tokio::select! {
                biased;
                _ = controller_closed.changed() => {},
                _ = run => {},
            }
        });
        Ok(response)
    }
}

enum Feed {
    Snapshots(Arc<ApiState>, Snapshot, Duration),
    Traffic(Arc<Engine>),
    Logs(broadcast::Receiver<LogEvent>),
}

impl Feed {
    async fn serve(self, stream: impl AsyncRead + AsyncWrite + Unpin) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let result = tokio::select! {
            result = read_websocket(&mut reader) => result,
            result = self.send(&mut writer) => result,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "WebSocket closed");
        }
    }

    async fn send(self, writer: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        match self {
            Self::Snapshots(state, snapshot, period) => {
                let mut ticks = interval(period);
                ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
                loop {
                    ticks.tick().await;
                    let value = match snapshot.read(&state).await {
                        Ok(value) => value,
                        Err(status) => {
                            tracing::debug!(%status, "WebSocket snapshot failed");
                            return Ok(());
                        }
                    };
                    send_frame(writer, &value.to_string()).await?;
                }
            }
            Self::Traffic(engine) => {
                let mut last = engine.tracker().totals();
                loop {
                    tokio::time::sleep(DEFAULT_INTERVAL).await;
                    let total = engine.tracker().totals();
                    let upload = total.0.saturating_sub(last.0);
                    let download = total.1.saturating_sub(last.1);
                    last = total;
                    let payload = format!("{{\"up\":{upload},\"down\":{download}}}");
                    send_frame(writer, &payload).await?;
                }
            }
            Self::Logs(mut receiver) => loop {
                match receiver.recv().await {
                    Ok(event) => {
                        let payload = json!({ "type": event.level, "payload": event.message });
                        send_frame(writer, &payload.to_string()).await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            },
        }
    }
}

async fn send_frame(writer: &mut (impl AsyncWrite + Unpin), payload: &str) -> std::io::Result<()> {
    timeout(WRITE_TIMEOUT, write_text_frame(writer, payload.as_bytes())).await?
}

enum Snapshot {
    Connections,
    Memory,
}

impl Snapshot {
    async fn read(&self, state: &ApiState) -> Result<Value, StatusCode> {
        let rss = state.live.rss.bytes().await;
        match self {
            Self::Connections => {
                let snapshot = state.engine.tracker().snapshot();
                let quality = state.engine.tracker().udp_quality_snapshot();
                let mut response = json!({
                    "downloadTotal": snapshot.download_total,
                    "uploadTotal": snapshot.upload_total,
                    "memory": rss.unwrap_or(0),
                    "udpQuality": {
                        "firstReplies": quality.first_replies,
                        "setupFailures": quality.setup_failures,
                        "unansweredInitials": quality.unanswered_initials,
                        "quicStalls": quality.quic_stalls,
                        "relayFailures": quality.relay_failures,
                    },
                });
                response["connections"] = snapshot
                    .connections
                    .iter()
                    .map(|record| connection_json(record))
                    .collect();
                #[cfg(target_os = "linux")]
                {
                    let admission = state.engine.tcp_admission_snapshot();
                    response["tcpAdmission"] = json!({
                        "limit": admission.limit,
                        "active": admission.active,
                        "accepted": admission.accepted,
                        "rejected": admission.rejected,
                        "handshakeTimeouts": admission.handshake_timeouts,
                        "emfile": admission.emfile,
                        "enfile": admission.enfile,
                    });
                    let queues = state.engine.udp_queue_snapshot();
                    let mut udp = json!({
                        "flowDrops": queues.flow_drops,
                        "ingressSlotDrops": queues.ingress_slot_drops,
                        "writerSlotDrops": queues.writer_slot_drops,
                    });
                    for (name, budget) in [("ingress", queues.ingress), ("replies", queues.replies)]
                    {
                        udp[name] = json!({
                            "limitBytes": budget.limit_bytes,
                            "chargedBytes": budget.charged_bytes,
                            "peakBytes": budget.peak_bytes,
                            "byteDrops": budget.byte_drops,
                        });
                    }
                    response["udpQueues"] = udp;
                }
                Ok(response)
            }
            Self::Memory => Ok(json!({ "inuse": rss?, "oslimit": 0 })),
        }
    }
}

fn connection_json(record: &ConnectionRecord) -> Value {
    let destination_ip = record
        .destination_ip
        .map(|address| address.to_string())
        .unwrap_or_default();
    let mut connection = json!({
        "id": record.id.to_string(),
        "metadata": {
            "network": record.network.as_str(),
            "type": record.inbound_type.as_str(),
            "sourceIP": record.source.ip().to_string(),
            "sourcePort": record.source.port().to_string(),
            "destinationIP": destination_ip,
            "destinationPort": record.destination_port.to_string(),
            "host": record.host.as_deref().unwrap_or_default(),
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
        "rule": record.rule.as_deref().unwrap_or_default(),
        "rulePayload": "",
    });
    #[cfg(target_os = "linux")]
    {
        connection["metadata"]["domainSource"] = json!(record.domain.source.as_str());
        connection["metadata"]["domainStatus"] = json!(record.domain.status.as_str());
    }
    connection["chains"] = record.chains().collect();
    connection
}

#[derive(Default)]
struct RssSampler {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    sample: Arc<tokio::sync::Mutex<Option<RssSample>>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct RssSample {
    at: tokio::time::Instant,
    bytes: Result<u64, StatusCode>,
}

impl RssSampler {
    async fn bytes(&self) -> Result<u64, StatusCode> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut sample = Arc::clone(&self.sample).lock_owned().await;
            if let Some(sample) = sample
                .as_ref()
                .filter(|sample| sample.at.elapsed() < RSS_MAX_AGE)
            {
                return sample.bytes;
            }
            // Keep the sample locked until the read completes even if the caller disconnects.
            tokio::task::spawn_blocking(move || {
                let bytes = read_rss_bytes().map_err(|error| {
                    tracing::debug!(%error, "failed to read process memory");
                    StatusCode::INTERNAL_SERVER_ERROR
                });
                *sample = Some(RssSample {
                    at: tokio::time::Instant::now(),
                    bytes,
                });
                bytes
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err(StatusCode::NOT_IMPLEMENTED)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_rss_bytes() -> std::io::Result<u64> {
    use std::io::Read;

    const MAX_PROC_STATUS_BYTES: u64 = 64 * 1024;
    let file = std::fs::File::open("/proc/self/status")?;
    let mut status = String::new();
    file.take(MAX_PROC_STATUS_BYTES)
        .read_to_string(&mut status)?;
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "VmRSS is missing"))?;
    Ok(kib.saturating_mul(1024))
}

#[cfg(test)]
mod tests;
