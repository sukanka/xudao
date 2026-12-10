use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::task::JoinHandle;

use crate::engine::RunningGeneration;
use crate::{CoreError, Engine};

const POLL: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(300);

pub(crate) struct GeoRefreshTask {
    cancelled: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl GeoRefreshTask {
    pub(crate) fn spawn(engine: Weak<Engine>, generation: Weak<Mutex<RunningGeneration>>) -> Self {
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run(engine, generation, Arc::clone(&cancelled)));
        Self { cancelled, task }
    }
}

impl Drop for GeoRefreshTask {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.task.abort();
    }
}

async fn run(
    engine: Weak<Engine>,
    generation: Weak<Mutex<RunningGeneration>>,
    cancelled: Arc<AtomicBool>,
) {
    loop {
        let Some(engine) = engine.upgrade() else {
            return;
        };
        let state = engine.current();
        drop(engine);

        let generation = generation.clone();
        let cancelled = Arc::clone(&cancelled);
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            let Some((prepared, candidate)) = state.stage_geo_refresh()? else {
                return Ok(false);
            };
            let Some(generation) = generation.upgrade() else {
                return Ok(false);
            };
            let mut live = generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A blocking worker can finish preparation after its scheduler has
            // been cancelled. Shutdown and reload retire the task under this lock.
            if cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            live.install_geo(&state, prepared, &candidate)
        })
        .await
        .unwrap_or_else(|error| Err(CoreError::ConfigWorker(error)));
        let delay = match result {
            Ok(changed) => {
                if changed {
                    tracing::info!("managed geo databases refreshed");
                }
                POLL
            }
            Err(error) => {
                tracing::warn!(code = "geo-refresh-failed", %error, "scheduled geo refresh failed");
                RETRY
            }
        };
        tokio::time::sleep(delay).await;
    }
}
