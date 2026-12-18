//! Bounded, generation-local controls for the embedded VPN engine.

use std::collections::HashSet;
use std::sync::{Arc, Weak, mpsc};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use xudao_config::Mode;
use xudao_core::{Engine, health::DEFAULT_HEALTH_URL};

use crate::ForwarderError as Error;

#[cfg(test)]
mod tests;

pub(crate) const MAX_REQUEST_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_GROUPS: usize = 128;
const MAX_MEMBERS: usize = 1024;
const MAX_CONNECTIONS: usize = 256;
const MAX_CALLS: usize = 4;
const DEADLINE: Duration = Duration::from_secs(5);

// Only the live session owns the sender. Dropping it cancels all its work,
// independently of the management queue, including probes waiting on a socket.
pub(crate) struct Controls {
    runtime: Handle,
    engine: Weak<Engine>,
    slots: Arc<Semaphore>,
    probes: Arc<Semaphore>,
    stop: watch::Sender<()>,
}

pub(crate) struct Pending {
    result: mpsc::Receiver<Result<String, Error>>,
    task: JoinHandle<()>,
    stop: watch::Receiver<()>,
    deadline: Instant,
}

impl Controls {
    pub(crate) fn new(engine: &Arc<Engine>) -> Self {
        Self {
            runtime: Handle::current(),
            engine: Arc::downgrade(engine),
            slots: Arc::new(Semaphore::new(MAX_CALLS)),
            probes: Arc::new(Semaphore::new(2)),
            stop: watch::channel(()).0,
        }
    }

    pub(crate) fn submit(&self, text: String) -> Result<Pending, Error> {
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Io)?;
        let deadline = Instant::now() + DEADLINE;
        let (reply, result) = mpsc::sync_channel(1);
        let stop = self.stop.subscribe();
        let mut cancelled = stop.clone();
        let engine = self.engine.upgrade().ok_or(Error::NotRunning)?;
        let probes = self.probes.clone();
        let task = self.runtime.spawn(async move {
            let _slot = slot;
            tokio::select! {
                biased;
                _ = cancelled.changed() => (),
                response = execute(&engine, &text, probes, deadline) => {
                    let _ = reply.try_send(response.map(|v| v.to_string()));
                }
            }
        });
        Ok(Pending {
            result,
            task,
            stop,
            deadline,
        })
    }
}

impl Pending {
    pub(crate) fn wait(self) -> Result<String, Error> {
        let result = self
            .result
            .recv_timeout(self.deadline.saturating_duration_since(Instant::now()));
        if self.stop.has_changed().is_err() {
            return Err(Error::NotRunning);
        }
        match result {
            Ok(response) => response,
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::Internal),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.task.abort();
                Err(Error::Io)
            }
        }
    }
}

// The request is a flat object. serde_json keeps only the last duplicate
// key, so count separators outside strings before accepting a mutation.
fn arguments(text: &str) -> Result<serde_json::Map<String, Value>, Error> {
    let mut quoted = false;
    let mut fields = 0;
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' if quoted => {
                bytes.next();
            }
            b'"' => quoted = !quoted,
            b':' if !quoted => fields += 1,
            _ => (),
        }
    }
    let args: serde_json::Map<String, Value> =
        serde_json::from_str(text).map_err(|_| Error::InvalidArgument)?;
    if args.len() != fields {
        return Err(Error::InvalidArgument);
    }
    Ok(args)
}

async fn execute(
    engine: &Engine,
    text: &str,
    probes: Arc<Semaphore>,
    deadline: Instant,
) -> Result<Value, Error> {
    let args = arguments(text)?;
    let string = |key: &str| {
        args.get(key)
            .and_then(Value::as_str)
            .filter(|s| valid_name(s))
            .ok_or(Error::InvalidArgument)
    };
    if Instant::now() >= deadline {
        return Err(Error::Io);
    }
    match (string("op")?, args.len()) {
        ("dashboard", 1) => {
            let snapshot = engine.tracker().snapshot();
            return Ok(json!({
                "code": 0,
                "mode": engine.mode().as_str(),
                "upload": snapshot.upload_total,
                "download": snapshot.download_total,
                "count": snapshot.connections.len()
            }));
        }
        ("groups", 1) => return groups(engine).await,
        ("connections", 1) => return Ok(connections(engine)),
        ("select", 3) => engine
            .select_group(string("group")?, string("name")?)
            .map_err(|_| Error::InvalidArgument)?,
        ("reset", 2) => engine
            .clear_group_selection(string("group")?)
            .map_err(|_| Error::InvalidArgument)?,
        ("mode", 2) => {
            let value = string("mode")?;
            let mode = Mode::parse(value)
                .filter(|m| m.as_str() == value)
                .ok_or(Error::InvalidArgument)?;
            engine.set_mode(mode).map_err(|_| Error::Unsupported)?;
        }
        ("probe", 2) => {
            let name = string("name")?;
            if !engine.knows_proxy(name) {
                return Err(Error::InvalidArgument);
            }
            let permit = probes.try_acquire_owned().map_err(|_| Error::Io)?;
            let next = Instant::now() + Duration::from_millis(250);
            let delay = engine
                .probe_delay_with_options(
                    name,
                    DEFAULT_HEALTH_URL,
                    deadline,
                    std::slice::from_ref(&(204..=204)),
                )
                .await;
            // Fast failures must not turn repeated taps into an unbounded probe loop.
            tokio::spawn(async move {
                tokio::time::sleep_until(next).await;
                drop(permit);
            });
            return Ok(json!({"code": 0, "delay": delay.map_err(|_| Error::Io)?}));
        }
        ("close", 2) => {
            let id = args
                .get("id")
                .and_then(Value::as_i64)
                .filter(|&id| id > 0)
                .ok_or(Error::InvalidArgument)?;
            if !engine.tracker().close(id as u64) {
                return Err(Error::InvalidArgument);
            }
        }
        ("closeAll", 1) => engine.tracker().close_all(),
        _ => return Err(Error::InvalidArgument),
    }
    Ok(json!({"code": 0}))
}

fn valid_name(name: &str) -> bool {
    name.len() <= 1024
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
        && !name.contains("://")
}

// Charge complete JSON entries including escapes and a possible comma. The
// envelope and empty array fit in 64 bytes, including the truncation flag.
struct Budget(usize);

impl Budget {
    fn fits(&mut self, value: &Value) -> bool {
        self.0 += value.to_string().len() + 1;
        self.0 <= MAX_RESPONSE_BYTES - 64
    }
}

async fn groups(engine: &Engine) -> Result<Value, Error> {
    let view = engine.proxy_view();
    let config = view.config();
    let implicit = (!config.groups.contains_key("GLOBAL") && view.groups().contains_key("GLOBAL"))
        .then_some("GLOBAL");
    let mut seen = HashSet::new();
    let declared: Vec<_> = config
        .group_order
        .iter()
        .chain(config.groups.keys())
        .map(String::as_str)
        .filter(|name| config.groups.contains_key(*name) && seen.insert(*name))
        .take(MAX_GROUPS - usize::from(implicit.is_some()))
        .collect();
    let mut budget = Budget(0);
    let mut groups = Vec::new();
    let mut truncated = false;
    for name in declared.iter().copied().chain(implicit) {
        let Some(group) = view.groups().get(name) else {
            continue;
        };
        let now = engine.group_now(name);
        let fixed = engine.group_fixed(name);
        if !valid_name(name)
            || !now.as_deref().is_none_or(valid_name)
            || !fixed.as_deref().is_none_or(valid_name)
        {
            continue;
        }
        let mut entry = json!({
            "name": name,
            "kind": group.kind.as_str(),
            "now": now.unwrap_or_default(),
            "fixed": fixed,
            "members": []
        });
        if !budget.fits(&entry) {
            break;
        }
        // GLOBAL's runtime order determines routing. Only its presentation
        // follows declaration order, with the original nodes after the groups.
        let global = implicit == Some(name);
        let ordered = if global { declared.as_slice() } else { &[] };
        let nodes = group
            .members
            .iter()
            .map(String::as_str)
            .filter(|m| !global || !config.groups.contains_key(*m));
        let mut members = Vec::new();
        for member in ordered.iter().copied().chain(nodes).take(MAX_MEMBERS) {
            tokio::task::consume_budget().await;
            if !valid_name(member) {
                continue;
            }
            let item = json!({"name": member, "delay": engine.delay(member)});
            if !budget.fits(&item) {
                break;
            }
            members.push(item);
        }
        truncated |= members.len() != group.members.len();
        entry["members"] = Value::Array(members);
        groups.push(entry);
    }
    // Selection and health accessors read the current snapshot. Discard a
    // listing that crossed a reload instead of mixing two profiles.
    if !std::ptr::eq(config, engine.config().as_ref()) {
        return Err(Error::Io);
    }
    truncated |= groups.len() != view.groups().len();
    Ok(json!({"code": 0, "groups": groups, "truncated": truncated}))
}

fn connections(engine: &Engine) -> Value {
    let snapshot = engine.tracker().snapshot();
    let mut budget = Budget(0);
    let mut connections = Vec::new();
    for record in snapshot.connections.iter().take(MAX_CONNECTIONS) {
        // The tracker stores KIND,payload. The payload may contain private
        // profile data. Only expose a destination authority and the rule kind.
        let rule = record.rule.as_deref().unwrap_or_default();
        let rule = rule.split_once(',').map_or(rule, |(kind, _)| kind);
        if record.id > i64::MAX as u64
            || record.destination.len() > 262
            || !record
                .destination
                .chars()
                .all(|c| c.is_alphanumeric() || ".-_:[]".contains(c))
            || rule.len() > 64
            || !rule.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || !record.chains().all(valid_name)
        {
            continue;
        }
        let entry = json!({
            "id": record.id,
            "network": record.network.as_str(),
            "target": record.destination,
            "rule": rule,
            "chain": record.chains().collect::<Vec<_>>(),
            "upload": record.upload(),
            "download": record.download()
        });
        if !budget.fits(&entry) {
            break;
        }
        connections.push(entry);
    }
    let truncated = connections.len() != snapshot.connections.len();
    json!({"code": 0, "connections": connections, "truncated": truncated})
}
