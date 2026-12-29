//! Process-wide JNI owner. Only its management thread touches the forwarder.

use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::{Mutex, mpsc as sync};
use std::thread::{self, JoinHandle};

use tokio::sync::mpsc;

use crate::boundary::catch_status;
use crate::control::Controls;
use crate::{AndroidForwarder, ForwarderError as Error, ForwarderOptions, ForwarderStats};

type Reply<T> = sync::SyncSender<T>;

enum Command {
    Reload(PathBuf, bool, Reply<i32>),
    Stats(Reply<Result<ForwarderStats, Error>>),
    Stop(Reply<i32>),
}

struct Session {
    id: i64,
    commands: mpsc::Sender<Command>,
    phase: Phase,
}

enum Phase {
    Starting,
    Running(Controls),
    Stopping,
}

struct Owner {
    session: Option<Session>,
    thread: Option<JoinHandle<()>>,
}

static OWNER: Mutex<Owner> = Mutex::new(Owner {
    session: None,
    thread: None,
});

pub(crate) fn occupied() -> bool {
    OWNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .session
        .is_some()
}

pub(crate) struct Start {
    pub id: i64,
    pub directory: PathBuf,
    pub profile: PathBuf,
    pub global_nodes: bool,
    pub expected_dns: Option<bool>,
    pub fd: RawFd,
    pub mtu: i32,
}

/// The service keeps the original open until this call receives its reply. Only
/// the kernel's atomic duplication sees the raw integer, even for invalid JNI input.
pub(crate) fn start(start: Start, event: impl FnOnce(i32) + Send + 'static) -> i32 {
    let (ack, result) = sync::sync_channel(1);
    let (commands, requests) = mpsc::channel(4);
    let id = start.id;
    let retired = {
        let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
        if owner.session.is_some() {
            return Error::AlreadyRunning.code();
        }
        let Ok(thread) = thread::Builder::new()
            .name("xudao-vpn-owner".into())
            .spawn(move || run_session(start, ack, requests, event))
        else {
            return Error::Io.code();
        };
        owner.session = Some(Session {
            id,
            commands,
            phase: Phase::Starting,
        });
        owner.thread.replace(thread)
    };
    if let Some(thread) = retired
        && thread.thread().id() != thread::current().id()
    {
        let _ = thread.join();
    }
    result.recv().unwrap_or(Error::Internal.code())
}

fn run_session(
    start: Start,
    ack: Reply<i32>,
    requests: mpsc::Receiver<Command>,
    event: impl FnOnce(i32),
) {
    let mut reply = Some(ack);
    let mut acknowledged = false;
    let code = catch_status(Error::Internal.code(), || {
        let options = ForwarderOptions {
            #[cfg(target_os = "linux")]
            sockets: xudao_common::net::OutboundSockets::protected(
                crate::protect::android_protector().clone(),
            ),
            owner_uid: crate::owner_uid::ANDROID_OWNERS.current(),
            ..Default::default()
        };
        let (mut engine, ready) = match AndroidForwarder::launch(
            &start.directory,
            &start.profile,
            start.fd,
            start.mtu,
            options,
            start.global_nodes,
            start.expected_dns,
        ) {
            Ok(pair) => pair,
            Err(error) => return error.code(),
        };
        let status = engine.wait_ready(ready).map(|ready| {
            let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = owner.session.as_mut()
                && session.id == start.id
                && matches!(session.phase, Phase::Starting)
            {
                session.phase = Phase::Running(ready.controls);
            }
        });
        if let Err(error) = status
            && error != Error::ShutdownTimeout
        {
            return error.code();
        }
        if let Some(ack) = reply.take() {
            let _ = ack.send(status.map_or_else(Error::code, |()| 0));
        }
        acknowledged = true;
        serve(&mut engine, requests, &mut reply, status.is_err())
    });
    // Publish retirement before acknowledging a final stop or calling back into Java.
    OWNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .session
        .take();
    if let Some(reply) = reply {
        let _ = reply.send(code);
    }
    if acknowledged {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event(code)));
    }
}

fn serve(
    engine: &mut AndroidForwarder,
    mut requests: mpsc::Receiver<Command>,
    final_reply: &mut Option<Reply<i32>>,
    mut stopping: bool,
) -> i32 {
    let mut listening = true;
    let mut exit = engine.termination();
    futures_executor::block_on(async {
        loop {
            let command = tokio::select! {
                outcome = exit.wait_for(Option::is_some) => {
                    let result = outcome.ok().and_then(|value| *value).unwrap_or(Err(Error::Internal));
                    return result.map_or_else(Error::code, |report| report.terminal.code());
                }
                command = requests.recv(), if listening => command,
            };
            let reply = match command {
                Some(Command::Reload(path, global_nodes, reply)) => {
                    let status = engine.reload_with_consent(&path, global_nodes);
                    let _ = reply.send(status.map_or_else(Error::code, |()| 0));
                    continue;
                }
                Some(Command::Stats(reply)) => {
                    let _ = reply.send(engine.stats());
                    continue;
                }
                Some(Command::Stop(reply)) => Some(reply),
                None => {
                    listening = false;
                    None
                }
            };
            let status = if stopping {
                Error::ShutdownTimeout.code()
            } else {
                engine
                    .stop()
                    .map_or_else(Error::code, |report| report.terminal.code())
            };
            if status != Error::ShutdownTimeout.code() {
                *final_reply = reply;
                return status;
            }
            // Cancellation was delivered. Keep the handle until the watch fires.
            stopping = true;
            if let Some(reply) = reply {
                let _ = reply.send(status);
            }
        }
    })
}

fn commands(id: i64) -> Result<mpsc::Sender<Command>, Error> {
    OWNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .session
        .as_ref()
        .filter(|session| session.id == id)
        .map(|s| s.commands.clone())
        .ok_or(Error::NotRunning)
}

fn send(id: i64, command: Command) -> Result<(), Error> {
    commands(id)?
        .try_send(command)
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => Error::Io,
            mpsc::error::TrySendError::Closed(_) => Error::NotRunning,
        })
}

pub(crate) fn reload(id: i64, path: PathBuf, global_nodes: bool) -> i32 {
    let (reply, result) = sync::sync_channel(1);
    send(id, Command::Reload(path, global_nodes, reply)).map_or_else(Error::code, |()| {
        result.recv().unwrap_or(Error::NotRunning.code())
    })
}

pub(crate) fn stats(id: i64) -> Result<ForwarderStats, Error> {
    let (reply, result) = sync::sync_channel(1);
    send(id, Command::Stats(reply))?;
    result.recv().map_err(|_| Error::NotRunning)?
}

pub(crate) fn control(id: i64, text: String) -> Result<String, Error> {
    let pending = {
        let owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
        let Some(Session {
            phase: Phase::Running(controls),
            ..
        }) = owner.session.as_ref().filter(|s| s.id == id)
        else {
            return Err(Error::NotRunning);
        };
        controls.submit(text)?
    };
    // Neither the lifecycle lock nor the management queue is held while waiting.
    pending.wait()
}

pub(crate) fn stop(id: i64) -> i32 {
    let (reply, result) = sync::sync_channel(1);
    let commands = {
        let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = owner.session.as_mut().filter(|s| s.id == id) else {
            return 0;
        };
        session.phase = Phase::Stopping;
        session.commands.clone()
    };
    // A full management queue must not discard cancellation. A retired
    // receiver means the worker has already exited or another stop won.
    if commands.blocking_send(Command::Stop(reply)).is_err() {
        return 0;
    }
    result.recv().unwrap_or(0)
}

pub(crate) fn unload() {
    let thread = {
        let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
        owner.session.take();
        owner.thread.take()
    };
    if let Some(thread) = thread {
        let _ = thread.join();
    }
}
