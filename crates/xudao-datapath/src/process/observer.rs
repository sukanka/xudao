//! System socket activation supplies a private listener to an ordinary login UID.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use socket2::{Domain, SockAddr, Socket, Type};

use super::linux::{SocketIdentity, effective_uid, lookup, namespaces, scan_inode};
use super::{ProcessMetadata, ProcessProtocol, ProcessQuery};

const TIMEOUT: Duration = Duration::from_millis(150);
const REQUEST_MAX: usize = 512;
// A kernel executable path can expand to six bytes per byte in JSON.
const REPLY_MAX: usize = libc::PATH_MAX as usize * 6 + 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    scope: [u64; 3],
    socket: SocketIdentity,
    protocol: ProcessProtocol,
    local: SocketAddr,
    remote: SocketAddr,
}

#[derive(Serialize, Deserialize)]
struct Identity {
    pid: u32,
    exe: String,
}

fn channel(socket: Socket) -> io::Result<File> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    Ok(File::from(OwnedFd::from(socket)))
}

fn send(file: &mut File, value: &impl Serialize) -> io::Result<()> {
    let data = serde_json::to_vec(value)?;
    if file.write(&data)? != data.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive<T: DeserializeOwned>(file: &mut File, buffer: &mut [u8]) -> Option<T> {
    // SOCK_SEQPACKET returns one complete message or truncates it. Reserve a sentinel byte.
    let size = file.read(buffer).ok()?;
    if size == buffer.len() {
        return None;
    }
    serde_json::from_slice(&buffer[..size]).ok()
}

pub(super) fn query(expected: SocketIdentity, query: ProcessQuery) -> Option<ProcessMetadata> {
    if expected.uid == 0 {
        return None;
    }
    let addr = SockAddr::unix(format!("/run/xudao-process/{}.sock", expected.uid)).ok()?;
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).ok()?;
    // A full accept queue must not block a proxy worker on connect.
    socket.set_nonblocking(true).ok()?;
    socket.connect(&addr).ok()?;
    socket.set_nonblocking(false).ok()?;
    if !rustix::net::sockopt::socket_peercred(&socket)
        .ok()?
        .uid
        .is_root()
    {
        return None;
    }
    let mut file = channel(socket).ok()?;
    let request = Request {
        version: 1,
        scope: namespaces(Path::new("/proc/thread-self"))?,
        socket: expected,
        protocol: query.protocol,
        local: query.client_local,
        remote: query.client_remote,
    };
    send(&mut file, &request).ok()?;
    let reply: Identity = receive::<Option<Identity>>(&mut file, &mut [0; REPLY_MAX + 1])??;
    let path = Path::new(&reply.exe);
    if reply.pid == 0 || !path.is_absolute() || reply.exe.len() >= libc::PATH_MAX as usize {
        return None;
    }
    Some(ProcessMetadata {
        uid: expected.uid,
        pid: Some(reply.pid),
        name: Some(Arc::from(path.file_name()?.to_str()?)),
        path: Some(Arc::from(reply.exe)),
    })
}

fn identify(request: Request, scope: [u64; 3], uid: u32) -> Option<Identity> {
    if request.version != 1 || request.scope != scope || request.socket.uid != uid {
        return None;
    }
    let socket = lookup(
        request.protocol,
        super::linux::unmap(request.local),
        super::linux::unmap(request.remote),
    )?;
    if socket != request.socket {
        return None;
    }
    let holder = scan_inode(socket)?;
    Some(Identity {
        pid: holder.pid?,
        exe: holder.path?.to_string(),
    })
}

/// Serve one system-managed sequential-packet listener on standard input.
/// Each instance runs as the login user whose sockets it can identify.
pub fn serve_process_observer() -> io::Result<()> {
    let uid = effective_uid();
    if uid == 0 {
        return Err(io::Error::other("login user required [process-helper-uid]"));
    }
    let scope = namespaces(Path::new("/proc/thread-self"))
        .ok_or_else(|| io::Error::other("namespace unavailable [process-helper-scope]"))?;
    let listener = Socket::from(rustix::io::dup(io::stdin())?);
    if listener.r#type()? != Type::SEQPACKET || listener.local_addr()?.as_pathname().is_none() {
        return Err(io::Error::other(
            "local listener required [process-helper-socket]",
        ));
    }
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    loop {
        let (socket, _) = listener.accept()?;
        let Ok(mut file) = channel(socket) else {
            continue;
        };
        let reply = receive(&mut file, &mut [0; REQUEST_MAX + 1])
            .and_then(|request| identify(request, scope, uid));
        let _ = send(&mut file, &reply);
    }
}
