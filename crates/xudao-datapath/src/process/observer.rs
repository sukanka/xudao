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

use super::linux::{effective_uid, lookup, namespaces, scan_inode, unmap};
use super::{ProcessMetadata, ProcessProtocol, ProcessQuery, SocketIdentity};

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

fn identify(
    request: Request,
    scope: [u64; 3],
    uid: u32,
    scan: impl FnOnce(SocketIdentity) -> Option<ProcessMetadata>,
) -> Option<Identity> {
    if request.version != 1 || request.scope != scope || request.socket.uid != uid {
        return None;
    }
    let same_socket = || {
        lookup(
            request.protocol,
            unmap(request.local),
            unmap(request.remote),
        ) == Some(request.socket)
    };
    if !same_socket() {
        return None;
    }
    let holder = scan(request.socket)?;
    // A holder's descriptor can outlive the tuple or its inode can be reused during the scan.
    if !same_socket() {
        return None;
    }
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
    let service_uid = nix::unistd::User::from_name("xudao")
        .ok()
        .flatten()
        .map(|user| user.uid.as_raw())
        .filter(|uid| *uid != 0)
        .ok_or_else(|| io::Error::other("service account unavailable [process-helper-peer]"))?;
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
        if !rustix::net::sockopt::socket_peercred(&socket)
            .is_ok_and(|peer| peer.uid.as_raw() == service_uid)
        {
            continue;
        }
        let Ok(mut file) = channel(socket) else {
            continue;
        };
        let reply = receive(&mut file, &mut [0; REQUEST_MAX + 1])
            .and_then(|request| identify(request, scope, uid, scan_inode));
        let _ = send(&mut file, &reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};

    #[test]
    fn observer_withholds_executable_after_tuple_reuse_during_scan() {
        // A sibling test can spawn a process that holds the client socket until
        // exec, even with CLOEXEC. Open both sockets in an isolated test process.
        const CHILD: &str = "XUDAO_OBSERVER_REUSE_CHILD";
        const DONE: &str = "observer tuple replacement verified";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process::observer::tests::observer_withholds_executable_after_tuple_reuse_during_scan",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .expect("start isolated observer fixture");
            assert!(output.status.success(), "{output:?}");
            // An obsolete exact filter would succeed with zero tests.
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                stderr.lines().filter(|line| *line == DONE).count(),
                1,
                "{output:?}"
            );
            return;
        }

        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fixture");
        let server = bind();
        let client = bind();
        let local = client.local_addr().expect("local");
        let remote = server.local_addr().expect("remote");
        client.connect(remote).expect("connect fixture");
        let socket = lookup(ProcessProtocol::Udp, local, remote).expect("verified fixture");
        let scope = namespaces(Path::new("/proc/thread-self")).expect("scope");
        let request = || Request {
            version: 1,
            scope,
            socket,
            protocol: ProcessProtocol::Udp,
            local,
            remote,
        };
        let holder = |socket: SocketIdentity| {
            Some(ProcessMetadata {
                pid: Some(std::process::id()),
                path: Some(Arc::from("/fixture/holder")),
                ..socket.uid_only()
            })
        };
        assert!(identify(request(), scope, socket.uid, holder).is_some());
        for stale in [
            SocketIdentity {
                uid: socket.uid ^ 1,
                ..socket
            },
            SocketIdentity {
                inode: socket.inode ^ 1,
                ..socket
            },
            SocketIdentity {
                cookie: (u64::from_ne_bytes(socket.cookie) ^ 1).to_ne_bytes(),
                ..socket
            },
        ] {
            assert!(
                identify(
                    Request {
                        socket: stale,
                        ..request()
                    },
                    scope,
                    socket.uid,
                    |_| { panic!("stale identity reached the descriptor scan") }
                )
                .is_none()
            );
        }
        let mut replacement = None;
        let reply = identify(request(), scope, socket.uid, |original| {
            drop(client);
            let rebound = UdpSocket::bind(local).expect("rebind same local endpoint");
            rebound.connect(remote).expect("connect same peer");
            replacement = Some(rebound);
            holder(original)
        });
        let after = lookup(ProcessProtocol::Udp, local, remote).expect("replacement socket");
        assert!(replacement.is_some() && after.uid == socket.uid && after.cookie != socket.cookie);
        assert!(reply.is_none());
        eprintln!("{DONE}");
    }
}
