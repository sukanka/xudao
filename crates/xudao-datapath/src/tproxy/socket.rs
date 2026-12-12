//! Exclusive loopback listeners for locally assigned TCP (ADR 0049).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use xudao_proxy::{InboundType, TrafficHandler};

use super::{Delivery, accept};
use crate::{DataPathError, OUTBOUND_MARK};

pub(crate) struct Listeners {
    v4: Option<Listener>,
    v6: Option<Listener>,
}

struct Listener {
    address: SocketAddr,
    socket: TcpListener,
}

impl Listeners {
    pub(crate) fn bind(primary: SocketAddr, has_v6_sibling: bool) -> io::Result<Self> {
        Ok(Self {
            v4: primary
                .is_ipv4()
                .then(|| Listener::bind(Ipv4Addr::LOCALHOST.into()))
                .transpose()?,
            v6: (primary.is_ipv6() || has_v6_sibling)
                .then(|| Listener::bind(Ipv6Addr::LOCALHOST.into()))
                .transpose()?,
        })
    }

    pub(crate) fn ports(&self) -> (Option<u16>, Option<u16>) {
        (
            self.v4.as_ref().map(|v4| v4.address.port()),
            self.v6.as_ref().map(|v6| v6.address.port()),
        )
    }

    pub(crate) fn fds(&self) -> (Option<BorrowedFd<'_>>, Option<BorrowedFd<'_>>) {
        (
            self.v4.as_ref().map(|v4| v4.socket.as_fd()),
            self.v6.as_ref().map(|v6| v6.socket.as_fd()),
        )
    }

    pub(crate) fn spawn(
        self,
        inbound: &Arc<str>,
        proxy_port: u16,
        handler: &Arc<dyn TrafficHandler>,
    ) -> Vec<AcceptTask> {
        [self.v4, self.v6]
            .into_iter()
            .flatten()
            .map(|listener| {
                let listener = Arc::new(listener);
                let owner = Arc::clone(&listener);
                let inbound = Arc::clone(inbound);
                let handler = Arc::clone(handler);
                let task = tokio::spawn(async move {
                    let delivery = Delivery::LocalSocket {
                        listener: owner.address,
                    };
                    accept(&owner.socket, inbound, proxy_port, delivery, handler).await;
                });
                AcceptTask { listener, task }
            })
            .collect()
    }
}

impl Listener {
    fn bind(loopback: IpAddr) -> io::Result<Self> {
        let bind = SocketAddr::new(loopback, 0);
        let socket = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(false)?;
        socket.set_reuse_port(false)?;
        if loopback.is_ipv6() {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        } else {
            socket.set_ip_transparent_v4(true)?;
        }
        // The kernel sends the SYN-ACK before userspace can mark an accepted stream.
        socket.set_mark(OUTBOUND_MARK)?;
        socket.bind(&bind.into())?;
        socket.listen(1024)?;
        let socket = TcpListener::from_std(socket.into())?;
        let address = socket.local_addr()?;
        if address.ip() != loopback || address.port() == 0 {
            return Err(io::Error::other("invalid private TCP listener address"));
        }
        let listener = Self { address, socket };
        listener.check()?;
        Ok(listener)
    }

    fn check(&self) -> io::Result<()> {
        let socket = SockRef::from(&self.socket);
        let transparent = if self.address.is_ipv6() {
            socket.only_v6()? && socket.ip_transparent_v6()?
        } else {
            socket.ip_transparent_v4()?
        };
        if self.socket.local_addr()? != self.address
            || !socket.is_listener()?
            || !socket.nonblocking()?
            || socket.mark()? != OUTBOUND_MARK
            || socket.reuse_address()?
            || socket.reuse_port()?
            || !transparent
        {
            return Err(io::Error::other(
                "private TCP listener configuration changed",
            ));
        }
        Ok(())
    }
}

pub(crate) struct AcceptTask {
    // Keep the socket registered through capture teardown even if its task exits.
    listener: Arc<Listener>,
    task: JoinHandle<()>,
}

impl AcceptTask {
    pub(crate) fn check(&self) -> io::Result<()> {
        if self.task.is_finished() {
            return Err(io::Error::other("private TCP accept loop stopped"));
        }
        self.listener.check()
    }
}

impl Drop for AcceptTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn destination(
    local: SocketAddr,
    listener: SocketAddr,
) -> Result<(SocketAddr, InboundType), DataPathError> {
    // Direct connects can queue before the INPUT guard activates. Compare the
    // whole endpoint, since a real target can share either listener's port.
    if local.ip() == listener.ip() && local.port() == listener.port() {
        return Err(DataPathError::OriginalDestination(
            "direct access to private TCP listener".into(),
        ));
    }
    Ok((local, InboundType::Redir))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;
    use xudao_proxy::{BoxedPeekableStream, ConnectionMeta, Target, TcpAdmission};

    use super::*;
    use crate::nft::run_ip;

    #[test]
    fn private_delivery_rejects_only_the_service_endpoint_on_colliding_ports() {
        for (loopback, remote) in [
            ("127.0.0.1:40000", "203.0.113.7:40000"),
            ("[::1]:40000", "[2001:db8::7]:40000"),
        ] {
            let listener = loopback.parse().unwrap();
            let target = remote.parse().unwrap();
            assert!(destination(listener, listener).is_err());
            assert_eq!(
                destination(target, listener).unwrap(),
                (target, InboundType::Redir)
            );
        }
    }

    type Request = (Target, ConnectionMeta, InboundType);

    struct Record {
        tx: mpsc::Sender<Request>,
        admission: Option<Arc<TcpAdmission>>,
    }

    fn recorder(
        admission: Option<Arc<TcpAdmission>>,
    ) -> (Arc<dyn TrafficHandler>, mpsc::Receiver<Request>) {
        let (tx, rx) = mpsc::channel(1);
        (Arc::new(Record { tx, admission }), rx)
    }

    #[async_trait]
    impl TrafficHandler for Record {
        fn tcp_admission(&self) -> Option<Arc<TcpAdmission>> {
            self.admission.clone()
        }

        async fn handle_tcp(
            &self,
            _: Target,
            _: BoxedPeekableStream,
            _: ConnectionMeta,
        ) -> xudao_proxy::Result<()> {
            unreachable!("expected an explicit inbound type")
        }

        async fn handle_tcp_with_inbound_type(
            &self,
            target: Target,
            mut stream: BoxedPeekableStream,
            meta: ConnectionMeta,
            kind: InboundType,
        ) -> xudao_proxy::Result<()> {
            self.tx.send((target, meta, kind)).await.unwrap();
            stream.write_all(b"ok").await?;
            let mut byte = [0; 1];
            while stream.read(&mut byte).await? != 0 {
                stream.write_all(&byte).await?;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn tcp_accept_recovers_from_emfile() {
        use rustix::process::{Resource, getrlimit, setrlimit};

        // RLIMIT_NOFILE is process-wide. Keep the other test threads isolated.
        const CHILD: &str = "XUDAO_TCP_EMFILE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tproxy::socket::tests::tcp_accept_recovers_from_emfile",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let admission = Arc::new(TcpAdmission::new(1));
        // Force rejection after recovery, before the privileged socket mark.
        let _busy = admission.try_acquire().unwrap();
        let (handler, _rx) = recorder(Some(Arc::clone(&admission)));
        let original = getrlimit(Resource::Nofile);
        let mut exhausted = original;
        exhausted.current = Some(0);
        setrlimit(Resource::Nofile, exhausted).unwrap();
        assert_eq!(crate::tproxy::tcp_descriptor_limit(), 1);
        let task = tokio::spawn(crate::tproxy::accept_loop(
            listener,
            "transparent".into(),
            addr.port(),
            None,
            handler,
        ));
        tokio::time::timeout(Duration::from_secs(3), async {
            while admission.snapshot().emfile == 0 {
                tokio::task::yield_now().await;
            }
            setrlimit(Resource::Nofile, original).unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("accept retries the queued socket after descriptor recovery");
        let counters = admission.snapshot();
        assert_eq!((counters.emfile, counters.enfile), (1, 0));
        assert_eq!((counters.active, counters.rejected), (1, 1));
        assert!(!task.is_finished());
        task.abort();
    }

    fn enable_netns_loopback() {
        assert_eq!(std::env::var("XUDAO_TCP_SOCKET_NETNS").as_deref(), Ok("1"));
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        run_ip(&["link", "set", "lo", "up"]).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires XUDAO_TCP_SOCKET_NETNS=1 under sudo -n unshare -n with nftables"]
    async fn netns_tcp_admission_is_shared_across_delivery_paths() {
        enable_netns_loopback();
        let listener = crate::tproxy::create_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let primary = listener.local_addr().unwrap();
        let port = primary.port();
        let private = Listeners::bind(primary, false).unwrap();
        let private_port = private.ports().0.unwrap();
        let rules = format!(
            "add table inet test_admission\n\
             add chain inet test_admission pre {{ type filter hook prerouting priority mangle; }}\n\
             add rule inet test_admission pre ip daddr 127.0.0.2 tcp dport 8001 tproxy ip to 127.0.0.1:{port}\n\
             add rule inet test_admission pre ip daddr 127.0.0.2 tcp dport 8002 tproxy ip to 127.0.0.1:{private_port}\n\
             add chain inet test_admission out {{ type nat hook output priority dstnat; }}\n\
             add rule inet test_admission out ip daddr 127.0.0.2 tcp dport 8003 redirect to :{port}"
        );
        assert!(Command::new("nft").arg(rules).status().unwrap().success());

        let admission = Arc::new(TcpAdmission::new(1));
        let (handler, mut rx) = recorder(Some(Arc::clone(&admission)));
        let inbound = Arc::from("transparent");
        let tasks = private.spawn(&inbound, port, &handler);
        let task = tokio::spawn(crate::tproxy::accept_loop(
            listener, inbound, port, None, handler,
        ));
        tokio::time::timeout(Duration::from_secs(3), async {
            // An invalid direct connection fails before the handler and returns its permit.
            let mut direct = TcpStream::connect(tasks[0].listener.address).await.unwrap();
            assert_eq!(direct.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(admission.snapshot().active, 0);
            assert!(rx.try_recv().is_err());

            let target = |port| SocketAddr::from(([127, 0, 0, 2], port));
            for (held, kind, excess) in [
                (8001, InboundType::TProxy, 8002),
                (8002, InboundType::Redir, 8003),
                (8003, InboundType::Redir, 8001),
            ] {
                let mut client = TcpStream::connect(target(held)).await.unwrap();
                let (actual, meta, actual_kind) = rx.recv().await.unwrap();
                assert_eq!(actual.ip(), Some(target(held).ip()));
                assert_eq!(actual.port, held);
                assert_eq!(meta.client_remote, Some(target(held)));
                assert_eq!(actual_kind, kind);
                let mut excess = TcpStream::connect(target(excess)).await.unwrap();
                assert_eq!(excess.read(&mut [0]).await.unwrap(), 0);
                assert!(rx.try_recv().is_err());
                assert_eq!(admission.snapshot().active, 1);
                client.write_all(b"!").await.unwrap();
                let mut reply = [0; 3];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ok!");
                client.shutdown().await.unwrap();
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(admission.snapshot().active, 0);
            }
            assert_eq!(admission.snapshot().rejected, 3);
            let mut client = TcpStream::connect(target(8002)).await.unwrap();
            rx.recv().await.unwrap();
            assert_eq!(admission.snapshot().active, 1);
            client.read_exact(&mut [0; 2]).await.unwrap();
            drop(tasks);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(admission.snapshot().active, 0);
            task.abort();
        })
        .await
        .expect("shared transparent TCP admission and shutdown");
    }

    #[tokio::test]
    #[ignore = "requires XUDAO_TCP_SOCKET_NETNS=1 under sudo -n unshare -n with nftables"]
    async fn netns_private_tcp_listeners_preserve_tuples_and_check_lifetime() {
        enable_netns_loopback();
        run_ip(&["addr", "add", "203.0.113.7/32", "dev", "lo"]).unwrap();
        run_ip(&["addr", "add", "2001:db8::7/128", "dev", "lo", "nodad"]).unwrap();

        for primary in ["127.0.0.1:7893", "[::]:7893"] {
            let primary: SocketAddr = primary.parse().unwrap();
            let sockets = Listeners::bind(primary, false).unwrap();
            let (v4, v6) = sockets.fds();
            assert_eq!(v4.is_some(), primary.is_ipv4());
            assert_eq!(v6.is_some(), primary.is_ipv6());
        }
        let primary: SocketAddr = "0.0.0.0:7893".parse().unwrap();
        let sockets = Listeners::bind(primary, true).unwrap();
        let (v4, v6) = sockets.ports();
        let (v4, v6) = (v4.unwrap(), v6.unwrap());
        // Require the bypass mark on both the SYN-ACK and the data reply.
        let rules = format!(
            "add table inet test_tcp\n\
             add chain inet test_tcp pre {{ type filter hook prerouting priority mangle; }}\n\
             add rule inet test_tcp pre ip daddr 203.0.113.7 tcp dport 7893 tproxy ip to 127.0.0.1:{v4}\n\
             add rule inet test_tcp pre ip6 daddr 2001:db8::7 tcp dport 7893 tproxy ip6 to [::1]:{v6}\n\
             add chain inet test_tcp out {{ type filter hook output priority filter; }}\n\
             add rule inet test_tcp out tcp sport 7893 meta mark != 4 drop"
        );
        assert!(Command::new("nft").arg(rules).status().unwrap().success());
        let (handler, mut rx) = recorder(None);
        let mut tasks = sockets.spawn(&"transparent".into(), primary.port(), &handler);
        assert_eq!(tasks.len(), 2);
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut clients = Vec::new();
            for (task, target) in tasks.iter().zip(["203.0.113.7:7893", "[2001:db8::7]:7893"]) {
                task.check().unwrap();
                let socket = SockRef::from(&task.listener.socket);
                socket.set_mark(0).unwrap();
                assert!(task.check().is_err());
                socket.set_mark(OUTBOUND_MARK).unwrap();
                socket.set_reuse_address(true).unwrap();
                assert!(task.check().is_err());
                socket.set_reuse_address(false).unwrap();
                task.check().unwrap();

                let mut direct = TcpStream::connect(task.listener.address).await.unwrap();
                assert_eq!(direct.read(&mut [0]).await.unwrap(), 0);
                assert!(rx.try_recv().is_err());

                let target: SocketAddr = target.parse().unwrap();
                let mut client = TcpStream::connect(target).await.unwrap();
                let (actual, meta, kind) = rx.recv().await.unwrap();
                assert_eq!(actual.ip(), Some(target.ip()));
                assert_eq!(actual.port, target.port());
                assert_eq!(kind, InboundType::Redir);
                assert_eq!(&*meta.inbound, "transparent");
                assert_eq!(meta.inbound_port, primary.port());
                assert_eq!(meta.source, client.local_addr().unwrap());
                assert_eq!(meta.client_remote, Some(target));
                assert!(meta.process.is_none());
                let mut reply = [0; 2];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ok");
                clients.push(client);
            }
            tasks[0].task.abort();
            assert!((&mut tasks[0].task).await.unwrap_err().is_cancelled());
            assert!(tasks[0].check().is_err());
            tasks[0].listener.check().unwrap();
            assert_eq!(clients[0].read(&mut [0]).await.unwrap(), 0);
            tasks[1].check().unwrap();
            clients[1].write_u8(42).await.unwrap();
            assert_eq!(clients[1].read_u8().await.unwrap(), 42);
            let last = Arc::downgrade(&tasks[1].listener);
            drop(tasks);
            assert_eq!(clients[1].read(&mut [0]).await.unwrap(), 0);
            assert!(last.upgrade().is_none());
        })
        .await
        .expect("private TCP delivery and shutdown");
    }
}
