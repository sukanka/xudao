use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use tokio::sync::mpsc::{self, error::TrySendError};

use crate::error::DnsError;
use crate::resolver::DnsDatagramSession;

const MAX_PAYLOAD: u16 = 1200;
const QUEUE_CAPACITY: usize = 32;

struct Packet {
    bytes: [u8; MAX_PAYLOAD as usize],
    len: usize,
}

pub(crate) struct Relay {
    session: Box<dyn DnsDatagramSession>,
    outgoing: mpsc::Receiver<Packet>,
    incoming: mpsc::Sender<Vec<u8>>,
}

impl Relay {
    pub(crate) fn endpoint(
        peer: SocketAddr,
        session: Box<dyn DnsDatagramSession>,
    ) -> Result<(Endpoint, Self), DnsError> {
        let mut config = EndpointConfig::default();
        config.max_udp_payload_size(MAX_PAYLOAD).map_err(|error| {
            DnsError::Config(format!("invalid proxied DoQ UDP payload limit: {error}"))
        })?;
        let (send, outgoing) = mpsc::channel(QUEUE_CAPACITY);
        let (incoming, recv) = mpsc::channel(QUEUE_CAPACITY);
        let socket = Arc::new(RelaySocket {
            peer,
            send,
            recv: Mutex::new(recv),
        });
        let endpoint =
            Endpoint::new_with_abstract_socket(config, None, socket, Arc::new(TokioRuntime))?;
        Ok((
            endpoint,
            Self {
                session,
                outgoing,
                incoming,
            },
        ))
    }

    pub(crate) async fn run(mut self) -> DnsError {
        loop {
            tokio::select! {
                packet = self.outgoing.recv() => {
                    let Some(packet) = packet else {
                        break;
                    };
                    if let Err(error) = self.session.send(&packet.bytes[..packet.len]).await {
                        return error;
                    }
                }
                packet = self.session.recv() => {
                    let packet = match packet {
                        Ok(packet) => packet,
                        Err(error) => return error,
                    };
                    if packet.is_empty() || packet.len() > usize::from(MAX_PAYLOAD) {
                        continue;
                    }
                    // Dropping a packet under load keeps the send side live. QUIC recovers loss.
                    if let Err(TrySendError::Closed(_)) = self.incoming.try_send(packet) {
                        break;
                    }
                }
            }
        }
        closed().into()
    }
}

#[derive(Debug)]
struct RelaySocket {
    peer: SocketAddr,
    send: mpsc::Sender<Packet>,
    recv: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer
            || transmit.segment_size.is_some()
            || transmit.contents.len() > usize::from(MAX_PAYLOAD)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid QUIC datagram for the fixed DoQ relay peer",
            ));
        }
        match self.send.try_reserve() {
            Ok(permit) => {
                let len = transmit.contents.len();
                let mut packet = Packet {
                    bytes: [0; MAX_PAYLOAD as usize],
                    len,
                };
                packet.bytes[..len].copy_from_slice(transmit.contents);
                permit.send(packet);
                Ok(())
            }
            Err(TrySendError::Full(())) => Ok(()),
            Err(TrySendError::Closed(())) => Err(closed()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut recv = self.recv.lock().map_err(|_| closed())?;
        let Poll::Ready(Some(packet)) = recv.poll_recv(cx) else {
            return Poll::Pending;
        };
        let len = packet.len();
        bufs[0][..len].copy_from_slice(&packet);
        meta[0] = RecvMeta {
            addr: self.peer,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        // There is no OS socket. Quinn uses the address family to normalize peers.
        if self.peer.is_ipv6() {
            Ok(([0; 8], 0).into())
        } else {
            Ok(([0; 4], 0).into())
        }
    }
}

#[derive(Debug)]
struct RelayPoller;

impl UdpPoller for RelayPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A full queue behaves like UDP packet loss and never blocks Quinn's driver.
        Poll::Ready(Ok(()))
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "proxied DoQ UDP relay closed")
}
