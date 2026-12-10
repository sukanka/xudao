use std::future::poll_fn;
use std::io::{self, BufRead, IoSlice, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use shaped_rustls::{ClientConnection, Error, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const RECORD_HEADER_LEN: usize = 5;
const MAX_RECORD_BODY: usize = (1 << 14) + 2048;
const TLS_WRITE_BUFFER_LIMIT: usize = 32 * 1024;
const APPLICATION_DATA: u8 = 23;

pub(crate) struct ProfileTlsStream {
    tcp: TcpStream,
    tls: ClientConnection,
    record: RecordBoundary,
    raw_read: bool,
    write_mode: WriteMode,
    write_closed: bool,
}

#[derive(PartialEq, Eq)]
enum WriteMode {
    Tls,
    Draining,
    Raw,
}

impl ProfileTlsStream {
    pub(super) fn new(tcp: TcpStream, mut tls: ClientConnection) -> Self {
        tls.set_buffer_limit(Some(TLS_WRITE_BUFFER_LIMIT));
        Self {
            tcp,
            tls,
            record: RecordBoundary::default(),
            raw_read: false,
            write_mode: WriteMode::Tls,
            write_closed: false,
        }
    }

    pub(super) fn connection(&self) -> &ClientConnection {
        &self.tls
    }

    pub(super) async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            loop {
                ready!(self.poll_ciphertext(cx, false))?;
                if !self.tls.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                match ready!(self.poll_receive(cx)) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during the handshake",
                        )));
                    }
                    Ok(_) => {}
                    Err(error) => {
                        // Try to send the alert on this socket before it is dropped.
                        let _ = self.poll_ciphertext(cx, false);
                        return Poll::Ready(Err(error));
                    }
                }
            }
        })
        .await
    }

    pub(crate) fn enable_raw_read(&mut self) -> io::Result<()> {
        if self.tls.is_handshaking() || !self.record.is_aligned() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vision raw read switch requires a complete TLS record",
            ));
        }
        self.raw_read = true;
        Ok(())
    }

    pub(crate) fn enable_raw_write(&mut self) -> io::Result<()> {
        if self.tls.is_handshaking() || self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Vision raw write switch requires an open TLS stream",
            ));
        }
        if self.write_mode == WriteMode::Tls {
            self.write_mode = WriteMode::Draining;
        }
        Ok(())
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut reader = SocketRead {
            tcp: &mut self.tcp,
            record: &mut self.record,
            cx,
        };
        let amount = ready!(io_poll(self.tls.read_tls(&mut reader)))?;
        self.tls
            .process_new_packets()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Poll::Ready(Ok(amount))
    }

    fn poll_ciphertext(
        &mut self,
        cx: &mut Context<'_>,
        expect_application_data: bool,
    ) -> Poll<io::Result<()>> {
        if expect_application_data && !self.tls.wants_write() {
            return Poll::Ready(Err(io::Error::other(Error::EncryptError)));
        }
        let mut writer = SocketWrite {
            tcp: &mut self.tcp,
            cx,
            expect_application_data,
        };
        while self.tls.wants_write() {
            if ready!(io_poll(self.tls.write_tls(&mut writer)))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_mode != WriteMode::Raw {
            ready!(self.poll_ciphertext(cx, false))?;
            if self.write_mode == WriteMode::Draining {
                self.write_mode = WriteMode::Raw;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ProfileTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            // A DIRECT frame may share a TLS record with later plaintext.
            // Deliver that plaintext before any bytes from the raw socket.
            match this.tls.reader().into_first_chunk() {
                Ok(plain) => {
                    let amount = plain.len().min(buf.remaining());
                    buf.put_slice(&plain[..amount]);
                    this.tls.reader().consume(amount);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            if this.raw_read {
                return Pin::new(&mut this.tcp).poll_read(cx, buf);
            }
            ready!(this.poll_receive(cx))?;
        }
    }
}

impl AsyncWrite for ProfileTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        if this.write_mode == WriteMode::Raw {
            return Pin::new(&mut this.tcp).poll_write(cx, buf);
        }

        let amount = this.tls.writer().write(buf)?;
        // Once accepted by rustls, report consumption even under TCP backpressure.
        // The next write or flush drains any queued ciphertext first.
        let expect_application_data =
            amount != 0 && this.tls.protocol_version() == Some(ProtocolVersion::TLSv1_2);
        if let Poll::Ready(result) = this.poll_ciphertext(cx, expect_application_data) {
            result?;
        }
        Poll::Ready(Ok(amount))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            this.write_closed = true;
            if this.write_mode == WriteMode::Tls {
                this.tls.send_close_notify();
            }
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct RecordBoundary {
    header: [u8; RECORD_HEADER_LEN],
    header_len: usize,
    body_left: usize,
}

impl RecordBoundary {
    fn is_aligned(&self) -> bool {
        self.header_len == 0 && self.body_left == 0
    }

    fn remaining(&self) -> usize {
        if self.body_left == 0 {
            RECORD_HEADER_LEN - self.header_len
        } else {
            self.body_left
        }
    }

    fn advance(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.body_left != 0 {
            self.body_left -= bytes.len();
            return Ok(());
        }
        let end = self.header_len + bytes.len();
        self.header[self.header_len..end].copy_from_slice(bytes);
        self.header_len = end;
        if self.header_len == RECORD_HEADER_LEN {
            self.body_left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            if self.body_left > MAX_RECORD_BODY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS record is too large",
                ));
            }
            self.header_len = 0;
        }
        Ok(())
    }
}

struct SocketRead<'a, 'cx> {
    tcp: &'a mut TcpStream,
    record: &'a mut RecordBoundary,
    cx: &'a mut Context<'cx>,
}

impl Read for SocketRead<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.record.remaining().min(buf.len());
        let mut buf = ReadBuf::new(&mut buf[..count]);
        poll_io(Pin::new(&mut *self.tcp).poll_read(self.cx, &mut buf))?;
        let bytes = buf.filled();
        self.record.advance(bytes)?;
        Ok(bytes.len())
    }
}

struct SocketWrite<'a, 'cx> {
    tcp: &'a mut TcpStream,
    cx: &'a mut Context<'cx>,
    expect_application_data: bool,
}

impl Write for SocketWrite<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(buf)])
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        // rustls 0.23.46 can report a successful write after exhausting TLS 1.2
        // traffic keys. A fresh application write must queue an application
        // record. The previous ciphertext was drained before accepting input.
        if std::mem::take(&mut self.expect_application_data)
            && bufs.first().and_then(|buf| buf.first()) != Some(&APPLICATION_DATA)
        {
            return Err(io::Error::other(Error::EncryptError));
        }
        poll_io(Pin::new(&mut *self.tcp).poll_write_vectored(self.cx, bufs))
    }

    fn flush(&mut self) -> io::Result<()> {
        poll_io(Pin::new(&mut *self.tcp).poll_flush(self.cx))
    }
}

fn poll_io<T>(result: Poll<io::Result<T>>) -> io::Result<T> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
    }
}

fn io_poll<T>(result: io::Result<T>) -> Poll<io::Result<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        result => Poll::Ready(result),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    use tokio_rustls::TlsAcceptor;
    use xudao_common::vless::VlessTlsProfile;

    use super::*;
    use crate::profile_tls::connect_profile;

    #[tokio::test]
    async fn vision_switches_independently_and_preserves_bytes_at_the_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let (tls_reply_received, tls_reply) = oneshot::channel();

        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
                .unwrap();
            let (tcp, connection) = tls.get_mut();
            connection.writer().write_all(b"directbuffered").unwrap();
            let mut combined = Vec::new();
            while connection.wants_write() {
                connection.write_tls(&mut combined).unwrap();
            }
            combined.extend_from_slice(b"raw-read");
            tcp.write_all(&combined).await.unwrap();

            let mut before = [0; 6];
            tls.read_exact(&mut before).await.unwrap();
            assert_eq!(&before, b"before");
            tls_reply_received.send(()).unwrap();

            let (mut tcp, mut connection) = tls.into_inner();
            let mut header = [0; RECORD_HEADER_LEN];
            tcp.read_exact(&mut header).await.unwrap();
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut record = header.to_vec();
            record.resize(RECORD_HEADER_LEN + len, 0);
            tcp.read_exact(&mut record[RECORD_HEADER_LEN..])
                .await
                .unwrap();
            connection.read_tls(&mut record.as_slice()).unwrap();
            connection.process_new_packets().unwrap();
            let mut buffered = [0; 8];
            connection.reader().read_exact(&mut buffered).unwrap();
            assert_eq!(&buffered, b"last-tls");
            let mut raw = [0; 9];
            tcp.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"raw-write");
        };
        let client = async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut stream =
                connect_profile(tcp, "localhost", &VlessTlsProfile::Default, true, false)
                    .await
                    .unwrap();
            let mut command = [0; 6];
            stream.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"direct");
            stream.enable_raw_read().unwrap();
            let mut body = [0; 16];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"bufferedraw-read");
            stream.write_all(b"before").await.unwrap();
            stream.flush().await.unwrap();
            tls_reply.await.unwrap();

            // Simulate a final TLS write still queued under socket backpressure.
            stream.tls.writer().write_all(b"last-tls").unwrap();
            stream.enable_raw_write().unwrap();
            stream.write_all(b"raw-write").await.unwrap();
            stream.flush().await.unwrap();
        };

        timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }
}
