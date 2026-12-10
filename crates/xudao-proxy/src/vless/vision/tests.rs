use std::future::poll_fn;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const UUID: [u8; 16] = [0x42; 16];

struct FragmentedTls {
    io: DuplexStream,
    tls_bytes_remaining: Option<usize>,
    raw_read: bool,
    raw_write: bool,
    flushed: bool,
}

impl FragmentedTls {
    fn new(io: DuplexStream, tls_bytes_remaining: Option<usize>) -> Self {
        Self {
            io,
            tls_bytes_remaining,
            raw_read: false,
            raw_write: false,
            flushed: false,
        }
    }
}

impl AsyncRead for FragmentedTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let limit = output.remaining().min(3);
        if !self.raw_read
            && let Some(remaining) = self.tls_bytes_remaining
        {
            assert!(
                output.remaining() <= remaining,
                "read attempted to cross raw boundary"
            );
        }
        let slice = output.initialize_unfilled_to(limit);
        let read = ready!(poll_read_slice(&mut self.io, cx, slice))?;
        output.advance(read);
        if !self.raw_read
            && let Some(remaining) = &mut self.tls_bytes_remaining
        {
            *remaining -= read;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FragmentedTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wrote = ready!(Pin::new(&mut self.io).poll_write(cx, &bytes[..bytes.len().min(7)]))?;
        self.flushed = false;
        Poll::Ready(Ok(wrote))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl RawSwitch for FragmentedTls {
    fn enable_raw_read(&mut self) -> io::Result<()> {
        assert_eq!(self.tls_bytes_remaining, Some(0));
        assert!(!self.raw_read);
        self.raw_read = true;
        Ok(())
    }

    fn enable_raw_write(&mut self) -> io::Result<()> {
        assert!(self.flushed);
        assert!(!self.raw_write);
        self.raw_write = true;
        Ok(())
    }
}

fn append_peer_frame(
    bytes: &mut Vec<u8>,
    first: bool,
    command: Command,
    content: &[u8],
    padding: u16,
) {
    if first {
        bytes.extend_from_slice(&UUID);
    }
    bytes.push(command as u8);
    bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&padding.to_be_bytes());
    bytes.extend_from_slice(content);
    bytes.resize(bytes.len() + usize::from(padding), 0xa5);
}

async fn read_frame(peer: &mut DuplexStream) -> (Command, Vec<u8>) {
    let command = Command::try_from(peer.read_u8().await.unwrap()).unwrap();
    let content = usize::from(peer.read_u16().await.unwrap());
    let padding = usize::from(peer.read_u16().await.unwrap());
    assert!(content + padding + FRAME_HEADER_LEN <= FRAME_LIMIT);
    let mut bytes = vec![0; content + padding];
    peer.read_exact(&mut bytes).await.unwrap();
    bytes.truncate(content);
    (command, bytes)
}

fn tls_record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut record = vec![kind, 3, 3];
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

fn server_hello(cipher: u8) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0x13, cipher, 0]); // empty session ID, cipher, no compression
    body.extend([0, 6, 0, 0x2b, 0, 2, 3, 4]); // TLS 1.3 supported_versions
    let mut handshake = vec![2, 0, 0, body.len() as u8];
    handshake.extend(body);
    handshake
}

#[test]
fn initial_frame_pads_without_sending_application_data() {
    let mut bytes = Vec::new();
    append_initial_frame(&mut bytes, &UUID);
    assert_eq!(&bytes[..UUID_LEN], &UUID);
    assert_eq!(&bytes[UUID_LEN..UUID_LEN + 3], &[0, 0, 0]);
    let padding = usize::from(u16::from_be_bytes([bytes[19], bytes[20]]));
    assert!((900..1400).contains(&padding));
    assert_eq!(bytes.len(), FIRST_HEADER_LEN + padding);
}

#[tokio::test]
async fn split_response_header_and_padding_end_keep_outer_tls() {
    let (io, mut peer) = tokio::io::duplex(11);
    let mut vision = VisionStream::new(FragmentedTls::new(io, None), UUID);
    let mut bytes = vec![0, 3, 1, 2, 3]; // VLESS response with addons
    append_peer_frame(&mut bytes, true, Command::Continue, b"hello ", 256);
    append_peer_frame(&mut bytes, false, Command::Continue, b"", 0);
    append_peer_frame(&mut bytes, false, Command::End, b"world", 19);
    bytes.extend_from_slice(b" and after");

    let (written, read) = tokio::join!(
        async {
            peer.write_all(&bytes).await?;
            peer.shutdown().await
        },
        async {
            let mut output = Vec::new();
            vision.read_to_end(&mut output).await?;
            Ok::<_, io::Error>(output)
        },
    );
    written.unwrap();
    assert_eq!(read.unwrap(), b"hello world and after");
    assert!(!vision.inner.raw_read);
    assert!(!vision.inner.raw_write);
}

#[tokio::test]
async fn split_tls_records_switch_each_direction_after_its_direct_frame() {
    let (io, mut peer) = tokio::io::duplex(31);
    let hello = server_hello(1);
    // Split the handshake header across inner records, then split it again
    // across Vision frames and transport reads.
    let mut records = tls_record(22, &hello[..3]);
    records.extend(tls_record(22, &hello[3..]));
    let mut bytes = vec![0, 0];
    append_peer_frame(&mut bytes, true, Command::Continue, &records[..7], 9);
    append_peer_frame(&mut bytes, false, Command::Direct, &records[7..], 45);
    let tls_bytes = bytes.len();
    bytes.extend(b"raw-server");
    let mut vision = VisionStream::new(FragmentedTls::new(io, Some(tls_bytes)), UUID);

    let mut output = vec![0; records.len() + b"raw-server".len()];
    let (write, read) = tokio::join!(peer.write_all(&bytes), vision.read_exact(&mut output));
    write.unwrap();
    read.unwrap();
    records.extend(b"raw-server");
    assert_eq!(output, records);
    assert!(vision.inner.raw_read);
    assert!(!vision.inner.raw_write);

    let client_hello = tls_record(22, &[1, 0, 0, 0]);
    let app_data = tls_record(23, &vec![0x55; CONTENT_LIMIT + 18]);
    let raw_tail = tls_record(23, b"raw-client");
    let ((), ()) = tokio::join!(
        async {
            vision.write_all(&client_hello[..3]).await.unwrap();
            vision.write_all(&client_hello[3..]).await.unwrap();
            vision.write_all(&app_data[..2]).await.unwrap();
            vision
                .write_all(&[&app_data[2..], &raw_tail].concat())
                .await
                .unwrap();
            vision.flush().await.unwrap();
        },
        async {
            let mut received = Vec::new();
            loop {
                let (command, content) = read_frame(&mut peer).await;
                received.extend(content);
                if command == Command::Direct {
                    break;
                }
                assert_eq!(command, Command::Continue);
            }
            assert_eq!(received, [&client_hello[..], &app_data].concat());
            let mut observed_raw = vec![0; raw_tail.len()];
            peer.read_exact(&mut observed_raw).await.unwrap();
            assert_eq!(observed_raw, raw_tail);
        }
    );
    assert!(vision.inner.raw_write);
}

#[tokio::test]
async fn a_cancelled_write_does_not_commit_or_acknowledge_the_retried_payload() {
    let (io, mut peer) = tokio::io::duplex(4);
    let mut vision = VisionStream::new(FragmentedTls::new(io, None), UUID);
    assert_eq!(vision.write(b"first").await.unwrap(), 5);
    let mut blocked = Box::pin(vision.write(b"cancelled"));
    assert!(
        poll_fn(|cx| Poll::Ready(blocked.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    drop(blocked);

    let ((), ()) = tokio::join!(
        async {
            vision.write_all(b"ok").await.unwrap();
            vision.flush().await.unwrap();
        },
        async {
            assert_eq!(
                read_frame(&mut peer).await,
                (Command::End, b"first".to_vec())
            );
            let mut output = [0; 2];
            peer.read_exact(&mut output).await.unwrap();
            assert_eq!(&output, b"ok");
        }
    );
    assert!(!vision.inner.raw_write);
}

#[tokio::test]
async fn rejects_unknown_commands_and_truncated_frames() {
    for (bytes, expected) in [
        (
            [&b"\0\0"[..], &UUID, &[3, 0, 0, 0, 0]].concat(),
            io::ErrorKind::InvalidData,
        ),
        (
            [&b"\0\0"[..], &UUID, &[2, 0, 1, 0, 1, b'a']].concat(),
            io::ErrorKind::UnexpectedEof,
        ),
    ] {
        let (io, mut peer) = tokio::io::duplex(32);
        peer.write_all(&bytes).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut vision = VisionStream::new(FragmentedTls::new(io, None), UUID);
        let error = vision.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), expected);
        assert!(!vision.inner.raw_read);
    }
}

#[tokio::test(start_paused = true)]
async fn partial_vless_response_header_times_out() {
    let (io, mut peer) = tokio::io::duplex(8);
    peer.write_all(&[0]).await.unwrap();
    let mut vision = VisionStream::new(FragmentedTls::new(io, None), UUID);
    let error = vision.read_u8().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn unsupported_tls13_cipher_keeps_the_outer_tls_connection() {
    let mut server = ServerHello::new();
    server.observe(&tls_record(22, &server_hello(5)));
    let mut client = ClientTls::new();
    let hello = tls_record(22, &[1, 0, 0, 0]);
    assert_eq!(client.inspect(&hello, server.result()).1, Command::Continue);
    let app = tls_record(23, b"application data");
    assert_eq!(client.inspect(&app, server.result()).1, Command::End);
}
