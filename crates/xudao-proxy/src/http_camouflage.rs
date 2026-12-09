use std::io::{self, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use http::header::{HeaderName, HeaderValue, USER_AGENT};
use rand::seq::SliceRandom;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use xudao_common::http_transport::{HttpCamouflageOptions, MAX_HEADER_LIST_BYTES, parse_authority};

use crate::BoxedStream;
use crate::error::{ProxyError, Result};
use crate::http::status_code;

pub(crate) async fn connect(
    mut stream: BoxedStream,
    options: &HttpCamouflageOptions,
    server: &str,
    handshake: &[u8],
) -> Result<BoxedStream> {
    let head = request_head(options, server, handshake.len())?;
    stream.write_all(&head).await?;
    stream.write_all(handshake).await?;
    stream.flush().await?;
    Ok(Box::new(CamouflageStream {
        stream: BufReader::new(stream),
        head: Some(Vec::new()),
    }))
}

fn request_head(options: &HttpCamouflageOptions, server: &str, length: usize) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let path = options
        .paths()
        .choose(&mut rng)
        .ok_or_else(|| ProxyError::Protocol("HTTP camouflage requires at least one path".into()))?;
    let host = match options.hosts().choose(&mut rng) {
        Some(host) => host.clone(),
        None => {
            let host = if server.contains(':') && !server.starts_with('[') {
                format!("[{server}]")
            } else {
                server.to_string()
            };
            parse_authority(&host).map_err(ProxyError::Protocol)?
        }
    };
    let mut head = Vec::with_capacity(256);
    write!(
        head,
        "{} {path} HTTP/1.1\r\nHost: {host}\r\n",
        options.method()
    )?;
    if !options.headers().any(|(name, _)| name == USER_AGENT) {
        head.extend_from_slice(b"User-Agent: Go-http-client/1.1\r\n");
    }
    write!(head, "Content-Length: {length}\r\n")?;
    for (name, values) in options.headers() {
        if let Some(value) = values.choose(&mut rng) {
            // An explicitly empty User-Agent suppresses Go's default header.
            if name == USER_AGENT && value.is_empty() {
                continue;
            }
            write!(head, "{name}: ")?;
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
    }
    head.extend_from_slice(b"\r\n");
    Ok(head)
}

struct CamouflageStream {
    stream: BufReader<BoxedStream>,
    head: Option<Vec<u8>>,
}

impl CamouflageStream {
    fn poll_response_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(head) = &mut self.head {
            let available = ready!(Pin::new(&mut self.stream).poll_fill_buf(cx))?;
            if available.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP camouflage response head",
                )));
            }
            let previous_len = head.len();
            let count = available
                .len()
                .min(MAX_HEADER_LIST_BYTES as usize - previous_len);
            head.extend_from_slice(&available[..count]);
            let scan = previous_len.saturating_sub(2);
            if let Some(end) = response_end(&head[scan..]) {
                validate_response_head(&head[..scan + end])?;
                Pin::new(&mut self.stream).consume(scan + end - previous_len);
                self.head = None;
                break;
            }
            if head.len() == MAX_HEADER_LIST_BYTES as usize {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP camouflage response head exceeds 16 KiB",
                )));
            }
            Pin::new(&mut self.stream).consume(count);
        }
        Poll::Ready(Ok(()))
    }
}

fn response_end(data: &[u8]) -> Option<usize> {
    for (index, byte) in data.iter().enumerate() {
        if *byte == b'\n' {
            let rest = &data[index + 1..];
            if rest.starts_with(b"\r\n") {
                return Some(index + 3);
            }
            if rest.starts_with(b"\n") {
                return Some(index + 2);
            }
        }
    }
    None
}

fn validate_response_head(head: &[u8]) -> io::Result<()> {
    let mut lines = head.split(|byte| *byte == b'\n');
    if lines.next().and_then(status_code).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP camouflage response status line",
        ));
    }
    let mut saw_header = false;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let valid = if line.starts_with(b" ") || line.starts_with(b"\t") {
            saw_header && HeaderValue::from_bytes(line).is_ok()
        } else if let Some(colon) = line.iter().position(|byte| *byte == b':') {
            saw_header = true;
            HeaderName::from_bytes(&line[..colon]).is_ok()
                && HeaderValue::from_bytes(&line[colon + 1..]).is_ok()
        } else {
            false
        };
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP camouflage response header",
            ));
        }
    }
    Ok(())
}

impl AsyncRead for CamouflageStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_response_head(cx))?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for CamouflageStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
