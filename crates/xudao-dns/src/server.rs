use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::domain_map::DomainMap;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid DNS message: {0}")]
    Invalid(String),
    #[error("DNS upstream error: {0}")]
    Resolve(String),
    #[error("unsupported DNS upstream: {0}")]
    Unsupported(String),
    #[error("DNS listen port must not be zero")]
    ZeroPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    Udp(SocketAddr),
    Tcp(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct Options {
    pub listen: SocketAddr,
    pub upstreams: Vec<Upstream>,
    pub mark: Option<u32>,
}

pub struct DnsService {
    listen: SocketAddr,
    handles: Vec<JoinHandle<()>>,
}

impl DnsService {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen
    }
}

impl Drop for DnsService {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

pub async fn start(options: Options, map: Arc<DomainMap>) -> Result<DnsService, DnsError> {
    if options.listen.port() == 0 {
        return Err(DnsError::ZeroPort);
    }
    if options.upstreams.is_empty() {
        return Err(DnsError::Unsupported(
            "at least one DNS upstream is required".to_string(),
        ));
    }

    let udp = Arc::new(UdpSocket::bind(options.listen).await?);
    let tcp = TcpListener::bind(options.listen).await?;
    let listen = udp.local_addr()?;
    let options = Arc::new(options);
    let semaphore = Arc::new(Semaphore::new(256));

    let udp_handle = tokio::spawn(udp_loop(
        Arc::clone(&udp),
        Arc::clone(&options),
        Arc::clone(&map),
        Arc::clone(&semaphore),
    ));
    let tcp_handle = tokio::spawn(tcp_loop(tcp, options, map, semaphore));

    Ok(DnsService {
        listen,
        handles: vec![udp_handle, tcp_handle],
    })
}

async fn udp_loop(
    socket: Arc<UdpSocket>,
    options: Arc<Options>,
    map: Arc<DomainMap>,
    semaphore: Arc<Semaphore>,
) {
    let mut buffer = vec![0u8; 65_535];
    loop {
        let (length, peer) = match socket.recv_from(&mut buffer).await {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "DNS UDP receive failed");
                continue;
            }
        };
        if length == 0 {
            continue;
        }
        let request = buffer[..length].to_vec();
        let permit = match Arc::clone(&semaphore).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        let socket = Arc::clone(&socket);
        let options = Arc::clone(&options);
        let map = Arc::clone(&map);
        tokio::spawn(async move {
            let _permit = permit;
            match resolve(&request, &options, &map).await {
                Ok(response) => {
                    if let Err(error) = socket.send_to(&response, peer).await {
                        tracing::debug!(%peer, %error, "DNS UDP send failed");
                    }
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "DNS query failed");
                }
            }
        });
    }
}

async fn tcp_loop(
    listener: TcpListener,
    options: Arc<Options>,
    map: Arc<DomainMap>,
    semaphore: Arc<Semaphore>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "DNS TCP accept failed");
                continue;
            }
        };
        let permit = match Arc::clone(&semaphore).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        let options = Arc::clone(&options);
        let map = Arc::clone(&map);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_tcp(stream, &options, &map).await {
                tracing::debug!(%peer, %error, "DNS TCP query failed");
            }
        });
    }
}

async fn handle_tcp(
    mut stream: TcpStream,
    options: &Options,
    map: &DomainMap,
) -> Result<(), DnsError> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 {
        return Err(DnsError::Invalid("empty DNS TCP message".to_string()));
    }
    let mut request = vec![0u8; length];
    stream.read_exact(&mut request).await?;

    let response = resolve(&request, options, map).await?;
    if response.len() > u16::MAX as usize {
        return Err(DnsError::Invalid(
            "DNS TCP response is larger than 65535 bytes".to_string(),
        ));
    }
    stream
        .write_all(&(response.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(&response).await?;
    Ok(())
}

async fn resolve(request: &[u8], options: &Options, map: &DomainMap) -> Result<Vec<u8>, DnsError> {
    let message =
        Message::from_vec(request).map_err(|error| DnsError::Invalid(error.to_string()))?;
    if message.queries.is_empty() {
        return Err(DnsError::Invalid("DNS request has no query".to_string()));
    }

    let mut last_error = None;
    for upstream in &options.upstreams {
        match query_upstream(*upstream, request, options.mark).await {
            Ok(response) => {
                record_answers(&response, map);
                return Ok(response);
            }
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error
        .unwrap_or_else(|| DnsError::Unsupported("no DNS upstreams are configured".to_string())))
}

fn record_answers(response: &[u8], map: &DomainMap) {
    let Ok(message) = Message::from_vec(response) else {
        return;
    };
    for record in &message.answers {
        let domain = record.name.to_utf8();
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        let address = match &record.data {
            RData::A(address) => IpAddr::V4(address.0),
            RData::AAAA(address) => IpAddr::V6(address.0),
            _ => continue,
        };
        map.insert(address, domain, record.ttl);
    }
    map.gc();
}

async fn query_upstream(
    upstream: Upstream,
    request: &[u8],
    mark: Option<u32>,
) -> Result<Vec<u8>, DnsError> {
    match upstream {
        Upstream::Udp(address) => {
            let response = query_udp(address, request, mark).await?;
            if is_truncated(&response) {
                query_tcp(address, request, mark).await
            } else {
                Ok(response)
            }
        }
        Upstream::Tcp(address) => query_tcp(address, request, mark).await,
    }
}

fn is_truncated(response: &[u8]) -> bool {
    response.len() >= 4 && response[2] & 0x02 != 0
}

async fn query_udp(
    upstream: SocketAddr,
    request: &[u8],
    mark: Option<u32>,
) -> Result<Vec<u8>, DnsError> {
    let socket = Socket::new(
        Domain::for_address(upstream),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }

    let bind_address = if upstream.is_ipv4() {
        SocketAddr::from(([0u8; 4], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    socket.bind(&bind_address.into())?;
    socket.connect(&upstream.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    let socket = UdpSocket::from_std(std_socket)?;

    socket.send(request).await?;
    let mut buffer = vec![0u8; 65_535];
    let length = timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .map_err(|_| DnsError::Resolve(format!("timeout querying {upstream}")))??;
    if length == 0 {
        return Err(DnsError::Resolve(format!("empty response from {upstream}")));
    }
    buffer.truncate(length);
    Ok(buffer)
}

pub fn parse_upstreams(values: &[String]) -> Result<Vec<Upstream>, DnsError> {
    if values.is_empty() {
        return Ok(vec![
            Upstream::Udp(SocketAddr::from(([1u8, 1, 1, 1], 53))),
            Upstream::Udp(SocketAddr::from(([8u8, 8, 8, 8], 53))),
        ]);
    }

    let mut upstreams = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let (tcp, value) = if let Some(rest) = value.strip_prefix("udp://") {
            (false, rest)
        } else if let Some(rest) = value.strip_prefix("tcp://") {
            (true, rest)
        } else if value.starts_with("tls://")
            || value.starts_with("https://")
            || value.starts_with("quic://")
        {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` is not implemented yet; use udp:// or tcp://"
            )));
        } else {
            (false, value)
        };

        let address = if let Ok(address) = value.parse::<SocketAddr>() {
            address
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` must be an IP address"
            )));
        };
        upstreams.push(if tcp {
            Upstream::Tcp(address)
        } else {
            Upstream::Udp(address)
        });
    }

    if upstreams.is_empty() {
        return Err(DnsError::Unsupported(
            "at least one DNS upstream is required".to_string(),
        ));
    }
    Ok(upstreams)
}

async fn query_tcp(
    address: SocketAddr,
    request: &[u8],
    mark: Option<u32>,
) -> Result<Vec<u8>, DnsError> {
    if request.len() > u16::MAX as usize {
        return Err(DnsError::Invalid(
            "DNS request is larger than 65535 bytes".to_string(),
        ));
    }

    let query = async {
        let mut stream = connect_tcp(address, mark).await?;
        stream
            .write_all(&(request.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(request).await?;

        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let length = u16::from_be_bytes(length) as usize;
        if length == 0 {
            return Err(DnsError::Invalid("empty DNS TCP response".to_string()));
        }
        let mut response = vec![0u8; length];
        stream.read_exact(&mut response).await?;
        Ok::<Vec<u8>, DnsError>(response)
    };

    timeout(Duration::from_secs(5), query)
        .await
        .map_err(|_| DnsError::Resolve(format!("timeout querying {address} over TCP")))?
}

async fn connect_tcp(address: SocketAddr, mark: Option<u32>) -> Result<TcpStream, DnsError> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    match socket.connect(&address.into()) {
        Ok(()) => {}
        Err(error)
            if error.raw_os_error() == Some(libc::EINPROGRESS)
                || error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => return Err(DnsError::Io(error)),
    }
    let stream = TcpStream::from_std(socket.into())?;
    stream.writable().await?;
    if let Some(error) = stream.take_error()? {
        return Err(DnsError::Io(error));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    fn request() -> Vec<u8> {
        let mut query = Message::new(1234, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::A,
        ));
        query.to_vec().expect("query encode")
    }

    fn response_for(request: &[u8], address: [u8; 4], truncated: bool) -> Vec<u8> {
        let request = Message::from_vec(request).expect("request parse");
        let name = request.queries[0].name().clone();
        let mut response = Message::response(request.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        if !truncated {
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A::new(address[0], address[1], address[2], address[3])),
            ));
        }
        let mut bytes = response.to_vec().expect("response encode");
        if truncated {
            bytes[2] |= 0x02;
        }
        bytes
    }

    async fn start_service(upstreams: Vec<Upstream>) -> (DnsService, Arc<DomainMap>) {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        let map = Arc::new(DomainMap::new());
        let service = start(
            Options {
                listen: SocketAddr::from(([127, 0, 0, 1], port)),
                upstreams,
                mark: None,
            },
            Arc::clone(&map),
        )
        .await
        .expect("dns service");
        (service, map)
    }

    async fn query(service: &DnsService) -> Message {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        client
            .send_to(&request(), service.listen_addr())
            .await
            .expect("client send");
        let mut buffer = [0u8; 1500];
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("response timeout")
            .expect("client recv");
        Message::from_vec(&buffer[..length]).expect("response parse")
    }

    #[test]
    fn parses_udp_tcp_and_ipv6_upstreams() {
        let upstreams = parse_upstreams(&[
            "1.1.1.1".to_string(),
            "udp://8.8.8.8:53".to_string(),
            "tcp://9.9.9.9".to_string(),
            "[2001:4860:4860::8888]:53".to_string(),
        ])
        .expect("upstreams");
        assert_eq!(upstreams.len(), 4);
        assert!(matches!(upstreams[0], Upstream::Udp(address) if address.port() == 53));
        assert!(matches!(upstreams[1], Upstream::Udp(address) if address.port() == 53));
        assert!(matches!(
            upstreams[2],
            Upstream::Tcp(address) if address.port() == 53 && address.is_ipv4()
        ));
        assert!(matches!(upstreams[3], Upstream::Udp(address) if address.is_ipv6()));
    }

    #[test]
    fn rejects_unimplemented_upstreams() {
        assert!(parse_upstreams(&["https://dns.google/dns-query".to_string()]).is_err());
        assert!(parse_upstreams(&["tls://1.1.1.1".to_string()]).is_err());
        assert!(parse_upstreams(&["quic://1.1.1.1".to_string()]).is_err());
    }

    #[tokio::test]
    async fn forwards_queries_and_records_answers() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream bind");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = upstream
                .recv_from(&mut buffer)
                .await
                .expect("upstream recv");
            let response = response_for(&buffer[..length], [192, 0, 2, 7], false);
            upstream
                .send_to(&response, peer)
                .await
                .expect("upstream send");
        });

        let (service, map) = start_service(vec![Upstream::Udp(upstream_addr)]).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            map.lookup(&"192.0.2.7".parse().expect("ip")).as_deref(),
            Some("example.com")
        );

        drop(service);
        upstream_task.await.expect("upstream task");
    }

    #[tokio::test]
    async fn forwards_queries_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp bind");
        let upstream_addr = listener.local_addr().expect("tcp addr");
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .await
                .expect("request length");
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut request).await.expect("request");
            let response = response_for(&request, [192, 0, 2, 8], false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("response length");
            stream.write_all(&response).await.expect("response");
        });

        let (service, _) = start_service(vec![Upstream::Tcp(upstream_addr)]).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);

        drop(service);
        upstream_task.await.expect("upstream task");
    }

    #[tokio::test]
    async fn retries_truncated_udp_over_tcp() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("udp bind");
        let upstream_addr = udp.local_addr().expect("udp addr");
        let tcp = TcpListener::bind(upstream_addr).await.expect("tcp bind");

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = udp.recv_from(&mut buffer).await.expect("udp recv");
            let response = response_for(&buffer[..length], [192, 0, 2, 9], true);
            udp.send_to(&response, peer).await.expect("udp send");
        });
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.expect("tcp accept");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .await
                .expect("request length");
            let mut request = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut request).await.expect("request");
            let response = response_for(&request, [192, 0, 2, 9], false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("response length");
            stream.write_all(&response).await.expect("response");
        });

        let (service, _) = start_service(vec![Upstream::Udp(upstream_addr)]).await;
        let response = query(&service).await;
        assert_eq!(response.answers.len(), 1);

        drop(service);
        udp_task.await.expect("udp task");
        tcp_task.await.expect("tcp task");
    }
}
