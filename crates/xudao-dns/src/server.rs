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

#[derive(Debug, Clone)]
pub struct Options {
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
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

pub fn parse_upstreams(values: &[String]) -> Result<Vec<SocketAddr>, DnsError> {
    if values.is_empty() {
        return Ok(vec![
            SocketAddr::from(([1u8, 1, 1, 1], 53)),
            SocketAddr::from(([8u8, 8, 8, 8], 53)),
        ]);
    }

    let mut upstreams = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let value = value.strip_prefix("udp://").unwrap_or(value);
        if value.starts_with("tcp://")
            || value.starts_with("tls://")
            || value.starts_with("https://")
            || value.starts_with("quic://")
        {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` is not a plain UDP endpoint"
            )));
        }

        let address = if let Ok(address) = value.parse::<SocketAddr>() {
            address
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            return Err(DnsError::Unsupported(format!(
                "DNS upstream `{value}` must be an IP address"
            )));
        };
        upstreams.push(address);
    }

    if upstreams.is_empty() {
        return Err(DnsError::Unsupported(
            "at least one DNS upstream is required".to_string(),
        ));
    }
    Ok(upstreams)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_ipv6_upstreams() {
        let upstreams = parse_upstreams(&[
            "1.1.1.1".to_string(),
            "udp://8.8.8.8:53".to_string(),
            "[2001:4860:4860::8888]:53".to_string(),
        ])
        .expect("upstreams");
        assert_eq!(upstreams.len(), 3);
        assert_eq!(upstreams[0].port(), 53);
    }

    #[test]
    fn rejects_doh_upstreams() {
        assert!(parse_upstreams(&["https://dns.google/dns-query".to_string()]).is_err());
    }

    #[tokio::test]
    async fn forwards_queries_and_records_answers() {
        use hickory_proto::op::{OpCode, Query};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{Name, RData, Record, RecordType};

        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream bind");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = upstream
                .recv_from(&mut buffer)
                .await
                .expect("upstream recv");
            let request = Message::from_vec(&buffer[..length]).expect("request parse");
            let name = request.queries[0].name().clone();
            let mut response = Message::response(request.id, OpCode::Query);
            response.add_query(request.queries[0].clone());
            response.add_answer(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, 7))));
            upstream
                .send_to(&response.to_vec().expect("response encode"), peer)
                .await
                .expect("upstream send");
        });

        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);

        let map = Arc::new(DomainMap::new());
        let service = start(
            Options {
                listen: SocketAddr::from(([127, 0, 0, 1], port)),
                upstreams: vec![upstream_addr],
                mark: None,
            },
            Arc::clone(&map),
        )
        .await
        .expect("dns service");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let mut query = Message::new(1234, hickory_proto::op::MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::A,
        ));
        client
            .send_to(
                &query.to_vec().expect("query encode"),
                service.listen_addr(),
            )
            .await
            .expect("client send");

        let mut buffer = [0u8; 1500];
        let (length, _) = client.recv_from(&mut buffer).await.expect("client recv");
        let response = Message::from_vec(&buffer[..length]).expect("response parse");
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            map.lookup(&"192.0.2.7".parse().expect("ip")).as_deref(),
            Some("example.com")
        );

        drop(service);
        upstream_task.await.expect("upstream task");
    }
}
