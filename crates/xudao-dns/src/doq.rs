use std::io;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType};
use quinn::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::DnsError;

const DNS_HEADER_LEN: usize = 12;
const MAX_MESSAGE_LEN: usize = u16::MAX as usize;
const MAX_FRAME_LEN: u32 = u16::MAX as u32 + 2;
pub(crate) const NO_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0);
pub(crate) const PROTOCOL_ERROR: quinn::VarInt = quinn::VarInt::from_u32(2);

pub(crate) fn client_config(
    tls: Arc<rustls::ClientConfig>,
) -> Result<quinn::ClientConfig, NoInitialCipherSuite> {
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0u8.into())
        .max_concurrent_uni_streams(0u8.into())
        .stream_receive_window(MAX_FRAME_LEN.into())
        .receive_window(MAX_FRAME_LEN.into())
        .send_window(u64::from(MAX_FRAME_LEN))
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

pub(crate) async fn exchange(
    connection: &quinn::Connection,
    request: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let frame = encode_request(request)?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| DnsError::Resolve(format!("opening DoQ stream failed: {error}")))?;
    send.write_all(&frame)
        .await
        .map_err(|error| DnsError::Resolve(format!("writing DoQ query failed: {error}")))?;
    send.finish()
        .map_err(|error| DnsError::Resolve(format!("finishing DoQ query failed: {error}")))?;
    read_response(&mut recv, request).await
}

fn encode_request(request: &[u8]) -> Result<Vec<u8>, DnsError> {
    if !(DNS_HEADER_LEN..=MAX_MESSAGE_LEN).contains(&request.len()) {
        return Err(DnsError::Invalid(format!(
            "DoQ request length must be between {DNS_HEADER_LEN} and {MAX_MESSAGE_LEN} bytes"
        )));
    }
    let mut frame = Vec::with_capacity(request.len() + 2);
    frame.extend_from_slice(&(request.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&request[2..]);
    Ok(frame)
}

async fn read_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    request: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let length = stream.read_u16().await.map_err(frame_read_error)? as usize;
    if length < DNS_HEADER_LEN {
        return Err(DnsError::Invalid(format!(
            "invalid DoQ response length {length}"
        )));
    }
    let mut response = vec![0u8; length];
    stream
        .read_exact(&mut response)
        .await
        .map_err(frame_read_error)?;
    if response[..2] != [0, 0] {
        return Err(DnsError::Invalid(
            "DoQ response ID must be zero".to_string(),
        ));
    }

    let query = Message::from_vec(request).map_err(|error| DnsError::Invalid(error.to_string()))?;
    let reply =
        Message::from_vec(&response).map_err(|error| DnsError::Invalid(error.to_string()))?;
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != query.metadata.op_code
        || reply.queries != query.queries
    {
        return Err(DnsError::Invalid(
            "DoQ response does not match the query".to_string(),
        ));
    }
    if stream.read(&mut [0]).await? != 0 {
        return Err(DnsError::Invalid(
            "trailing data after DoQ response".to_string(),
        ));
    }
    // The stream identifies the transaction on the wire. Restore the caller's
    // ID for the resolver's normal response handling and the downstream client.
    response[..2].copy_from_slice(&query.metadata.id.to_be_bytes());
    Ok(response)
}

fn frame_read_error(error: io::Error) -> DnsError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        DnsError::Invalid("truncated DoQ response frame".to_string())
    } else {
        DnsError::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};

    fn message(id: u16, kind: MessageType, name: &str) -> Vec<u8> {
        let mut message = Message::new(id, kind, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii(name).expect("name"),
            RecordType::A,
        ));
        message.to_vec().expect("DNS message")
    }

    fn frame(message: &[u8]) -> Vec<u8> {
        [(message.len() as u16).to_be_bytes().as_slice(), message].concat()
    }

    #[test]
    fn frames_queries_with_a_zero_id_and_bounded_length() {
        let query = message(0x1234, MessageType::Query, "example.test.");
        let encoded = encode_request(&query).expect("frame");
        assert_eq!(&encoded[..2], &(query.len() as u16).to_be_bytes());
        assert_eq!(&encoded[2..4], &[0, 0]);
        assert_eq!(&encoded[4..], &query[2..]);
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert!(encode_request(&[0; DNS_HEADER_LEN - 1]).is_err());
        assert!(encode_request(&vec![0; MAX_MESSAGE_LEN + 1]).is_err());
        assert_eq!(
            encode_request(&vec![0; MAX_MESSAGE_LEN])
                .expect("maximum frame")
                .len(),
            MAX_MESSAGE_LEN + 2
        );
    }

    #[tokio::test]
    async fn restores_the_query_id_only_for_a_matching_complete_response() {
        let query = message(0x1234, MessageType::Query, "example.test.");
        let response = message(0, MessageType::Response, "example.test.");
        let wire = frame(&response);
        let result = read_response(&mut wire.as_slice(), &query)
            .await
            .expect("reply");
        assert_eq!(&result[..2], &[0x12, 0x34]);
        assert_eq!(&result[2..], &response[2..]);

        for invalid in [
            frame(&message(1, MessageType::Response, "example.test.")),
            frame(&message(0, MessageType::Response, "wrong.test.")),
            frame(&message(0, MessageType::Query, "example.test.")),
            [wire.as_slice(), wire.as_slice()].concat(),
            wire[..wire.len() - 1].to_vec(),
            vec![0, 0],
            vec![0],
        ] {
            assert!(matches!(
                read_response(&mut invalid.as_slice(), &query).await,
                Err(DnsError::Invalid(_))
            ));
        }
    }
}
