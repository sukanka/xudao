use std::fmt::{self, Write};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Json;
use hickory_proto::op::{Edns, Message};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};

use super::{ApiState, authorize, authorize_flush};

pub(super) const MAX_CONCURRENT_QUERIES: usize = 16;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_QUERY_BYTES: usize = 1024;

type Error = (StatusCode, Json<Value>);

fn error(status: StatusCode, code: &'static str, message: &'static str) -> Error {
    (status, Json(json!({ "code": code, "message": message })))
}

pub(super) async fn query(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, Error> {
    authorize(&state, &headers)
        .map_err(|status| error(status, "E_API_UNAUTHORIZED", "Unauthorized"))?;
    super::authorize_browser_origin(&state, &headers)
        .map_err(|status| error(status, "E_API_FORBIDDEN", "Origin is not allowed"))?;
    let resolver = state.engine.enabled_dns_resolver().ok_or_else(|| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_DNS_DISABLED",
            "DNS section is disabled",
        )
    })?;
    let (name, qtype) = question(&uri)?;
    let _permit = state.dns_queries.try_acquire().map_err(|_| {
        error(
            StatusCode::TOO_MANY_REQUESTS,
            "E_DNS_BUSY",
            "Too many concurrent DNS queries",
        )
    })?;
    let reply = tokio::time::timeout(QUERY_TIMEOUT, resolver.exchange(name, qtype))
        .await
        .map_err(|_| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "E_DNS_TIMEOUT",
                "DNS query timed out",
            )
        })?
        .map_err(|cause| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                cause.code(),
                "DNS exchange failed",
            )
        })?;
    response_json(reply).map(Json).map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "E_DNS_INVALID",
            "Invalid DNS response data",
        )
    })
}

fn question(uri: &Uri) -> Result<(Name, RecordType), Error> {
    let bad_request = StatusCode::BAD_REQUEST;
    if uri.query().is_some_and(|raw| raw.len() > MAX_QUERY_BYTES) {
        return Err(error(
            bad_request,
            "E_DNS_QUERY",
            "DNS query string is too long",
        ));
    }
    let Query(params) = Query::<Vec<(String, String)>>::try_from_uri(uri)
        .map_err(|_| error(bad_request, "E_DNS_QUERY", "Invalid DNS query string"))?;
    let first = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    };
    let kind = first("type").unwrap_or("A");
    let qtype =
        query_type(kind).ok_or_else(|| error(bad_request, "E_DNS_TYPE", "invalid query type"))?;
    let text = first("name").unwrap_or(".");
    let invalid_name = || error(bad_request, "E_DNS_NAME", "invalid query name");
    let bare = text.strip_suffix('.').unwrap_or(text);
    if bare.len() > 253
        || !text.is_ascii()
        || text.contains('\\')
        || (text != "."
            && bare
                .split('.')
                .any(|label| label.is_empty() || label.len() > 63))
    {
        return Err(invalid_name());
    }
    let mut name = Name::from_ascii(text).map_err(|_| invalid_name())?;
    name.set_fqdn(true);
    Ok((name, qtype))
}

fn query_type(mnemonic: &str) -> Option<RecordType> {
    if mnemonic.len() > 16 || matches!(mnemonic, "*" | "ANAME") {
        return None;
    }
    // Additional mnemonics in mihomo v1.19.34's miekg/dns StringToType table.
    // Hickory can exchange their numeric wire types even without an RDATA decoder.
    const EXTRA: &[(&str, u16)] = &[
        ("None", 0),
        ("MD", 3),
        ("MF", 4),
        ("MB", 7),
        ("MG", 8),
        ("MR", 9),
        ("MINFO", 14),
        ("RP", 17),
        ("AFSDB", 18),
        ("X25", 19),
        ("ISDN", 20),
        ("RT", 21),
        ("NSAP-PTR", 23),
        ("PX", 26),
        ("GPOS", 27),
        ("LOC", 29),
        ("NXT", 30),
        ("EID", 31),
        ("NIMLOC", 32),
        ("ATMA", 34),
        ("KX", 36),
        ("OPT", 41),
        ("APL", 42),
        ("IPSECKEY", 45),
        ("DHCID", 49),
        ("HIP", 55),
        ("NINFO", 56),
        ("RKEY", 57),
        ("TALINK", 58),
        ("ZONEMD", 63),
        ("SPF", 99),
        ("UINFO", 100),
        ("UID", 101),
        ("GID", 102),
        ("UNSPEC", 103),
        ("NID", 104),
        ("L32", 105),
        ("L64", 106),
        ("LP", 107),
        ("EUI48", 108),
        ("EUI64", 109),
        ("TKEY", 249),
        ("IXFR", 251),
        ("MAILB", 253),
        ("MAILA", 254),
        ("URI", 256),
        ("AVC", 258),
        ("AMTRELAY", 260),
        ("TA", 32768),
        ("DLV", 32769),
        ("Reserved", 65535),
    ];
    mnemonic.parse().ok().or_else(|| {
        EXTRA
            .iter()
            .find(|(name, _)| *name == mnemonic)
            .map(|&(_, code)| RecordType::from(code))
    })
}

fn response_json(mut message: Message) -> Result<Value, fmt::Error> {
    let header = message.metadata;
    let questions: Vec<_> = message.queries.iter().map(|q| json!({
        "Name": q.name().to_ascii(), "Qtype": u16::from(q.query_type), "Qclass": u16::from(q.query_class),
    })).collect();
    let mut result = json!({
        "Status": u16::from(header.response_code), "Question": questions,
        "TC": header.truncation, "RD": header.recursion_desired, "RA": header.recursion_available,
        "AD": header.authentic_data, "CD": header.checking_disabled,
    });
    // Hickory extracts OPT and TSIG from the additional section when decoding.
    if let Some(edns) = &message.edns {
        message.additionals.push(Record::from(edns));
    }
    if let Some(signature) = message.signature {
        message.additionals.push(signature.into_record_of_rdata());
    }
    for (section, records) in [
        ("Answer", message.answers),
        ("Authority", message.authorities),
        ("Additional", message.additionals),
    ] {
        if !records.is_empty() {
            result[section] =
                Value::Array(records.iter().map(record_json).collect::<Result<_, _>>()?);
        }
    }
    Ok(result)
}

fn record_json(record: &Record) -> Result<Value, fmt::Error> {
    let mut data = String::new();
    match &record.data {
        RData::TXT(txt) => {
            // DNS presentation format preserves character-string boundaries and arbitrary octets.
            for (i, part) in txt.txt_data.iter().enumerate() {
                if i != 0 {
                    data.push(' ');
                }
                data.push('"');
                for &b in part.iter() {
                    match b {
                        b'"' | b'\\' => {
                            data.push('\\');
                            data.push(char::from(b));
                        }
                        b' '..=b'~' => data.push(char::from(b)),
                        _ => write!(data, "\\{b:03}")?,
                    }
                }
                data.push('"');
            }
        }
        RData::OPT(_) => write!(data, "{}", Edns::from(record))?,
        RData::Unknown { rdata, .. } => {
            write!(data, "\\# {}", rdata.anything.len())?;
            if !rdata.anything.is_empty() {
                data.push(' ');
            }
            for byte in &rdata.anything {
                write!(data, "{byte:02x}")?;
            }
        }
        other => write!(data, "{other}")?,
    }
    Ok(
        json!({ "name": record.name.to_ascii(), "type": u16::from(record.record_type()), "TTL": record.ttl, "data": data }),
    )
}

pub(super) async fn flush(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    authorize_flush(&state, &headers)?;
    state.engine.flush_dns_cache().map_err(|cause| {
        tracing::error!(code = cause.code(), "DNS cache flush failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(StatusCode::NO_CONTENT)
}
