//! Shared validation for upstream address answers.
//!
//! The same bounded CNAME walk guards address selection on every platform
//! and the Linux-only route-history learning in `evidence`, so an
//! unrelated owner or a conflicting alias can never supply an address.

use super::*;

const MAX_CNAME_HOPS: usize = 16;

/// The sole Internet-class question of a standard A/AAAA request.
pub(super) fn address_question(request: &Message) -> Option<&Query> {
    let [query] = request.queries.as_slice() else {
        return None;
    };
    (request.metadata.op_code == OpCode::Query
        && query.query_class == DNSClass::IN
        && matches!(query.query_type, RecordType::A | RecordType::AAAA))
    .then_some(query)
}

/// Result of walking the alias chain from the echoed question to its owner.
pub(super) enum TerminalAnswer<'a> {
    Address(&'a Name, u32),
    NoData,
    Invalid,
}

/// Walk a bounded alias chain and return the terminal owner.
///
/// Answers may arrive in any order. Only Internet-class records owned by the
/// current chain node participate; unrelated records are ignored. Conflicting
/// CNAME targets, a CNAME coexisting with address data at one owner, and alias
/// cycles are rejected. A zero TTL is retained for immediate use; callers that
/// persist evidence must still discard it.
pub(super) fn terminal_answer<'a>(
    question: &'a Name,
    answers: &'a [Record],
    alias: Option<&'a Name>,
) -> TerminalAnswer<'a> {
    let mut owner = alias.unwrap_or(question);
    let mut ttl = if alias.is_some() { HOSTS_TTL } else { u32::MAX };
    for hop in 0..=MAX_CNAME_HOPS {
        let mut target = (hop == 0 && alias.is_some()).then_some(question);
        let mut has_address = false;
        for record in answers {
            if record.dns_class != DNSClass::IN || !record.name.eq_ignore_root(owner) {
                continue;
            }
            match &record.data {
                RData::CNAME(CNAME(next)) => {
                    if target.is_some_and(|name| !name.eq_ignore_root(next)) {
                        return TerminalAnswer::Invalid;
                    }
                    ttl = ttl.min(record.ttl);
                    target = Some(next);
                }
                RData::A(_) | RData::AAAA(_) => has_address = true,
                _ => {}
            }
        }
        match target {
            Some(next) => {
                if has_address || alias.is_some_and(|original| original.eq_ignore_root(next)) {
                    return TerminalAnswer::Invalid;
                }
                owner = next;
            }
            None if has_address => return TerminalAnswer::Address(owner, ttl),
            None => return TerminalAnswer::NoData,
        }
    }
    TerminalAnswer::Invalid
}

/// The terminal owner of a set of answers, if it has address records.
///
/// Learning keeps the historical stricter rule that a zero-TTL alias chain is
/// not persisted.
#[cfg(target_os = "linux")]
pub(super) fn terminal_owner<'a>(
    question: &'a Name,
    answers: &'a [Record],
    alias: Option<&'a Name>,
) -> Option<(&'a Name, u32)> {
    match terminal_answer(question, answers, alias) {
        TerminalAnswer::Address(owner, ttl) if ttl != 0 => Some((owner, ttl)),
        _ => None,
    }
}

/// Wire replies may be negative or have a non-address question. Validate
/// identity independently of whether an answer can supply a dial address.
pub(super) fn matches_request(request: &Message, response: &Message) -> bool {
    request.metadata.op_code == OpCode::Query
        && response.metadata.message_type == MessageType::Response
        && response.metadata.op_code == OpCode::Query
        && response.metadata.id == request.metadata.id
        && !request.queries.is_empty()
        && response.queries.len() == request.queries.len()
        && request
            .queries
            .iter()
            .zip(&response.queries)
            .all(|(query, echo)| {
                echo.query_class == query.query_class
                    && echo.query_type == query.query_type
                    && echo.name().eq_ignore_root(query.name())
            })
}

/// Apply the same deadline and reply checks to ordinary and bootstrap exchanges.
pub(super) async fn exchange(
    request: &Message,
    server: &Nameserver,
    budget: Duration,
    query: impl Future<Output = Result<Vec<u8>, DnsError>>,
) -> Result<QueryAnswer, DnsError> {
    let wire = timeout(budget, query)
        .await
        .map_err(|_| DnsError::Unavailable(format!("timeout querying {server}")))??;
    let message = Message::from_vec(&wire)
        .map_err(|error| DnsError::Invalid(format!("{server}: {error}")))?;
    if !matches_request(request, &message) {
        return Err(DnsError::Invalid(format!(
            "{server}: response does not match request"
        )));
    }
    match message.metadata.response_code {
        ResponseCode::ServFail => Err(DnsError::Unavailable(format!(
            "{server}: response code ServFail"
        ))),
        ResponseCode::Refused => Err(DnsError::Refused(server.to_string())),
        _ => Ok(QueryAnswer {
            wire: Some(wire),
            message,
            addresses: Vec::new(),
        }),
    }
}

/// Addresses owned by the terminal name of a validated answer.
///
/// `NoData` is a successful empty answer, not an error, so a caller may still
/// try the other family or an alternate eligible upstream.
pub(super) fn terminal_addresses(
    response: &Message,
    alias: Option<&Name>,
) -> Result<Vec<IpAddr>, DnsError> {
    let Some(echo) = address_question(response) else {
        return Err(DnsError::Invalid(
            "expected an Internet address question".into(),
        ));
    };
    if response.metadata.truncation {
        return Err(DnsError::Invalid("expected a complete DNS response".into()));
    }
    let code = response.metadata.response_code;
    if code != ResponseCode::NoError {
        return Err(DnsError::Resolve(format!("response code {code:?}")));
    }
    match terminal_answer(echo.name(), &response.answers, alias) {
        TerminalAnswer::Address(owner, _ttl) => Ok(response
            .answers
            .iter()
            .filter(|record| record.dns_class == DNSClass::IN && record.name.eq_ignore_root(owner))
            .filter_map(|record| answer_address(record, echo.query_type))
            .collect()),
        TerminalAnswer::NoData => Ok(Vec::new()),
        TerminalAnswer::Invalid => Err(DnsError::Invalid(
            "upstream answer has a conflicting or cyclic alias".to_string(),
        )),
    }
}
