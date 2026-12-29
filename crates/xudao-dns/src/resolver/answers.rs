//! Shared validation for upstream address answers.
//!
//! The same bounded CNAME walk guards protected target resolution on every
//! platform and the Linux-only route-history learning in `evidence`, so an
//! unrelated owner or a conflicting alias can never supply an address.

use super::*;

const MAX_CNAME_HOPS: usize = 16;

/// The sole Internet-class question of a standard A/AAAA request.
#[cfg(target_os = "linux")]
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
    Address { owner: &'a Name, ttl: u32 },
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
                    if target.is_some_and(|name| name != next) {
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
            None if has_address => return TerminalAnswer::Address { owner, ttl },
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
        TerminalAnswer::Address { owner, ttl } if ttl != 0 => Some((owner, ttl)),
        _ => None,
    }
}

/// Validate the response envelope and echoed question against the request.
pub(super) fn echoed_question<'a>(
    request: &Message,
    response: &'a Message,
) -> Result<&'a Query, DnsError> {
    let [query] = request.queries.as_slice() else {
        return Err(DnsError::Invalid(
            "request must contain one question".to_string(),
        ));
    };
    if query.query_class != DNSClass::IN
        || !matches!(query.query_type, RecordType::A | RecordType::AAAA)
    {
        return Err(DnsError::Invalid(
            "request question is not an Internet address query".to_string(),
        ));
    }
    if response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != OpCode::Query
        || response.metadata.id != request.metadata.id
        || response.metadata.truncation
        || response.metadata.response_code != ResponseCode::NoError
    {
        return Err(DnsError::Invalid(
            "upstream answer has an invalid envelope".to_string(),
        ));
    }
    let [echo] = response.queries.as_slice() else {
        return Err(DnsError::Invalid(
            "upstream answer echoed no unique question".to_string(),
        ));
    };
    if echo.query_class != query.query_class
        || echo.query_type != query.query_type
        || !echo.name().eq_ignore_root(query.name())
    {
        return Err(DnsError::Invalid(
            "upstream answer echoed a different question".to_string(),
        ));
    }
    Ok(echo)
}

/// Addresses owned by the terminal name of a validated answer.
///
/// `NoData` is a successful empty answer, not an error, so a caller may still
/// try the other family or an alternate eligible upstream.
pub(super) fn terminal_addresses(
    request: &Message,
    response: &Message,
    qtype: RecordType,
) -> Result<Vec<IpAddr>, DnsError> {
    let echo = echoed_question(request, response)?;
    if echo.query_type != qtype {
        return Err(DnsError::Invalid(
            "question type does not match the lookup".to_string(),
        ));
    }
    match terminal_answer(echo.name(), &response.answers, None) {
        TerminalAnswer::Address { owner, .. } => Ok(response
            .answers
            .iter()
            .filter(|record| record.dns_class == DNSClass::IN && record.name.eq_ignore_root(owner))
            .filter_map(|record| answer_address(record, qtype))
            .collect()),
        TerminalAnswer::NoData => Ok(Vec::new()),
        TerminalAnswer::Invalid => Err(DnsError::Invalid(
            "upstream answer has a conflicting or cyclic alias".to_string(),
        )),
    }
}
