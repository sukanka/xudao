//! Bounded inspection of the inner TLS connection carried by Vision.

use super::Command;

const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const MAX_TLS12_BODY: usize = (1 << 14) + 2048;
const MAX_TLS13_BODY: usize = (1 << 14) + 256;
const MAX_SERVER_HELLO: usize = 2048;
const MAX_CLIENT_INSPECTION: usize = 128 * 1024;

#[derive(Default)]
struct Records {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

struct RecordPart<'a> {
    kind: u8,
    tls13_application_data: bool,
    complete: bool,
    body: &'a [u8],
}

impl Records {
    fn next<'a>(&mut self, bytes: &mut &'a [u8]) -> Result<Option<RecordPart<'a>>, ()> {
        if self.remaining == 0 {
            let take = bytes.len().min(self.header.len() - self.filled);
            self.header[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            *bytes = &bytes[take..];
            self.filled += take;
            let prefix = &self.header[..self.filled.min(3)];
            match prefix {
                [] | [20..=23] | [20..=23, 3] | [20..=23, 3, 1..=3] => {}
                _ => return Err(()),
            }
            if self.filled < self.header.len() {
                return Ok(None);
            }
            self.remaining = self.record_length();
            if !(1..=MAX_TLS12_BODY).contains(&self.remaining) {
                return Err(());
            }
            self.filled = 0;
        }
        let take = bytes.len().min(self.remaining);
        if take == 0 {
            return Ok(None);
        }
        let (body, rest) = bytes.split_at(take);
        *bytes = rest;
        self.remaining -= take;
        Ok(Some(RecordPart {
            kind: self.header[0],
            tls13_application_data: self.header[..3] == [APPLICATION_DATA, 3, 3]
                && self.record_length() <= MAX_TLS13_BODY,
            complete: self.remaining == 0,
            body,
        }))
    }

    fn record_length(&self) -> usize {
        usize::from(u16::from_be_bytes([self.header[3], self.header[4]]))
    }
}

#[derive(Clone, Copy)]
pub(super) enum Negotiation {
    Pending,
    NoDirect,
    Direct,
}

pub(super) struct ClientTls {
    records: Records,
    client_hello_seen: bool,
    inspected: usize,
}

impl ClientTls {
    pub(super) fn new() -> Self {
        Self {
            records: Records::default(),
            client_hello_seen: false,
            inspected: 0,
        }
    }

    pub(super) fn inspect(&mut self, bytes: &[u8], server: Negotiation) -> (usize, Command, bool) {
        let mut rest = bytes;
        while !rest.is_empty() {
            match self.records.next(&mut rest) {
                Ok(None) => break,
                Err(()) => return (bytes.len(), Command::End, self.client_hello_seen),
                Ok(Some(record)) => {
                    if !self.client_hello_seen {
                        if record.kind != HANDSHAKE || record.body[0] != CLIENT_HELLO {
                            return (bytes.len(), Command::End, false);
                        }
                        self.client_hello_seen = true;
                    }
                    if record.complete && record.kind == APPLICATION_DATA {
                        let command = match server {
                            Negotiation::Pending => continue,
                            Negotiation::Direct if record.tls13_application_data => Command::Direct,
                            Negotiation::Direct | Negotiation::NoDirect => Command::End,
                        };
                        // Preserve a record boundary even if the caller's write
                        // also includes the start of the next inner TLS record.
                        return (bytes.len() - rest.len(), command, true);
                    }
                }
            }
        }
        self.inspected += bytes.len();
        let command = if self.inspected >= MAX_CLIENT_INSPECTION {
            Command::End
        } else {
            Command::Continue
        };
        (bytes.len(), command, true)
    }
}

pub(super) struct ServerHello {
    records: Records,
    message: [u8; 4 + MAX_SERVER_HELLO],
    filled: usize,
    result: Negotiation,
}

impl ServerHello {
    pub(super) fn new() -> Self {
        Self {
            records: Records::default(),
            message: [0; 4 + MAX_SERVER_HELLO],
            filled: 0,
            result: Negotiation::Pending,
        }
    }

    pub(super) fn result(&self) -> Negotiation {
        self.result
    }

    pub(super) fn observe(&mut self, mut bytes: &[u8]) {
        while matches!(self.result, Negotiation::Pending) && !bytes.is_empty() {
            match self.records.next(&mut bytes) {
                Ok(None) => break,
                Ok(Some(record)) if record.kind == HANDSHAKE => self.observe_handshake(record.body),
                _ => self.result = Negotiation::NoDirect,
            }
        }
    }

    fn observe_handshake(&mut self, mut bytes: &[u8]) {
        if self.filled < 4 {
            self.extend(&mut bytes, 4);
            if self.filled < 4 {
                return;
            }
        }
        let [kind, a, b, c, ..] = self.message;
        let length = u32::from_be_bytes([0, a, b, c]) as usize;
        if kind != SERVER_HELLO || length > MAX_SERVER_HELLO {
            self.result = Negotiation::NoDirect;
            return;
        }

        let end = 4 + length;
        self.extend(&mut bytes, end);
        if self.filled == end {
            self.result = if supports_direct(&self.message[4..end]) {
                Negotiation::Direct
            } else {
                Negotiation::NoDirect
            };
        }
    }

    fn extend(&mut self, bytes: &mut &[u8], end: usize) {
        let take = bytes.len().min(end - self.filled);
        self.message[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
        self.filled += take;
        *bytes = &bytes[take..];
    }
}

fn supports_direct(hello: &[u8]) -> bool {
    // TLS 1.3 still sets the legacy_version field to TLS 1.2.
    let Some([3, 3, ..]) = hello.get(..34) else {
        return false;
    };
    let Some(session_id_len @ 0..=32) = hello.get(34).copied() else {
        return false;
    };
    let Some([0x13, 1..=4, 0, hi, lo, extensions @ ..]) =
        hello.get(35 + usize::from(session_id_len)..)
    else {
        return false;
    };
    if extensions.len() != usize::from(u16::from_be_bytes([*hi, *lo])) {
        return false;
    }

    let mut extensions = extensions;
    let mut tls13 = false;
    while !extensions.is_empty() {
        let [id_hi, id_lo, len_hi, len_lo, rest @ ..] = extensions else {
            return false;
        };
        let length = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let Some((value, tail)) = rest.split_at_checked(length) else {
            return false;
        };
        if [*id_hi, *id_lo] == [0, 0x2b] {
            if tls13 || value != [3, 4] {
                return false;
            }
            tls13 = true;
        }
        extensions = tail;
    }
    tls13
}
