use std::io;

use bytes::Buf;

const MAX_ERROR_MESSAGE: usize = 4096;
const MAX_ERROR_DETAIL: usize = 160;

pub(super) enum Status {
    Code,
    ErrorLength { length: usize, shift: u32 },
    ErrorMessage { remaining: usize, detail: Vec<u8> },
    Success,
}

impl Status {
    pub(super) fn read_limit(&self) -> usize {
        match self {
            Self::Code | Self::ErrorLength { .. } => 1,
            Self::ErrorMessage { remaining, .. } => *remaining,
            Self::Success => 0,
        }
    }

    pub(super) fn consume(&mut self, data: &mut impl Buf) -> io::Result<()> {
        while data.has_remaining() {
            match self {
                Self::Code => {
                    *self = match data.get_u8() {
                        0 => Self::Success,
                        1 => Self::ErrorLength {
                            length: 0,
                            shift: 0,
                        },
                        _ => return Err(invalid_status()),
                    };
                }
                Self::ErrorLength { length, shift } => {
                    // sing-mux prefixes the error text with a Go unsigned varint.
                    let byte = data.get_u8();
                    *length |= usize::from(byte & 0x7f) << *shift;
                    if *length > MAX_ERROR_MESSAGE || (*shift == 7 && byte & 0x80 != 0) {
                        return Err(invalid_status());
                    }
                    if byte & 0x80 == 0 {
                        *self = Self::ErrorMessage {
                            remaining: *length,
                            detail: Vec::with_capacity((*length).min(MAX_ERROR_DETAIL)),
                        };
                    } else {
                        *shift += 7;
                    }
                }
                Self::ErrorMessage { remaining, detail } => {
                    let count = data.chunk().len().min(*remaining);
                    let excerpt = count.min(MAX_ERROR_DETAIL - detail.len());
                    detail.extend_from_slice(&data.chunk()[..excerpt]);
                    data.advance(count);
                    *remaining -= count;
                    if *remaining == 0 {
                        break;
                    }
                }
                Self::Success => break,
            }
        }
        if let Self::ErrorMessage {
            remaining: 0,
            detail,
        } = self
        {
            let mut message = String::from("sing-mux peer rejected the stream");
            if !detail.is_empty() {
                message.push_str(": ");
                message.extend(
                    String::from_utf8_lossy(detail)
                        .chars()
                        .map(|ch| if ch.is_control() { ' ' } else { ch }),
                );
            }
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, message));
        }
        Ok(())
    }
}

fn invalid_status() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid sing-mux stream response",
    )
}
