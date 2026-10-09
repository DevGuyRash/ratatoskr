//! Bounded incremental Server-Sent Events framing for the local API.
use crate::{
    ApiError, ErrorKind,
    dto::{MAX_JSON_BYTES, Response},
};
use serde::Serialize;

/// A clean local API stream ends explicitly; a socket close alone is ambiguous.
pub const SSE_END: &str = "event: end\ndata: {}\n\n";

/// Frame a validated response for a daemon SSE handler. JSON escapes embedded newlines.
pub fn encode_sse_response<T: Serialize>(response: &Response<T>) -> Result<String, ApiError> {
    let json =
        serde_json::to_vec(response).map_err(|_| ApiError::new(ErrorKind::InvalidResponse))?;
    response.operation.spec().validate_response(&json)?;
    let text = String::from_utf8(json).map_err(|_| ApiError::new(ErrorKind::InvalidResponse))?;
    let event = format!("event: response\ndata: {text}\n\n");
    if event.len() > MAX_JSON_BYTES {
        return Err(ApiError::new(ErrorKind::SizeLimit));
    }
    Ok(event)
}

/// One local API response or end event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// UTF-8, LF/CRLF, comments, multi-line data and split input are supported.
/// Input chunks and event blocks (including ignored fields) are at most 8 MiB.
/// The caller discards this decoder after an error. No input is retained in errors.
#[derive(Default)]
pub struct SseDecoder {
    line: Vec<u8>,
    data: String,
    event: String,
    block_bytes: usize,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, ApiError> {
        if bytes.len() > MAX_JSON_BYTES {
            return Err(invalid());
        }
        let mut result = Vec::new();
        for &byte in bytes {
            self.block_bytes += 1;
            if self.block_bytes > MAX_JSON_BYTES {
                return Err(invalid());
            }
            match byte {
                b'\n' => self.end_line(&mut result)?,
                _ => self.line.push(byte),
            }
        }
        Ok(result)
    }

    fn end_line(&mut self, result: &mut Vec<SseEvent>) -> Result<(), ApiError> {
        let line = std::str::from_utf8(&self.line).map_err(|_| invalid())?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !self.data.is_empty() {
                self.data.pop(); // Every data field appends exactly one LF.
                result.push(SseEvent {
                    event: if self.event.is_empty() {
                        "message".into()
                    } else {
                        std::mem::take(&mut self.event)
                    },
                    data: std::mem::take(&mut self.data),
                });
            }
            self.event.clear();
            self.block_bytes = 0;
        } else if !line.starts_with(':') {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "data" => {
                    self.data.push_str(value);
                    self.data.push('\n');
                }
                "event" => {
                    self.event.clear();
                    self.event.push_str(value);
                }
                _ => {}
            }
        }
        self.line.clear();
        Ok(())
    }
}

fn invalid() -> ApiError {
    ApiError::new(ErrorKind::InvalidResponse)
}
