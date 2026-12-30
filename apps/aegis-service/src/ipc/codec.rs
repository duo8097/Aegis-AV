use serde::{de::DeserializeOwned, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_BODY_BYTES: usize = 256 * 1024; // 256 KiB

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame too large: {0} bytes (max {MAX_FRAME_BYTES})")]
    TooLarge(usize),
    #[error("frame length {0} exceeds body limit {MAX_BODY_BYTES}")]
    BodyTooLarge(usize),
    #[error("frame is empty")]
    Empty,
    #[error("incomplete frame: need {needed} bytes, have {have}")]
    Incomplete { needed: usize, have: usize },
    #[error("invalid json: {0}")]
    Json(String),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
}

/// Encode a serializable message into a length-prefixed frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(msg).map_err(|e| FrameError::Json(e.to_string()))?;
    if body.is_empty() {
        return Err(FrameError::Empty);
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(FrameError::BodyTooLarge(body.len()));
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a single length-prefixed frame from `bytes`.
/// Returns the decoded message and the number of bytes consumed.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), FrameError> {
    if bytes.len() < 4 {
        return Err(FrameError::Incomplete {
            needed: 4,
            have: bytes.len(),
        });
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_BODY_BYTES {
        return Err(FrameError::BodyTooLarge(len));
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    let needed = 4 + len;
    if bytes.len() < needed {
        return Err(FrameError::Incomplete {
            needed,
            have: bytes.len(),
        });
    }
    let msg =
        serde_json::from_slice(&bytes[4..needed]).map_err(|e| FrameError::Json(e.to_string()))?;
    Ok((msg, needed))
}

pub fn encode_message<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    encode_frame(msg)
}

pub fn decode_message<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), FrameError> {
    decode_frame(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Request, RequestOp, Response, ResponseStatus, PROTOCOL_VERSION};

    #[test]
    fn round_trip_request() {
        let req = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 7,
            op: RequestOp::Ping,
        };
        let frame = encode_frame(&req).unwrap();
        let (decoded, used): (Request, usize) = decode_frame(&frame).unwrap();
        assert_eq!(decoded, req);
        assert_eq!(used, frame.len());
    }

    #[test]
    fn rejects_oversized_len() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((MAX_BODY_BYTES as u32) + 1).to_le_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        let err = decode_frame::<Request>(&bytes).unwrap_err();
        assert!(matches!(err, FrameError::BodyTooLarge(_)));
    }

    #[test]
    fn rejects_zero_len() {
        let bytes = 0u32.to_le_bytes();
        let err = decode_frame::<Request>(&bytes).unwrap_err();
        assert!(matches!(err, FrameError::Empty));
    }

    #[test]
    fn rejects_unknown_field() {
        let body = br#"{"protocol_version":1,"request_id":1,"op":{"type":"ping"},"extra":1}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let err = decode_frame::<Request>(&frame).unwrap_err();
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[test]
    fn rejects_oversized_body() {
        let big = vec![b'a'; MAX_BODY_BYTES + 1];
        let mut frame = Vec::new();
        frame.extend_from_slice(&(big.len() as u32).to_le_bytes());
        frame.extend_from_slice(&big);
        let err = decode_frame::<Request>(&frame).unwrap_err();
        assert!(matches!(err, FrameError::BodyTooLarge(_)));
    }

    #[test]
    fn response_round_trip() {
        let resp = Response::ok(9, "pong");
        let frame = encode_frame(&resp).unwrap();
        let (decoded, _): (Response, _) = decode_frame(&frame).unwrap();
        assert_eq!(decoded.status, ResponseStatus::Ok);
        assert_eq!(decoded.request_id, 9);
    }

    #[test]
    fn malformed_json_rejected() {
        let body = b"{not json";
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        assert!(decode_frame::<Request>(&frame).is_err());
    }

    #[test]
    fn forged_quarantine_report_or_path_is_rejected() {
        // Attacker tries to supply a FileReport/path directly instead of a server-issued ID.
        let body = br#"{"protocol_version":1,"request_id":1,"op":{"type":"quarantine","path":"C:\\Windows\\system32\\cmd.exe","file_report":{"verdict":"malicious"}}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let err = decode_frame::<Request>(&frame).unwrap_err();
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[test]
    fn restore_with_client_path_is_rejected() {
        let body = br#"{"protocol_version":1,"request_id":2,"op":{"type":"restore","path":"C:\\evil.exe"}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let err = decode_frame::<Request>(&frame).unwrap_err();
        assert!(matches!(err, FrameError::Json(_)));
    }
}
