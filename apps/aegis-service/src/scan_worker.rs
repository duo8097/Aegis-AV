//! Scan-worker interface (M3/D-11).
//!
//! The real isolated worker is a restricted-token process in a Job object
//! (see design §6.3). M3 ships the interface and protocol; the process
//! launcher is Windows-only and test-isolated.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const WORKER_PROTOCOL_VERSION: u16 = 1;
pub const MAX_WORKER_MSG_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerScanRequest {
    pub protocol_version: u16,
    pub job_id: String,
    /// Path is used only by the in-process/test worker. The real OS worker
    /// receives a duplicated read-only handle (no path authority).
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerScanResponse {
    pub protocol_version: u16,
    pub job_id: String,
    pub verdict: String,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("worker protocol error: {0}")]
    Protocol(String),
    #[error("worker io error: {0}")]
    Io(String),
    #[error("worker crashed or timed out")]
    Crashed,
}

pub trait ScanWorker {
    fn scan(&self, req: WorkerScanRequest) -> Result<WorkerScanResponse, WorkerError>;
}

/// In-process worker used by tests; real scanning is delegated by caller.
pub struct FakeWorker<F>(pub F);
impl<F> ScanWorker for FakeWorker<F>
where
    F: Fn(WorkerScanRequest) -> Result<WorkerScanResponse, WorkerError> + Sync + Send,
{
    fn scan(&self, req: WorkerScanRequest) -> Result<WorkerScanResponse, WorkerError> {
        (self.0)(req)
    }
}

pub fn encode_worker_msg<T: Serialize>(msg: &T) -> Result<Vec<u8>, WorkerError> {
    let body = serde_json::to_vec(msg).map_err(|e| WorkerError::Protocol(e.to_string()))?;
    if body.is_empty() || body.len() > MAX_WORKER_MSG_BYTES {
        return Err(WorkerError::Protocol("invalid body size".into()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_worker_msg<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<(T, usize), WorkerError> {
    if bytes.len() < 4 {
        return Err(WorkerError::Protocol("incomplete".into()));
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len == 0 || len > MAX_WORKER_MSG_BYTES {
        return Err(WorkerError::Protocol("bad length".into()));
    }
    let needed = 4 + len;
    if bytes.len() < needed {
        return Err(WorkerError::Protocol("incomplete".into()));
    }
    let msg = serde_json::from_slice(&bytes[4..needed])
        .map_err(|e| WorkerError::Protocol(e.to_string()))?;
    Ok((msg, needed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_message_round_trip() {
        let req = WorkerScanRequest {
            protocol_version: WORKER_PROTOCOL_VERSION,
            job_id: "j1".into(),
            path: PathBuf::from(r"C:\x"),
        };
        let b = encode_worker_msg(&req).unwrap();
        let (dec, n): (WorkerScanRequest, _) = decode_worker_msg(&b).unwrap();
        assert_eq!(dec, req);
        assert_eq!(n, b.len());
    }

    #[test]
    fn worker_message_rejects_unknown_field() {
        let body = br#"{"protocol_version":1,"job_id":"j","path":"x","extra":true}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let err = decode_worker_msg::<WorkerScanRequest>(&frame).unwrap_err();
        assert!(matches!(err, WorkerError::Protocol(_)));
    }
}
