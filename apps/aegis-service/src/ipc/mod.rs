//! IPC protocol for the Aegis service (M3).
//!
//! Transport is a length-prefixed frame (`u32` LE length + JSON payload).
//! The codec and authorization logic are pure and fuzz-tested; OS pipe
//! plumbing lives elsewhere.

pub mod authz;
pub mod codec;
pub mod server;

pub use authz::{authorize, operation_for, CallerIdentity, Operation};
pub use codec::{
    decode_frame, decode_message, encode_frame, encode_message, FrameError, MAX_BODY_BYTES,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};

use serde::{Deserialize, Serialize};

/// Opaque server-issued detection id (produced/stored by the service).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionId(pub String);

/// Opaque server-issued quarantined-item id (produced/stored by the service).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineItemId(pub String);

/// Request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol_version: u16,
    pub request_id: u64,
    pub op: RequestOp,
}

/// Supported operations. Quarantine/restore/purge carry server-issued IDs only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestOp {
    Ping,
    GetStatus,
    ScanNow {
        /// "quick" | "full" | "custom" (validated by server).
        mode: String,
        /// Custom paths (only meaningful for custom mode); server canonicalizes.
        paths: Vec<String>,
    },
    GetScanResult {
        scan_id: String,
    },
    Quarantine {
        /// Server-issued detection id. Never a client-supplied report/path.
        detection_id: DetectionId,
    },
    Restore {
        /// Server-issued quarantined-item id. Never a client-supplied path.
        item_id: QuarantineItemId,
    },
    Purge {
        /// Server-issued quarantined-item id. Never a client-supplied path.
        item_id: QuarantineItemId,
    },
    ReloadConfig,
    SetSchedule {
        enabled: bool,
    },
}

/// Response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub protocol_version: u16,
    pub request_id: u64,
    pub status: ResponseStatus,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Ok,
    Error,
    Unauthorized,
    NotFound,
    InvalidRequest,
}

impl Response {
    pub fn ok(request_id: u64, message: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            status: ResponseStatus::Ok,
            message: message.into(),
        }
    }
    pub fn error(request_id: u64, status: ResponseStatus, message: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            status,
            message: message.into(),
        }
    }
}
