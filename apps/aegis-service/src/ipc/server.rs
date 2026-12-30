//! Named-pipe IPC server (M3).
//!
//! Security requirements (Windows, enforced by this module):
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` to prevent pipe name squatting.
//! - `PIPE_REJECT_REMOTE_CLIENTS` to reject SMB/remote clients.
//! - Restrictive DACL allowing only SYSTEM and built-in Administrators.
//! - Client token/SID check on every connection before dispatching.
//! - No impersonation for filesystem actions (identity used only for authz).
//! - Size caps on frames; malformed/oversized frames rejected.
//! - Bounded connection handling (one active connection per pipe instance).

use crate::ipc::{
    decode_message, encode_message, CallerIdentity, Request, Response, ResponseStatus,
};
use crate::service::{DetectionStore, QuarantineStoreApi, ServiceHost};

/// Named pipe path for local Aegis IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\aegis-av-m3";

/// Maximum concurrent pipe instances / connections accepted.
pub const MAX_INSTANCES: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeServerConfig {
    pub pipe_name: String,
    pub max_instances: u32,
    pub max_frame_bytes: usize,
}

impl Default for PipeServerConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            max_instances: MAX_INSTANCES,
            max_frame_bytes: crate::ipc::codec::MAX_FRAME_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchResult {
    pub response: Response,
}

pub fn dispatch_frame<D, Q>(
    host: &mut ServiceHost<D, Q>,
    caller: &CallerIdentity,
    frame: &[u8],
) -> Vec<u8>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    let response = match decode_message::<Request>(frame) {
        Ok((request, _used)) => host.handle(caller, &request),
        Err(err) => Response::error(
            0,
            ResponseStatus::InvalidRequest,
            format!("invalid frame: {err}"),
        ),
    };

    encode_message(&response).unwrap_or_else(|_| {
        let fallback = Response::error(0, ResponseStatus::Error, "failed to encode response");
        encode_message(&fallback).unwrap_or_default()
    })
}

#[cfg(windows)]
pub fn run_named_pipe_server<D, Q>(
    host: &mut ServiceHost<D, Q>,
    config: &PipeServerConfig,
) -> Result<(), String>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    let server = aegis_common::win32_pipe::create_pipe_server(
        &config.pipe_name,
        config.max_instances,
        64 * 1024,
        64 * 1024,
    )
    .map_err(|e| format!("create pipe failed (fail closed): {e}"))?;

    loop {
        aegis_common::win32_pipe::connect_pipe(&server)
            .map_err(|e| format!("connect pipe failed: {e}"))?;

        let result = handle_one_connection(&server, host, config);
        let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
        if let Err(err) = result {
            tracing::warn!(error = %err, "pipe connection closed after error");
            // continue serving next connection (fail-open for availability per connection,
            // but each request was fail-closed on auth/parse).
        }
    }
}

#[cfg(windows)]
fn handle_one_connection<D, Q>(
    server: &aegis_common::win32_pipe::PipeServer,
    host: &mut ServiceHost<D, Q>,
    config: &PipeServerConfig,
) -> Result<(), String>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    let identity = aegis_common::win32_pipe::pipe_client_identity(server)
        .map_err(|e| format!("client identity verification failed (fail closed): {e}"))?;
    let caller = CallerIdentity {
        is_system: identity.is_system,
        is_administrator: identity.is_administrator,
        is_service: false,
        session_id: 0,
    };

    let frame = aegis_common::win32_pipe::read_pipe_frame(server, config.max_frame_bytes)
        .map_err(|e| format!("read frame failed: {e}"))?;
    let out = dispatch_frame(host, &caller, &frame);
    aegis_common::win32_pipe::write_pipe_frame(server, &out)
        .map_err(|e| format!("write frame failed: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn run_named_pipe_server<D, Q>(
    _host: &mut ServiceHost<D, Q>,
    _config: &PipeServerConfig,
) -> Result<(), String>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    Err("named-pipe server is only supported on Windows".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{QuarantineItemId, RequestOp, PROTOCOL_VERSION};
    use crate::service::{InMemoryDetectionStore, ServiceHost};
    use aegis_quarantine::{QuarantineCandidate, QuarantineError};

    #[derive(Debug, Default)]
    struct NoopStore;
    impl crate::service::QuarantineStoreApi for NoopStore {
        fn quarantine_candidate(
            &mut self,
            _candidate: &QuarantineCandidate,
        ) -> Result<String, QuarantineError> {
            Err(QuarantineError::NotEligible("noop".to_owned()))
        }
        fn restore_item(&mut self, item_id: &QuarantineItemId) -> Result<String, QuarantineError> {
            Err(QuarantineError::NotFound(item_id.0.clone()))
        }
        fn purge_item(&mut self, item_id: &QuarantineItemId) -> Result<(), QuarantineError> {
            Err(QuarantineError::NotFound(item_id.0.clone()))
        }
    }

    fn admin() -> CallerIdentity {
        CallerIdentity {
            is_system: false,
            is_administrator: true,
            is_service: false,
            session_id: 1,
        }
    }
    fn user() -> CallerIdentity {
        CallerIdentity {
            is_system: false,
            is_administrator: false,
            is_service: false,
            session_id: 1,
        }
    }

    #[test]
    fn dispatch_frame_round_trips_ping() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let req = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 42,
            op: RequestOp::Ping,
        };
        let frame = encode_message(&req).expect("encode");
        let out = dispatch_frame(&mut host, &admin(), &frame);
        let (resp, _): (Response, _) = decode_message(&out).expect("decode response");
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.status, ResponseStatus::Ok);
        assert_eq!(resp.message, "pong");
    }

    #[test]
    fn dispatch_frame_rejects_garbage() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let out = dispatch_frame(&mut host, &admin(), b"not a frame");
        let (resp, _): (Response, _) = decode_message(&out).expect("decode response");
        assert_eq!(resp.status, ResponseStatus::InvalidRequest);
    }

    #[test]
    fn unauthorized_caller_is_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let req = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 7,
            op: RequestOp::Ping,
        };
        let frame = encode_message(&req).expect("encode");
        let out = dispatch_frame(&mut host, &user(), &frame);
        let (resp, _): (Response, _) = decode_message(&out).expect("decode response");
        assert_eq!(resp.status, ResponseStatus::Unauthorized);
    }

    #[test]
    fn forged_quarantine_path_frame_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let body = br#"{"protocol_version":1,"request_id":1,"op":{"type":"quarantine","path":"C:\\Windows\\system32\\cmd.exe","file_report":{"verdict":"malicious"}}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let out = dispatch_frame(&mut host, &admin(), &frame);
        let (resp, _): (Response, _) = decode_message(&out).expect("decode response");
        assert_eq!(resp.status, ResponseStatus::InvalidRequest);
    }

    #[test]
    fn oversized_frame_rejected_by_decoder() {
        let big = vec![b'a'; crate::ipc::codec::MAX_BODY_BYTES + 1];
        let mut frame = Vec::new();
        frame.extend_from_slice(&(big.len() as u32).to_le_bytes());
        frame.extend_from_slice(&big);
        let err = decode_message::<Request>(&frame).unwrap_err();
        assert!(matches!(err, crate::ipc::FrameError::BodyTooLarge(_)));
    }
}
