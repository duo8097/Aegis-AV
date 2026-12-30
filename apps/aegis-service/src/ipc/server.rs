//! Named-pipe IPC server skeleton (M3).
//!
//! Security requirements (Windows):
//! - Use `FILE_FLAG_FIRST_PIPE_INSTANCE` to prevent pipe name squatting.
//! - Use `PIPE_REJECT_REMOTE_CLIENTS` to reject SMB/remote clients.
//! - Use a restrictive DACL allowing only Administrators/SYSTEM (and the service).
//! - Verify the connected client token (SID/groups/session) before dispatching.
//! - Enforce frame size limits and deny by default (`ipc::authz`).
//!
//! This module is a skeleton: no service install, no real SCM wiring.

use crate::ipc::{decode_message, encode_message, Request, Response, ResponseStatus};
use crate::service::{DetectionStore, QuarantineStoreApi, ServiceHost};

/// Named pipe path for local Aegis IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\aegis-av-m3";

/// Maximum concurrent pipe instances for the skeleton.
pub const MAX_INSTANCES: u32 = 1;

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeServerConfig {
    pub pipe_name: String,
    pub max_instances: u32,
}

impl Default for PipeServerConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            max_instances: MAX_INSTANCES,
        }
    }
}

/// Result of a single client dispatch (useful for tests and future wiring).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchResult {
    pub response: Response,
}

pub fn dispatch_frame<D, Q>(
    host: &mut ServiceHost<D, Q>,
    caller: &crate::ipc::CallerIdentity,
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
        // Fallback: minimal static error frame would be better, but keep skeleton safe.
        let fallback = Response::error(0, ResponseStatus::Error, "failed to encode response");
        encode_message(&fallback).unwrap_or_default()
    })
}

#[cfg(windows)]
mod windows_impl {
    use super::*;

    /// Placeholder for a verified client identity derived from the pipe client token.
    ///
    /// Real implementation must:
    /// - call `ImpersonateNamedPipeClient` / `GetNamedPipeClientProcessId` as needed
    /// - open the client token
    /// - check admin/system membership
    /// - reject remote/SMB clients and unprivileged callers by default
    /// - drop impersonation before dispatching work
    fn verify_client_token_placeholder() -> Result<crate::ipc::CallerIdentity, String> {
        Err("named pipe token verification is not wired in the M3 skeleton".to_owned())
    }

    /// Run the named-pipe server loop.
    ///
    /// This skeleton does **not** create a real pipe yet. It documents the required
    /// Win32 flags and security checks:
    /// - first instance only (`FILE_FLAG_FIRST_PIPE_INSTANCE`)
    /// - local only (`PIPE_REJECT_REMOTE_CLIENTS`)
    /// - client token verification before request dispatch
    ///
    /// # Errors
    /// Returns an error because the OS pipe loop is not wired in this skeleton.
    pub fn run_named_pipe_server<D, Q>(
        _host: &mut ServiceHost<D, Q>,
        config: &PipeServerConfig,
    ) -> Result<(), String>
    where
        D: DetectionStore,
        Q: QuarantineStoreApi,
    {
        // Documented required flags for the real implementation:
        // - FILE_FLAG_FIRST_PIPE_INSTANCE
        // - PIPE_REJECT_REMOTE_CLIENTS
        // - PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED (when async)
        let _required_first_instance = "FILE_FLAG_FIRST_PIPE_INSTANCE";
        let _required_reject_remote = "PIPE_REJECT_REMOTE_CLIENTS";
        let _max_instances = config.max_instances;
        let _pipe_name = &config.pipe_name;

        // Token verification is mandatory before dispatch.
        let _identity = verify_client_token_placeholder();
        let _ = _identity;

        Err("Windows named-pipe server skeleton is not wired (no real SCM/pipe)".to_owned())
    }
}

#[cfg(windows)]
pub use windows_impl::run_named_pipe_server;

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
    use crate::ipc::QuarantineItemId;
    use crate::ipc::{CallerIdentity, Request, RequestOp, PROTOCOL_VERSION};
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
}
