//! Named-pipe IPC server (M3).
//!
//! Security requirements (Windows, enforced by this module):
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` to prevent pipe name squatting.
//! - `PIPE_REJECT_REMOTE_CLIENTS` to reject SMB/remote clients.
//! - Restrictive DACL allowing only SYSTEM and built-in Administrators.
//! - Client token/SID check on every connection before dispatching.
//! - No impersonation for filesystem actions (identity used only for authz).
//! - Size caps on frames; malformed/oversized frames rejected.
//! - Bounded connection handling, per-connection deadline, rate limit, request-id replay/dedupe.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::ipc::{
    decode_message, encode_message, CallerIdentity, Request, Response, ResponseStatus,
};
use crate::service::{DetectionStore, QuarantineStoreApi, ServiceHost};

/// Named pipe path for local Aegis IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\aegis-av-m3";
pub const MAX_INSTANCES: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeServerConfig {
    pub pipe_name: String,
    pub max_instances: u32,
    pub max_frame_bytes: usize,
    pub max_requests_per_connection: u32,
    pub rate_window_ms: u64,
    pub connection_deadline_ms: u64,
    pub read_timeout_ms: u64,
}

impl Default for PipeServerConfig {
    fn default() -> Self {
        let svc = aegis_common::config::ServiceConfig::default();
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            max_instances: svc.ipc_max_connections.max(1) as u32,
            max_frame_bytes: crate::ipc::codec::MAX_FRAME_BYTES,
            max_requests_per_connection: svc.ipc_max_requests_per_connection,
            rate_window_ms: svc.ipc_rate_limit_window_ms,
            connection_deadline_ms: svc.ipc_connection_deadline_ms,
            read_timeout_ms: svc.ipc_read_timeout_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchResult {
    pub response: Response,
}

/// Per-connection anti-abuse state.
#[derive(Debug)]
pub struct ConnectionState {
    seen_ids: HashSet<u64>,
    last_id: Option<u64>,
    request_count: u32,
    window_started: Instant,
    connected_at: Instant,
}

impl ConnectionState {
    #[must_use]
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            seen_ids: HashSet::new(),
            last_id: None,
            request_count: 0,
            window_started: now,
            connected_at: now,
        }
    }

    pub fn check_request_id(&mut self, id: u64) -> Result<(), &'static str> {
        if let Some(last) = self.last_id {
            if id <= last {
                return Err("request_id must be monotonic per connection");
            }
        }
        if !self.seen_ids.insert(id) {
            return Err("duplicate request_id (replay)");
        }
        self.last_id = Some(id);
        Ok(())
    }

    pub fn check_rate(&mut self, max_requests: u32, window: Duration) -> Result<(), &'static str> {
        if self.window_started.elapsed() > window {
            self.window_started = Instant::now();
            self.request_count = 0;
        }
        self.request_count = self.request_count.saturating_add(1);
        if self.request_count > max_requests {
            return Err("rate limit exceeded");
        }
        Ok(())
    }

    pub fn check_deadline(&self, max_age: Duration) -> Result<(), &'static str> {
        if self.connected_at.elapsed() > max_age {
            return Err("connection deadline exceeded");
        }
        Ok(())
    }
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::new()
    }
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

/// Dispatch a frame with per-connection replay/rate/deadline enforcement.
pub fn dispatch_frame_with_state<D, Q>(
    host: &mut ServiceHost<D, Q>,
    caller: &CallerIdentity,
    frame: &[u8],
    state: &mut ConnectionState,
    config: &PipeServerConfig,
) -> Vec<u8>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    if let Err(msg) = state.check_deadline(Duration::from_millis(config.connection_deadline_ms)) {
        let resp = Response::error(0, ResponseStatus::InvalidRequest, msg);
        return encode_message(&resp).unwrap_or_default();
    }
    if let Err(msg) = state.check_rate(
        config.max_requests_per_connection,
        Duration::from_millis(config.rate_window_ms),
    ) {
        let resp = Response::error(0, ResponseStatus::InvalidRequest, msg);
        return encode_message(&resp).unwrap_or_default();
    }
    let response = match decode_message::<Request>(frame) {
        Ok((request, _used)) => {
            if let Err(msg) = state.check_request_id(request.request_id) {
                Response::error(request.request_id, ResponseStatus::InvalidRequest, msg)
            } else {
                host.handle(caller, &request)
            }
        }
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
        let _ = aegis_common::win32_pipe::flush_pipe(&server);
        let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
        if let Err(err) = result {
            tracing::warn!(error = %err, "pipe connection closed after error");
        }
    }
}

/// Bounded-concurrent named-pipe server.
/// Creates `max_instances` pipe instances (first uses FILE_FLAG_FIRST_PIPE_INSTANCE for
/// anti-squatting; rest are additional instances of the same pipe). Each instance is served
/// by a dedicated worker thread that loops accept->handle(deadline)->disconnect. This bounds
/// concurrency to `max_instances` and ensures a stalled client on one instance cannot hold
/// other workers (each worker has its own read timeout + CancelIoEx+disconnect+join).
#[cfg(windows)]
pub fn run_named_pipe_server_concurrent<D, Q>(
    host: std::sync::Arc<std::sync::Mutex<ServiceHost<D, Q>>>,
    config: PipeServerConfig,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), String>
where
    D: DetectionStore + Send + 'static,
    Q: QuarantineStoreApi + Send + 'static,
{
    run_named_pipe_server_concurrent_with_ready(host, config, stop, None)
}

#[cfg(windows)]
pub fn run_named_pipe_server_concurrent_with_ready<D, Q>(
    host: std::sync::Arc<std::sync::Mutex<ServiceHost<D, Q>>>,
    config: PipeServerConfig,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ready: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
) -> Result<(), String>
where
    D: DetectionStore + Send + 'static,
    Q: QuarantineStoreApi + Send + 'static,
{
    run_named_pipe_server_concurrent_with_ready_and_errors(host, config, stop, ready, None)
}

#[cfg(windows)]
pub fn run_named_pipe_server_concurrent_with_ready_and_errors<D, Q>(
    host: std::sync::Arc<std::sync::Mutex<ServiceHost<D, Q>>>,
    config: PipeServerConfig,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ready: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    errors: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
) -> Result<(), String>
where
    D: DetectionStore + Send + 'static,
    Q: QuarantineStoreApi + Send + 'static,
{
    use std::sync::atomic::Ordering;
    let max = config.max_instances.max(1) as usize;
    // Create all instances up front (deterministic readiness, surfaces CreateNamedPipe errors
    // to caller, and ensures first-instance anti-squatting is checked before accepting work).
    // Only the FIRST instance carries FILE_FLAG_FIRST_PIPE_INSTANCE; all instances carry the same
    // explicit DACL and PIPE_REJECT_REMOTE_CLIENTS.
    let mut servers = Vec::with_capacity(max);
    for i in 0..max {
        let first = i == 0;
        let server = aegis_common::win32_pipe::create_pipe_server_instance(
            &config.pipe_name,
            config.max_instances,
            64 * 1024,
            64 * 1024,
            first,
        )
        .map_err(|e| {
            let code = e.raw_os_error().unwrap_or(0);
            format!(
                "create pipe instance failed (index={i} first={first} max_instances={} os_error={code}): {e}",
                config.max_instances
            )
        })?;
        servers.push(server);
        if let Some(r) = &ready {
            r.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    for server in servers {
        let host = host.clone();
        let cfg = config.clone();
        let stop = stop.clone();
        let errors = errors.clone();
        workers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Err(e) = aegis_common::win32_pipe::connect_pipe(&server) {
                    let code = e.raw_os_error().unwrap_or(0);
                    let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let msg = format!("connect pipe failed os_error={code}: {e}");
                    eprintln!("[pipe-server] {msg}");
                    if let Some(es) = &errors {
                        let mut v = es.lock().unwrap();
                        if v.len() < 32 {
                            v.push(msg.clone());
                        }
                    }
                    tracing::warn!(error = %e, os_error = code, "connect pipe failed");
                    continue;
                }
                let res = handle_one_connection_locked(&server, &host, &cfg);
                let _ = aegis_common::win32_pipe::flush_pipe(&server);
                let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
                if let Err(err) = res {
                    eprintln!("[pipe-server] connection error: {err}");
                    if let Some(es) = &errors {
                        let mut v = es.lock().unwrap();
                        if v.len() < 32 {
                            v.push(err.clone());
                        }
                    }
                    tracing::warn!(error = %err, "pipe connection closed after error");
                }
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

#[cfg(windows)]
fn handle_one_connection_locked<D, Q>(
    server: &aegis_common::win32_pipe::PipeServer,
    host: &std::sync::Arc<std::sync::Mutex<ServiceHost<D, Q>>>,
    config: &PipeServerConfig,
) -> Result<(), String>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    let mut state = ConnectionState::new();
    let deadline = Duration::from_millis(config.connection_deadline_ms);
    let read_timeout = Duration::from_millis(config.read_timeout_ms);
    state.check_deadline(deadline).map_err(|e| e.to_owned())?;
    // Read first: ImpersonateNamedPipeClient requires data to have been read from the pipe.
    let frame = read_frame_with_timeout(server, config.max_frame_bytes, read_timeout)?;
    let identity = aegis_common::win32_pipe::pipe_client_identity(server)
        .map_err(|e| format!("client identity verification failed (fail closed): {e}"))?;
    let caller = CallerIdentity {
        is_system: identity.is_system,
        is_administrator: identity.is_administrator,
        is_service: false,
        session_id: 0,
    };
    let out = {
        let mut host = host.lock().map_err(|_| "host lock poisoned".to_owned())?;
        dispatch_frame_with_state(&mut host, &caller, &frame, &mut state, config)
    };
    aegis_common::win32_pipe::write_pipe_frame(server, &out)
        .map_err(|e| format!("write frame failed: {e}"))?;
    // Give client a bounded window to read response before we disconnect.
    // Wait for client to close its end (read -> broken pipe/EOF) or timeout; then we disconnect.
    // This prevents DisconnectNamedPipe from discarding unread response bytes.
    let _ = read_frame_with_timeout(server, config.max_frame_bytes, Duration::from_millis(200));
    Ok(())
}

#[cfg(windows)]
pub fn handle_one_connection<D, Q>(
    server: &aegis_common::win32_pipe::PipeServer,
    host: &mut ServiceHost<D, Q>,
    config: &PipeServerConfig,
) -> Result<(), String>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    let mut state = ConnectionState::new();
    let deadline = Duration::from_millis(config.connection_deadline_ms);
    let read_timeout = Duration::from_millis(config.read_timeout_ms);

    state.check_deadline(deadline).map_err(|e| e.to_owned())?;
    // Read first: ImpersonateNamedPipeClient requires data to have been read from the pipe.
    let frame = read_frame_with_timeout(server, config.max_frame_bytes, read_timeout)?;
    let identity = aegis_common::win32_pipe::pipe_client_identity(server)
        .map_err(|e| format!("client identity verification failed (fail closed): {e}"))?;
    let caller = CallerIdentity {
        is_system: identity.is_system,
        is_administrator: identity.is_administrator,
        is_service: false,
        session_id: 0,
    };
    let out = dispatch_frame_with_state(host, &caller, &frame, &mut state, config);
    aegis_common::win32_pipe::write_pipe_frame(server, &out)
        .map_err(|e| format!("write frame failed: {e}"))?;
    // Bounded drain: wait for client to close/read-complete before disconnecting.
    let _ = read_frame_with_timeout(server, config.max_frame_bytes, Duration::from_millis(200));
    // Single-request-per-connection keeps the surface small and bounded.
    Ok(())
}

#[cfg(windows)]
pub fn read_frame_with_timeout(
    server: &aegis_common::win32_pipe::PipeServer,
    max_len: usize,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    use std::sync::mpsc;
    // Read in a helper thread so a stalled client cannot hold the service loop forever.
    // On timeout we disconnect the pipe endpoint to break the blocking ReadFile, then join
    // the reader thread (no lingering reader). CancelIoEx is best-effort here (NULL overlapped
    // targets the calling thread, not the reader thread's synchronous ReadFile); DisconnectNamedPipe
    // is the effective unblock. Synchronous ReadFile was chosen over full OVERLAPPED for
    // single-request-per-connection simplicity while preserving a hard deadline + guaranteed join.
    let (tx, rx) = mpsc::channel();
    let handle = server.raw_handle_value();
    let reader = std::thread::spawn(move || {
        let r = aegis_common::win32_pipe::read_pipe_frame_from_handle(handle, max_len)
            .map_err(|e| e.to_string());
        let _ = tx.send(r);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(frame)) => {
            let _ = reader.join();
            Ok(frame)
        }
        Ok(Err(e)) => {
            let _ = reader.join();
            Err(format!("read frame failed: {e}"))
        }
        Err(_) => {
            let _ = aegis_common::win32_pipe::cancel_pipe_io(server);
            let _ = aegis_common::win32_pipe::disconnect_pipe(server);
            let _ = reader.join();
            Err("read timeout (stalled client)".to_owned())
        }
    }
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
    fn req(id: u64, op: RequestOp) -> Vec<u8> {
        encode_message(&Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: id,
            op,
        })
        .unwrap()
    }
    fn decode_resp(bytes: &[u8]) -> Response {
        let (r, _): (Response, _) = decode_message(bytes).unwrap();
        r
    }

    #[test]
    fn dispatch_frame_round_trips_ping() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let out = dispatch_frame(&mut host, &admin(), &req(42, RequestOp::Ping));
        let resp = decode_resp(&out);
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.status, ResponseStatus::Ok);
    }

    #[test]
    fn dispatch_frame_rejects_garbage() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let resp = decode_resp(&dispatch_frame(&mut host, &admin(), b"not a frame"));
        assert_eq!(resp.status, ResponseStatus::InvalidRequest);
    }

    #[test]
    fn unauthorized_caller_is_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let resp = decode_resp(&dispatch_frame(
            &mut host,
            &user(),
            &req(7, RequestOp::Ping),
        ));
        assert_eq!(resp.status, ResponseStatus::Unauthorized);
    }

    #[test]
    fn forged_quarantine_path_frame_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let body = br#"{"protocol_version":1,"request_id":1,"op":{"type":"quarantine","path":"C:\\Windows\\system32\\cmd.exe","file_report":{"verdict":"malicious"}}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let resp = decode_resp(&dispatch_frame(&mut host, &admin(), &frame));
        assert_eq!(resp.status, ResponseStatus::InvalidRequest);
    }

    #[test]
    fn oversized_frame_rejected_by_decoder() {
        let big = vec![b'a'; crate::ipc::codec::MAX_FRAME_BYTES + 1];
        let mut frame = Vec::new();
        frame.extend_from_slice(&(big.len() as u32).to_le_bytes());
        frame.extend_from_slice(&big);
        let err = decode_message::<Request>(&frame).unwrap_err();
        assert!(matches!(err, crate::ipc::FrameError::BodyTooLarge(_)));
    }

    #[test]
    fn replay_duplicate_request_id_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let mut state = ConnectionState::new();
        let cfg = PipeServerConfig::default();
        let r1 = decode_resp(&dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(1, RequestOp::Ping),
            &mut state,
            &cfg,
        ));
        assert_eq!(r1.status, ResponseStatus::Ok);
        let r2 = decode_resp(&dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(1, RequestOp::Ping),
            &mut state,
            &cfg,
        ));
        assert_eq!(r2.status, ResponseStatus::InvalidRequest);
        assert!(r2.message.contains("duplicate") || r2.message.contains("monotonic"));
    }

    #[test]
    fn non_monotonic_request_id_refused() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let mut state = ConnectionState::new();
        let cfg = PipeServerConfig::default();
        let _ = dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(10, RequestOp::Ping),
            &mut state,
            &cfg,
        );
        let r2 = decode_resp(&dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(9, RequestOp::Ping),
            &mut state,
            &cfg,
        ));
        assert_eq!(r2.status, ResponseStatus::InvalidRequest);
    }

    #[test]
    fn flood_rate_limited() {
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), NoopStore);
        let mut state = ConnectionState::new();
        let cfg = PipeServerConfig {
            max_requests_per_connection: 2,
            rate_window_ms: 60_000,
            ..PipeServerConfig::default()
        };
        let _ = dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(1, RequestOp::Ping),
            &mut state,
            &cfg,
        );
        let _ = dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(2, RequestOp::Ping),
            &mut state,
            &cfg,
        );
        let r3 = decode_resp(&dispatch_frame_with_state(
            &mut host,
            &admin(),
            &req(3, RequestOp::Ping),
            &mut state,
            &cfg,
        ));
        assert_eq!(r3.status, ResponseStatus::InvalidRequest);
        assert!(r3.message.contains("rate limit"));
    }

    #[test]
    fn pipe_config_defaults_match_service_config() {
        let svc = aegis_common::config::ServiceConfig::default();
        let pipe = PipeServerConfig::default();
        assert_eq!(pipe.max_instances, svc.ipc_max_connections as u32);
        assert_eq!(
            pipe.max_requests_per_connection,
            svc.ipc_max_requests_per_connection
        );
        assert_eq!(pipe.rate_window_ms, svc.ipc_rate_limit_window_ms);
        assert_eq!(pipe.read_timeout_ms, svc.ipc_read_timeout_ms);
        assert_eq!(pipe.connection_deadline_ms, svc.ipc_connection_deadline_ms);
        assert_eq!(pipe.max_frame_bytes, crate::ipc::codec::MAX_FRAME_BYTES);
    }

    #[test]
    fn rate_limit_max_requests_behavior_changes_with_config() {
        let mut s = ConnectionState::new();
        assert!(s.check_rate(1, Duration::from_secs(10)).is_ok());
        assert!(
            s.check_rate(1, Duration::from_secs(10)).is_err(),
            "max=1 rejects 2nd"
        );
        let mut s2 = ConnectionState::new();
        assert!(s2.check_rate(2, Duration::from_secs(10)).is_ok());
        assert!(
            s2.check_rate(2, Duration::from_secs(10)).is_ok(),
            "max=2 allows 2nd"
        );
    }

    #[test]
    fn rate_limit_window_behavior_changes_with_config() {
        let mut s = ConnectionState::new();
        s.window_started = std::time::Instant::now() - Duration::from_millis(100);
        s.request_count = 5;
        assert!(
            s.check_rate(5, Duration::from_millis(50)).is_ok(),
            "expired window resets"
        );
        let mut s2 = ConnectionState::new();
        s2.window_started = std::time::Instant::now() - Duration::from_millis(100);
        s2.request_count = 5;
        assert!(
            s2.check_rate(5, Duration::from_millis(10_000)).is_err(),
            "active window enforces"
        );
    }

    #[test]
    fn connection_deadline_behavior_changes_with_config() {
        let mut s = ConnectionState::new();
        s.connected_at = std::time::Instant::now() - Duration::from_millis(100);
        assert!(
            s.check_deadline(Duration::from_millis(50)).is_err(),
            "short deadline rejects"
        );
        let mut s2 = ConnectionState::new();
        s2.connected_at = std::time::Instant::now() - Duration::from_millis(100);
        assert!(
            s2.check_deadline(Duration::from_millis(10_000)).is_ok(),
            "larger deadline allows"
        );
    }

    #[test]
    fn replay_window_request_id_behavior_changes() {
        let mut s = ConnectionState::new();
        assert!(s.check_request_id(1).is_ok());
        assert!(s.check_request_id(1).is_err(), "replay rejected");
        assert!(s.check_request_id(0).is_err(), "non-monotonic rejected");
        assert!(s.check_request_id(2).is_ok(), "next monotonic accepted");
    }
}
