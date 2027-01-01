use std::collections::BTreeMap;

use aegis_common::FileReport;
use aegis_quarantine::{QuarantineCandidate, QuarantineError};

use crate::ipc::{
    authorize, CallerIdentity, DetectionId, QuarantineItemId, Request, RequestOp, Response,
    ResponseStatus,
};

/// Server-owned detection record. Never accepted from a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionRecord {
    pub id: DetectionId,
    pub file_report: FileReport,
}

/// Lookup for detections produced/stored by the service.
pub trait DetectionStore {
    fn get_detection(&self, id: &DetectionId) -> Option<DetectionRecord>;
}

/// Quarantine persistence operations. Implementations resolve server-issued IDs;
/// callers must never pass a client-supplied path.
pub trait QuarantineStoreApi {
    fn quarantine_candidate(
        &mut self,
        candidate: &QuarantineCandidate,
    ) -> Result<String, QuarantineError>;
    fn restore_item(&mut self, item_id: &QuarantineItemId) -> Result<String, QuarantineError>;
    fn purge_item(&mut self, item_id: &QuarantineItemId) -> Result<(), QuarantineError>;
}

/// Minimal in-memory detection store for tests / early wiring.
#[derive(Debug, Default, Clone)]
pub struct InMemoryDetectionStore {
    records: BTreeMap<String, DetectionRecord>,
}

impl InMemoryDetectionStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, record: DetectionRecord) {
        self.records.insert(record.id.0.clone(), record);
    }
}

impl DetectionStore for InMemoryDetectionStore {
    fn get_detection(&self, id: &DetectionId) -> Option<DetectionRecord> {
        self.records.get(&id.0).cloned()
    }
}

/// Minimal service status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub running: bool,
    pub scan_running: bool,
    pub schedule_enabled: bool,
    pub message: String,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self {
            running: true,
            scan_running: false,
            schedule_enabled: false,
            message: "ready".to_owned(),
        }
    }
}

/// Minimal service config/state placeholder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceConfig {
    pub console_mode: bool,
}

/// Testable service dispatcher/host core (no real SCM, no real pipe).
pub struct ServiceHost<D, Q> {
    detections: D,
    quarantine: Q,
    status: ServiceStatus,
    config: ServiceConfig,
    reload_hook: Option<Box<dyn FnMut() -> Result<String, String> + Send>>,
}

impl<D, Q> ServiceHost<D, Q> {
    pub fn new(detections: D, quarantine: Q) -> Self {
        Self {
            detections,
            quarantine,
            status: ServiceStatus::default(),
            config: ServiceConfig::default(),
            reload_hook: None,
        }
    }

    pub fn with_config(mut self, config: ServiceConfig) -> Self {
        self.config = config;
        self
    }

    pub fn with_reload_hook(
        mut self,
        hook: impl FnMut() -> Result<String, String> + Send + 'static,
    ) -> Self {
        self.reload_hook = Some(Box::new(hook));
        self
    }

    #[must_use]
    pub fn status(&self) -> &ServiceStatus {
        &self.status
    }

    #[must_use]
    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    #[must_use]
    pub fn detections(&self) -> &D {
        &self.detections
    }

    #[must_use]
    pub fn detections_mut(&mut self) -> &mut D {
        &mut self.detections
    }

    #[must_use]
    pub fn quarantine_store(&self) -> &Q {
        &self.quarantine
    }

    #[must_use]
    pub fn quarantine_store_mut(&mut self) -> &mut Q {
        &mut self.quarantine
    }
}

impl<D, Q> ServiceHost<D, Q>
where
    D: DetectionStore,
    Q: QuarantineStoreApi,
{
    pub fn handle(&mut self, caller: &CallerIdentity, req: &Request) -> Response {
        if req.protocol_version != crate::ipc::PROTOCOL_VERSION {
            return Response::error(
                req.request_id,
                ResponseStatus::InvalidRequest,
                format!("unsupported protocol version {}", req.protocol_version),
            );
        }
        if !authorize(caller, &req.op) {
            return Response::error(req.request_id, ResponseStatus::Unauthorized, "unauthorized");
        }

        match &req.op {
            RequestOp::Ping => Response::ok(req.request_id, "pong"),
            RequestOp::GetStatus => Response::ok(
                req.request_id,
                format!(
                    "running={} scan_running={} schedule_enabled={} {}",
                    self.status.running,
                    self.status.scan_running,
                    self.status.schedule_enabled,
                    self.status.message
                ),
            ),
            RequestOp::ScanNow { mode, paths } => self.handle_scan_now(req.request_id, mode, paths),
            RequestOp::GetScanResult { scan_id } => Response::error(
                req.request_id,
                ResponseStatus::NotFound,
                format!("scan result not found: {scan_id}"),
            ),
            RequestOp::Quarantine { detection_id } => {
                self.handle_quarantine(req.request_id, detection_id)
            }
            RequestOp::Restore { item_id } => self.handle_restore(req.request_id, item_id),
            RequestOp::Purge { item_id } => self.handle_purge(req.request_id, item_id),
            RequestOp::ReloadConfig => {
                if let Some(hook) = &mut self.reload_hook {
                    match hook() {
                        Ok(msg) => Response::ok(req.request_id, msg),
                        Err(err) => Response::error(req.request_id, ResponseStatus::Error, err),
                    }
                } else {
                    Response::error(
                        req.request_id,
                        ResponseStatus::Error,
                        "reload not configured",
                    )
                }
            }
            RequestOp::SetSchedule { enabled } => {
                self.status.schedule_enabled = *enabled;
                Response::ok(req.request_id, format!("schedule_enabled={enabled}"))
            }
        }
    }

    fn handle_scan_now(&mut self, request_id: u64, mode: &str, paths: &[String]) -> Response {
        match mode {
            "quick" | "full" => {
                if !paths.is_empty() {
                    return Response::error(
                        request_id,
                        ResponseStatus::InvalidRequest,
                        "paths are only valid for custom scans",
                    );
                }
                self.status.scan_running = true;
                Response::ok(request_id, format!("scan requested: mode={mode}"))
            }
            "custom" => {
                if paths.is_empty() {
                    return Response::error(
                        request_id,
                        ResponseStatus::InvalidRequest,
                        "custom scan requires at least one path",
                    );
                }
                self.status.scan_running = true;
                Response::ok(
                    request_id,
                    format!("scan requested: mode=custom paths={}", paths.len()),
                )
            }
            _ => Response::error(
                request_id,
                ResponseStatus::InvalidRequest,
                format!("unsupported scan mode: {mode}"),
            ),
        }
    }

    fn handle_quarantine(&mut self, request_id: u64, detection_id: &DetectionId) -> Response {
        // Server-owned lookup only. Never accept a client-supplied path/report.
        let Some(record) = self.detections.get_detection(detection_id) else {
            return Response::error(
                request_id,
                ResponseStatus::NotFound,
                format!("detection not found: {}", detection_id.0),
            );
        };

        // Re-run the quarantine eligibility/validation on the server-owned record
        // before calling the store. This prevents stale/forged records from
        // reaching quarantine storage.
        let candidate = match QuarantineCandidate::try_new(&record.file_report) {
            Ok(candidate) => candidate,
            Err(err) => {
                return Response::error(
                    request_id,
                    ResponseStatus::InvalidRequest,
                    format!("detection not eligible for quarantine: {err}"),
                );
            }
        };

        match self.quarantine.quarantine_candidate(&candidate) {
            Ok(item_id) => Response::ok(request_id, format!("quarantined: {item_id}")),
            Err(QuarantineError::NotFound(id)) => {
                Response::error(request_id, ResponseStatus::NotFound, id)
            }
            Err(QuarantineError::NotEligible(msg)) => Response::error(
                request_id,
                ResponseStatus::InvalidRequest,
                format!("not eligible for quarantine: {msg}"),
            ),
            Err(err) => Response::error(
                request_id,
                ResponseStatus::Error,
                format!("quarantine failed: {err}"),
            ),
        }
    }

    fn handle_restore(&mut self, request_id: u64, item_id: &QuarantineItemId) -> Response {
        // Resolve/act by server-issued ID only; store must not take a path.
        match self.quarantine.restore_item(item_id) {
            Ok(detail) => Response::ok(request_id, format!("restored: {detail}")),
            Err(QuarantineError::NotFound(id)) => {
                Response::error(request_id, ResponseStatus::NotFound, id)
            }
            Err(err) => Response::error(
                request_id,
                ResponseStatus::Error,
                format!("restore failed: {err}"),
            ),
        }
    }

    fn handle_purge(&mut self, request_id: u64, item_id: &QuarantineItemId) -> Response {
        // Resolve/act by server-issued ID only; store must not take a path.
        match self.quarantine.purge_item(item_id) {
            Ok(()) => Response::ok(request_id, format!("purged: {}", item_id.0)),
            Err(QuarantineError::NotFound(id)) => {
                Response::error(request_id, ResponseStatus::NotFound, id)
            }
            Err(err) => Response::error(
                request_id,
                ResponseStatus::Error,
                format!("purge failed: {err}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{DetectionId, QuarantineItemId, Request, RequestOp, PROTOCOL_VERSION};
    use aegis_common::{
        Confidence, Detection, DetectionSource, FileReport, ScanStatus, Severity, Sha256Digest,
        Verdict,
    };
    use std::path::PathBuf;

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
            session_id: 2,
        }
    }

    fn make_request(request_id: u64, op: RequestOp) -> Request {
        Request {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            op,
        }
    }

    fn eligible_report() -> FileReport {
        FileReport {
            path: PathBuf::from(r"C:\Users\Public\malware.bin"),
            sha256: Some(Sha256Digest::from_bytes([7u8; 32])),
            size: Some(128),
            status: ScanStatus::Complete,
            verdict: Verdict::Malicious,
            detections: vec![Detection {
                rule_id: "rule-1".to_owned(),
                name: "Test.Malware".to_owned(),
                severity: Severity::High,
                confidence: Confidence::new(90),
                source: DetectionSource::Yara,
                description: "test detection".to_owned(),
            }],
            errors: Vec::new(),
        }
    }

    fn ineligible_report() -> FileReport {
        let mut report = eligible_report();
        // Heuristic-only / non-qualifying makes it ineligible for quarantine.
        report.detections = vec![Detection {
            rule_id: "heur-1".to_owned(),
            name: "Heuristic".to_owned(),
            severity: Severity::High,
            confidence: Confidence::new(90),
            source: DetectionSource::Heuristic,
            description: "heuristic only".to_owned(),
        }];
        report
    }

    #[derive(Debug, Default)]
    struct MockQuarantineStore {
        quarantine_calls: Vec<String>,
        restore_calls: Vec<String>,
        purge_calls: Vec<String>,
        next_id: usize,
        fail_quarantine: Option<String>,
    }

    impl QuarantineStoreApi for MockQuarantineStore {
        fn quarantine_candidate(
            &mut self,
            candidate: &QuarantineCandidate,
        ) -> Result<String, QuarantineError> {
            if let Some(msg) = &self.fail_quarantine {
                return Err(QuarantineError::NotEligible(msg.clone()));
            }
            self.quarantine_calls
                .push(candidate.original_path().display().to_string());
            self.next_id += 1;
            Ok(format!("q-{}", self.next_id))
        }

        fn restore_item(&mut self, item_id: &QuarantineItemId) -> Result<String, QuarantineError> {
            self.restore_calls.push(item_id.0.clone());
            if item_id.0 == "missing" {
                return Err(QuarantineError::NotFound(item_id.0.clone()));
            }
            Ok(item_id.0.clone())
        }

        fn purge_item(&mut self, item_id: &QuarantineItemId) -> Result<(), QuarantineError> {
            self.purge_calls.push(item_id.0.clone());
            if item_id.0 == "missing" {
                return Err(QuarantineError::NotFound(item_id.0.clone()));
            }
            Ok(())
        }
    }

    fn host_with_detection(
        report: FileReport,
    ) -> ServiceHost<InMemoryDetectionStore, MockQuarantineStore> {
        let mut detections = InMemoryDetectionStore::new();
        detections.insert(DetectionRecord {
            id: DetectionId("det-1".to_owned()),
            file_report: report,
        });
        ServiceHost::new(detections, MockQuarantineStore::default())
    }

    #[test]
    fn unauthorized_denied() {
        let mut host = host_with_detection(eligible_report());
        let resp = host.handle(
            &user(),
            &make_request(
                1,
                RequestOp::Quarantine {
                    detection_id: DetectionId("det-1".to_owned()),
                },
            ),
        );
        assert_eq!(resp.status, ResponseStatus::Unauthorized);
        assert!(host.quarantine_store().quarantine_calls.is_empty());
    }

    #[test]
    fn unknown_detection_id_cannot_reach_store() {
        let mut host = host_with_detection(eligible_report());
        let resp = host.handle(
            &admin(),
            &make_request(
                2,
                RequestOp::Quarantine {
                    detection_id: DetectionId("forged-or-unknown".to_owned()),
                },
            ),
        );
        assert_eq!(resp.status, ResponseStatus::NotFound);
        assert!(host.quarantine_store().quarantine_calls.is_empty());
        assert!(host.quarantine_store().restore_calls.is_empty());
        assert!(host.quarantine_store().purge_calls.is_empty());
    }

    #[test]
    fn valid_id_revalidates_and_calls_store() {
        let mut host = host_with_detection(eligible_report());
        let resp = host.handle(
            &admin(),
            &make_request(
                3,
                RequestOp::Quarantine {
                    detection_id: DetectionId("det-1".to_owned()),
                },
            ),
        );
        assert_eq!(resp.status, ResponseStatus::Ok);
        assert_eq!(resp.message, "quarantined: q-1");
        assert_eq!(host.quarantine_store().quarantine_calls.len(), 1);
        assert_eq!(
            host.quarantine_store().quarantine_calls[0],
            r"C:\Users\Public\malware.bin"
        );
    }

    #[test]
    fn ineligible_record_refused_before_store() {
        let mut host = host_with_detection(ineligible_report());
        let resp = host.handle(
            &admin(),
            &make_request(
                4,
                RequestOp::Quarantine {
                    detection_id: DetectionId("det-1".to_owned()),
                },
            ),
        );
        assert_eq!(resp.status, ResponseStatus::InvalidRequest);
        assert!(resp.message.contains("not eligible"));
        assert!(host.quarantine_store().quarantine_calls.is_empty());
    }

    #[test]
    fn restore_uses_server_issued_id_only() {
        let mut host = host_with_detection(eligible_report());
        let ok = host.handle(
            &admin(),
            &make_request(
                5,
                RequestOp::Restore {
                    item_id: QuarantineItemId("q-1".to_owned()),
                },
            ),
        );
        assert_eq!(ok.status, ResponseStatus::Ok);
        assert_eq!(
            host.quarantine_store().restore_calls,
            vec!["q-1".to_owned()]
        );

        let missing = host.handle(
            &admin(),
            &make_request(
                6,
                RequestOp::Restore {
                    item_id: QuarantineItemId("missing".to_owned()),
                },
            ),
        );
        assert_eq!(missing.status, ResponseStatus::NotFound);
    }

    #[test]
    fn purge_uses_server_issued_id_only() {
        let mut host = host_with_detection(eligible_report());
        let ok = host.handle(
            &admin(),
            &make_request(
                7,
                RequestOp::Purge {
                    item_id: QuarantineItemId("q-1".to_owned()),
                },
            ),
        );
        assert_eq!(ok.status, ResponseStatus::Ok);
        assert_eq!(host.quarantine_store().purge_calls, vec!["q-1".to_owned()]);
    }

    #[test]
    fn valid_id_but_modified_file_refused() {
        // Simulates M2 store recheck failure (digest/handle mismatch) after a valid server-issued ID resolves.
        #[derive(Debug, Default)]
        struct RefusingStore {
            calls: usize,
        }
        impl QuarantineStoreApi for RefusingStore {
            fn quarantine_candidate(
                &mut self,
                _candidate: &QuarantineCandidate,
            ) -> Result<String, QuarantineError> {
                self.calls += 1;
                Err(QuarantineError::NotEligible(
                    "digest mismatch / modified file".to_owned(),
                ))
            }
            fn restore_item(
                &mut self,
                _item_id: &QuarantineItemId,
            ) -> Result<String, QuarantineError> {
                Err(QuarantineError::NotFound("x".into()))
            }
            fn purge_item(&mut self, _item_id: &QuarantineItemId) -> Result<(), QuarantineError> {
                Err(QuarantineError::NotFound("x".into()))
            }
        }

        let mut detections = InMemoryDetectionStore::new();
        detections.insert(DetectionRecord {
            id: DetectionId("det-ok".to_owned()),
            file_report: eligible_report(),
        });
        let mut host = ServiceHost::new(detections, RefusingStore::default());
        let resp = host.handle(
            &admin(),
            &make_request(
                61,
                RequestOp::Quarantine {
                    detection_id: DetectionId("det-ok".to_owned()),
                },
            ),
        );
        // Refused (no success). Dispatcher/store classifies this as invalid/not-eligible.
        assert_ne!(resp.status, ResponseStatus::Ok);
        assert!(resp.message.contains("digest mismatch") || resp.message.contains("not eligible"));
        assert_eq!(host.quarantine_store().calls, 1);
    }

    #[test]
    fn ping_and_status_work_for_admin() {
        let mut host = host_with_detection(eligible_report());
        let pong = host.handle(&admin(), &make_request(8, RequestOp::Ping));
        assert_eq!(pong.status, ResponseStatus::Ok);
        assert_eq!(pong.message, "pong");

        let status = host.handle(&admin(), &make_request(9, RequestOp::GetStatus));
        assert_eq!(status.status, ResponseStatus::Ok);
        assert!(status.message.contains("running=true"));
    }

    #[test]
    fn unauthorized_user_cannot_restore_or_purge() {
        let mut host = host_with_detection(eligible_report());
        let restore = host.handle(
            &user(),
            &make_request(
                10,
                RequestOp::Restore {
                    item_id: QuarantineItemId("q-1".to_owned()),
                },
            ),
        );
        let purge = host.handle(
            &user(),
            &make_request(
                11,
                RequestOp::Purge {
                    item_id: QuarantineItemId("q-1".to_owned()),
                },
            ),
        );
        assert_eq!(restore.status, ResponseStatus::Unauthorized);
        assert_eq!(purge.status, ResponseStatus::Unauthorized);
        assert!(host.quarantine_store().restore_calls.is_empty());
        assert!(host.quarantine_store().purge_calls.is_empty());
    }
}
