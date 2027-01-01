use crate::ipc::RequestOp;

/// Identity of a connected client, established by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub is_system: bool,
    pub is_administrator: bool,
    /// The service's own SID/identity (allowed for self-status).
    pub is_service: bool,
    /// Authenticated session id (for auditing; 0 if unknown).
    pub session_id: u32,
}

impl CallerIdentity {
    pub fn is_admin_or_system(&self) -> bool {
        self.is_system || self.is_administrator
    }
}

/// High-level operation class for authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    ReadStatus,
    Scan,
    Quarantine,
    Restore,
    Purge,
    ReloadConfig,
    SetSchedule,
}

pub fn operation_for(op: &RequestOp) -> Operation {
    match op {
        RequestOp::Ping | RequestOp::GetStatus | RequestOp::GetScanResult { .. } => {
            Operation::ReadStatus
        }
        RequestOp::ScanNow { .. } => Operation::Scan,
        RequestOp::Quarantine { .. } => Operation::Quarantine,
        RequestOp::Restore { .. } => Operation::Restore,
        RequestOp::Purge { .. } => Operation::Purge,
        RequestOp::ReloadConfig => Operation::ReloadConfig,
        RequestOp::SetSchedule { .. } => Operation::SetSchedule,
    }
}

/// Authorize an operation. Deny by default.
///
/// M3 default (D-2, approved): admin-only connections/operations.
pub fn authorize(caller: &CallerIdentity, op: &RequestOp) -> bool {
    let _class = operation_for(op);
    // Admin-only for all meaningful operations in M3.
    // The service itself may query status.
    if caller.is_admin_or_system() {
        return true;
    }
    if caller.is_service {
        return matches!(op, RequestOp::Ping | RequestOp::GetStatus);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{DetectionId, QuarantineItemId};

    fn admin() -> CallerIdentity {
        CallerIdentity {
            is_system: false,
            is_administrator: true,
            is_service: false,
            session_id: 1,
        }
    }
    fn system() -> CallerIdentity {
        CallerIdentity {
            is_system: true,
            is_administrator: false,
            is_service: false,
            session_id: 0,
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
    fn service() -> CallerIdentity {
        CallerIdentity {
            is_system: false,
            is_administrator: false,
            is_service: true,
            session_id: 0,
        }
    }

    #[test]
    fn admin_can_do_everything() {
        let id = admin();
        assert!(authorize(&id, &RequestOp::Ping));
        assert!(authorize(
            &id,
            &RequestOp::Quarantine {
                detection_id: DetectionId("d".into())
            }
        ));
        assert!(authorize(
            &id,
            &RequestOp::Restore {
                item_id: QuarantineItemId("q".into())
            }
        ));
        assert!(authorize(
            &id,
            &RequestOp::Purge {
                item_id: QuarantineItemId("q".into())
            }
        ));
        assert!(authorize(&id, &RequestOp::ReloadConfig));
    }

    #[test]
    fn system_can_do_everything() {
        let id = system();
        assert!(authorize(
            &id,
            &RequestOp::ScanNow {
                mode: "quick".into(),
                paths: vec![]
            }
        ));
        assert!(authorize(&id, &RequestOp::SetSchedule { enabled: true }));
    }

    #[test]
    fn unprivileged_user_denied() {
        let id = user();
        assert!(!authorize(&id, &RequestOp::Ping));
        assert!(!authorize(&id, &RequestOp::GetStatus));
        assert!(!authorize(
            &id,
            &RequestOp::ScanNow {
                mode: "quick".into(),
                paths: vec![]
            }
        ));
        assert!(!authorize(
            &id,
            &RequestOp::Quarantine {
                detection_id: DetectionId("d".into())
            }
        ));
        assert!(!authorize(
            &id,
            &RequestOp::Restore {
                item_id: QuarantineItemId("q".into())
            }
        ));
        assert!(!authorize(
            &id,
            &RequestOp::Purge {
                item_id: QuarantineItemId("q".into())
            }
        ));
        assert!(!authorize(&id, &RequestOp::ReloadConfig));
    }

    #[test]
    fn service_self_can_only_read_status() {
        let id = service();
        assert!(authorize(&id, &RequestOp::Ping));
        assert!(authorize(&id, &RequestOp::GetStatus));
        assert!(!authorize(&id, &RequestOp::ReloadConfig));
        assert!(!authorize(
            &id,
            &RequestOp::Quarantine {
                detection_id: DetectionId("d".into())
            }
        ));
    }
}
