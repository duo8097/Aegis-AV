//! Append-only, integrity-protected audit log.
//!
//! The audit log is separate from diagnostic logs and must never drop
//! records: writes are blocking and durable, and security actions fail when
//! their audit record cannot be committed. The audit workstream owns the
//! implementation; Phase 0 fixes the interface.

use std::path::{Path, PathBuf};

use thiserror::Error;

/// One auditable event.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    /// A scan started.
    ScanStarted {
        /// Scan mode (quick, full, custom).
        mode: String,
        /// Number of roots.
        roots: usize,
    },
    /// A scan finished.
    ScanFinished {
        /// Files examined.
        scanned: usize,
        /// Files with a malicious verdict.
        malicious: usize,
        /// Files not fully analyzed.
        incomplete: usize,
    },
    /// A file matched an exclusion pattern.
    ExclusionMatched {
        /// Excluded path.
        path: String,
        /// Pattern that matched.
        pattern: String,
    },
    /// A file was detected.
    Detection {
        /// File path.
        path: String,
        /// Verdict.
        verdict: String,
        /// Rule ids.
        rule_ids: Vec<String>,
    },
    /// An item was quarantined.
    Quarantined {
        /// Quarantine item id.
        item_id: String,
        /// Original path.
        original_path: String,
        /// SHA-256 of the content.
        sha256: String,
    },
    /// An item was restored.
    Restored {
        /// Quarantine item id.
        item_id: String,
        /// Destination path.
        destination: String,
    },
    /// An item was purged.
    Purged {
        /// Quarantine item id.
        item_id: String,
    },
    /// The configuration changed.
    ConfigurationChanged {
        /// Configuration path.
        path: String,
    },
}

impl AuditEvent {
    /// Stable event kind written to the log.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ScanStarted { .. } => "scan_started",
            Self::ScanFinished { .. } => "scan_finished",
            Self::ExclusionMatched { .. } => "exclusion_matched",
            Self::Detection { .. } => "detection",
            Self::Quarantined { .. } => "quarantined",
            Self::Restored { .. } => "restored",
            Self::Purged { .. } => "purged",
            Self::ConfigurationChanged { .. } => "configuration_changed",
        }
    }

    /// Canonical details used for the MAC and the log record.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the details cannot be serialized.
    pub fn details(&self) -> Result<serde_json::Value, AuditError> {
        serde_json::to_value(self).map_err(AuditError::from)
    }
}

/// Error from the audit log.
#[derive(Debug, Error)]
pub enum AuditError {
    /// File-system failure.
    #[error("audit I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The chain does not verify.
    #[error("audit chain is broken at sequence {0}")]
    BrokenChain(u64),
    /// The key is missing or unusable.
    #[error("audit key error: {0}")]
    Key(String),
    /// A record is malformed.
    #[error("invalid audit record: {0}")]
    InvalidRecord(String),
    /// JSON serialization failure.
    #[error("audit serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Result of verifying the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    /// Records verified.
    pub records: u64,
    /// Last verified sequence number.
    pub last_sequence: u64,
}

/// Append-only HMAC-chained audit log.
#[derive(Debug)]
pub struct AuditLog {
    _directory: PathBuf,
}

impl AuditLog {
    /// Open (or create) the log in `dir` using a 32-byte MAC key.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the directory or log files cannot be used.
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<Self, AuditError> {
        let _ = (dir, key);
        Err(AuditError::Key(
            "audit log is not implemented yet".to_owned(),
        ))
    }

    /// Append one event durably and return its sequence number.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the record cannot be written and flushed.
    pub fn append(&mut self, event: &AuditEvent) -> Result<u64, AuditError> {
        let _ = event;
        Err(AuditError::Key(
            "audit log is not implemented yet".to_owned(),
        ))
    }

    /// Verify the whole chain in `dir`.
    ///
    /// # Errors
    /// Returns [`AuditError`] if a record is malformed or the chain is broken.
    pub fn verify(dir: &Path, key: &[u8; 32]) -> Result<AuditVerification, AuditError> {
        let _ = (dir, key);
        Err(AuditError::Key(
            "audit log is not implemented yet".to_owned(),
        ))
    }

    /// Load the DPAPI-protected key at `path`, creating it if missing.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the key cannot be read, created or protected.
    pub fn load_or_create_key(path: &Path) -> Result<[u8; 32], AuditError> {
        let _ = path;
        Err(AuditError::Key(
            "audit key handling is not implemented yet".to_owned(),
        ))
    }
}
