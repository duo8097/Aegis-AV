//! Bounded file reading, hashing and scan orchestration.
//!
//! The scanner workstream owns this module; Phase 0 fixes the interface.

use std::path::Path;

use aegis_common::{Config, FileReport, ScanStatus, Sha256Digest, Verdict};
use aegis_detection::DetectionEngine;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors that abort a whole scan.
#[derive(Debug, Error)]
pub enum ScanError {
    /// Filesystem or setup failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Result of scanning a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// One entry per file that was examined or skipped.
    pub files: Vec<FileReport>,
}

impl ScanReport {
    /// Whether any file was classified malicious.
    #[must_use]
    pub fn has_malicious(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.verdict == Verdict::Malicious)
    }

    /// Whether any file could not be fully analyzed.
    #[must_use]
    pub fn has_incomplete(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.status != ScanStatus::Complete)
    }
}

/// Hash in-memory bytes with SHA-256.
#[must_use]
pub fn hash_bytes(data: &[u8]) -> Sha256Digest {
    let digest = Sha256::digest(data);
    let mut bytes = [0u8; Sha256Digest::LENGTH];
    bytes.copy_from_slice(&digest);
    Sha256Digest::from_bytes(bytes)
}

/// Scan a file or directory tree with the given configuration and engine.
///
/// # Errors
/// Returns [`ScanError`] when the scan cannot be started at all.
pub fn scan_path(
    path: &Path,
    config: &Config,
    engine: &DetectionEngine,
) -> Result<ScanReport, ScanError> {
    let _ = (path, config, engine);
    Err(ScanError::NotImplemented("scanner workstream"))
}
