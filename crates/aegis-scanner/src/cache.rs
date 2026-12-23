//! Scan cache.
//!
//! The cache workstream owns this module. Only `Complete` results are stored;
//! a clean entry expires after the configured TTL.

use std::path::Path;

use aegis_common::{Detection, Sha256Digest, Verdict};

use crate::ScanError;

/// Cached result of one complete scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEntry {
    /// SHA-256 of the file content.
    pub sha256: Sha256Digest,
    /// Verdict of the scan.
    pub verdict: Verdict,
    /// Detections of the scan.
    pub detections: Vec<Detection>,
    /// Version of the signature database used.
    pub signature_db_version: String,
    /// Hash of the non-database engine inputs (rules, engine version).
    pub content_inputs_hash: String,
    /// Unix timestamp of the scan.
    pub scanned_at: i64,
}

/// Persistent scan cache backed by the operational database.
#[derive(Debug)]
pub struct ScanCache {
    _ttl_days: u64,
}

impl ScanCache {
    /// Open the cache at `path` with a TTL for clean entries.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the database cannot be opened.
    pub fn open(path: &Path, ttl_days: u64) -> Result<Self, ScanError> {
        let _ = path;
        Ok(Self {
            _ttl_days: ttl_days,
        })
    }

    /// Look up a still-valid cached entry for `path`.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the cache cannot be read.
    pub fn lookup(&self, path: &Path) -> Result<Option<CachedEntry>, ScanError> {
        let _ = path;
        Ok(None)
    }

    /// Store a completed scan result.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the entry cannot be written.
    pub fn store(&mut self, path: &Path, entry: &CachedEntry) -> Result<(), ScanError> {
        let _ = (path, entry);
        Ok(())
    }

    /// Drop the entry for `path`.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the cache cannot be updated.
    pub fn invalidate(&mut self, path: &Path) -> Result<(), ScanError> {
        let _ = path;
        Ok(())
    }
}
