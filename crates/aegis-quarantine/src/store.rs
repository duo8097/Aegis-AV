//! Encrypted quarantine storage.
//!
//! The storage workstream owns this module. Objects are AES-256-GCM encrypted
//! with per-item keys derived (HKDF-SHA256) from a machine-scope DPAPI master
//! key, stored under opaque names with an integrity hash, and indexed in
//! SQLite. Encryption is defanging, not secrecy: administrators and SYSTEM can
//! decrypt.

use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_common::Sha256Digest;

use crate::{QuarantineCandidate, QuarantineError};

/// State of a quarantined item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineStatus {
    /// Still stored in quarantine.
    Active,
    /// Restored to disk.
    Restored,
    /// Deleted after explicit purge.
    Purged,
}

/// Metadata of one quarantined item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineItem {
    /// Opaque item id.
    pub id: String,
    /// Path the file came from.
    pub original_path: PathBuf,
    /// SHA-256 of the content.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
    /// Unix timestamp of quarantine.
    pub quarantined_at: i64,
    /// Current state.
    pub status: QuarantineStatus,
    /// Human-readable detection summary.
    pub detection_summary: String,
}

/// Encrypted, integrity-checked quarantine store.
#[derive(Debug)]
pub struct QuarantineStore {
    _root: PathBuf,
}

impl QuarantineStore {
    /// Open (or create) the store under `root` with a 32-byte master key.
    ///
    /// Directory ACL verification is the caller's responsibility (the CLI
    /// performs it before opening).
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the store cannot be opened.
    pub fn open(root: &Path, master_key: [u8; 32]) -> Result<Self, QuarantineError> {
        let _ = (root, master_key);
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Load the DPAPI-protected master key at `key_path`, creating it if missing.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the key cannot be read, created or protected.
    pub fn load_or_create_master_key(key_path: &Path) -> Result<[u8; 32], QuarantineError> {
        let _ = key_path;
        Err(QuarantineError::NotImplemented("quarantine key management"))
    }

    /// Quarantine a candidate and return its item id.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the file changed since detection, is
    /// locked/running, cannot be read or written, or is a protected path.
    pub fn quarantine(
        &mut self,
        candidate: &QuarantineCandidate,
    ) -> Result<String, QuarantineError> {
        let _ = candidate;
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// List all items, newest first.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the index cannot be read.
    pub fn list(&self) -> Result<Vec<QuarantineItem>, QuarantineError> {
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Fetch one item by id.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotFound`] if the id is unknown.
    pub fn get(&self, id: &str) -> Result<QuarantineItem, QuarantineError> {
        let _ = id;
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Decrypt an item into `writer` and verify its integrity.
    ///
    /// Returns the SHA-256 of the decrypted content.
    ///
    /// # Errors
    /// Returns [`QuarantineError::Integrity`] on a hash mismatch.
    pub fn decrypt_to<W: Write>(
        &self,
        id: &str,
        writer: W,
    ) -> Result<Sha256Digest, QuarantineError> {
        let _ = (id, writer);
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Mark an item as restored.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the index cannot be updated.
    pub fn mark_restored(&mut self, id: &str) -> Result<(), QuarantineError> {
        let _ = id;
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Delete an item and its object file.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the item cannot be deleted.
    pub fn purge(&mut self, id: &str) -> Result<(), QuarantineError> {
        let _ = id;
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }

    /// Total size of stored objects in bytes.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the objects cannot be measured.
    pub fn total_size(&self) -> Result<u64, QuarantineError> {
        Err(QuarantineError::NotImplemented("quarantine storage"))
    }
}
