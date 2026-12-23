//! Restore and purge with path safety.
//!
//! The restore workstream owns this module. Restores are explicit and
//! user-confirmed, never overwrite an existing file, and refuse protected
//! destinations.

use std::path::PathBuf;

use aegis_common::Sha256Digest;

use crate::store::QuarantineStore;
use crate::{ProtectedPaths, QuarantineError};

/// Options for restoring an item.
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Explicit destination directory. Required when the original directory no
    /// longer exists.
    pub destination: Option<PathBuf>,
    /// The caller already obtained confirmation from the user.
    pub confirmed: bool,
}

/// Result of a successful restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Where the file was written.
    pub destination: PathBuf,
    /// SHA-256 of the restored content.
    pub sha256: Sha256Digest,
}

/// Restore a quarantined item.
///
/// Writes to a temporary file in the destination directory, verifies the
/// decrypted hash, then renames without replacing an existing file. Refuses
/// when the destination exists, when the original directory is gone and no
/// `--to` was given, and for protected paths.
///
/// # Errors
/// Returns [`QuarantineError`] if the restore is refused or fails.
pub fn restore(
    store: &mut QuarantineStore,
    id: &str,
    options: &RestoreOptions,
    protected: &ProtectedPaths,
) -> Result<RestoreOutcome, QuarantineError> {
    let _ = (store, id, options, protected);
    Err(QuarantineError::NotImplemented("quarantine restore"))
}

/// Permanently delete a quarantined item after explicit confirmation.
///
/// # Errors
/// Returns [`QuarantineError`] if the purge is refused or fails.
pub fn purge(
    store: &mut QuarantineStore,
    id: &str,
    confirmed: bool,
) -> Result<(), QuarantineError> {
    let _ = (store, id, confirmed);
    Err(QuarantineError::NotImplemented("quarantine purge"))
}
