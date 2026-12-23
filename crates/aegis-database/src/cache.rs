//! Scan-cache and scan-session persistence.
//!
//! The cache workstream owns this module. It stores only `Complete` scan
//! results, keyed by path plus volume serial, file id, size, last-write time
//! and change time, with a TTL for clean entries.

use std::path::Path;

use crate::DatabaseError;

/// Open (or create) the operational state database and its schema.
///
/// # Errors
/// Returns [`DatabaseError`] if the database cannot be opened or migrated.
pub fn open_state(path: &Path) -> Result<rusqlite::Connection, DatabaseError> {
    let _ = path;
    Err(DatabaseError::NotImplemented("scan cache database"))
}
