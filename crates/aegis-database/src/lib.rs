//! SQLite persistence for Aegis AV.
//!
//! The database workstream owns this crate; Phase 0 only fixes the entry point.

use std::path::Path;

use rusqlite::Connection;

/// Errors produced by the database layer.
#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    /// SQLite failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Open an Aegis SQLite database read-only.
///
/// # Errors
/// Returns [`DatabaseError`] if the file cannot be opened or is not a valid
/// Aegis database.
pub fn open_read_only(path: &Path) -> Result<Connection, DatabaseError> {
    let _ = path;
    Err(DatabaseError::NotImplemented("database workstream"))
}
