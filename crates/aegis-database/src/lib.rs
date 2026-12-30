//! SQLite persistence for Aegis AV.
//!
//! Every connection is configured defensively: a bounded busy timeout,
//! `trusted_schema = OFF`, and (for read-only handles) SQLite's "defensive"
//! mode plus `query_only`. Callers never receive a bare, unconfigured
//! connection from this crate.

use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

/// Default time SQLite waits for a lock before returning `SQLITE_BUSY`.
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors produced by the database layer.
#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    /// SQLite failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// File-system failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The database path is not a regular file.
    #[error("not a regular file: {0}")]
    NotAFile(std::path::PathBuf),
    /// The on-disk schema version is not the one this build understands.
    #[error("unsupported schema version {found}, expected {expected}")]
    UnsupportedSchemaVersion {
        /// Version found in the database.
        found: i64,
        /// Version this build supports.
        expected: i64,
    },
    /// The database contents violate an invariant.
    #[error("invalid database: {0}")]
    Invalid(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Open an Aegis SQLite database read-only.
///
/// The handle is opened with `SQLITE_OPEN_READONLY`, defensive mode,
/// `PRAGMA trusted_schema = OFF`, `PRAGMA query_only = ON` and a
/// [`DEFAULT_BUSY_TIMEOUT`] busy timeout.
///
/// # Errors
/// Returns [`DatabaseError`] if the file cannot be opened or configured.
pub fn open_read_only(path: &Path) -> Result<Connection, DatabaseError> {
    // Refuse directories, devices and pipes before SQLite touches them.
    if !std::fs::metadata(path)?.is_file() {
        return Err(DatabaseError::NotAFile(path.to_path_buf()));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)?;
    configure(&connection, true)?;
    // Defense in depth: even if a caller forgets the flags, SQLite itself will
    // reject writes on this handle.
    connection.execute_batch("PRAGMA query_only = ON;")?;
    Ok(connection)
}

/// Open (or create) an Aegis SQLite database for writing.
///
/// Intended for the signature builder and updater, which write to a temporary
/// file and publish it atomically. `trusted_schema` is still disabled.
///
/// # Errors
/// Returns [`DatabaseError`] if the file cannot be opened or configured.
pub fn open_read_write(path: &Path) -> Result<Connection, DatabaseError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)?;
    configure(&connection, false)?;
    Ok(connection)
}

/// Read `PRAGMA user_version`.
///
/// # Errors
/// Returns [`DatabaseError`] if the pragma cannot be read.
pub fn user_version(connection: &Connection) -> Result<i64, DatabaseError> {
    Ok(connection.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

/// Reject a database whose `user_version` is not `expected`.
///
/// # Errors
/// Returns [`DatabaseError::UnsupportedSchemaVersion`] on a mismatch.
pub fn require_user_version(connection: &Connection, expected: i64) -> Result<(), DatabaseError> {
    let found = user_version(connection)?;
    if found != expected {
        return Err(DatabaseError::UnsupportedSchemaVersion { found, expected });
    }
    Ok(())
}

fn configure(connection: &Connection, defensive: bool) -> Result<(), DatabaseError> {
    connection.busy_timeout(DEFAULT_BUSY_TIMEOUT)?;
    if defensive {
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    }
    // A malicious database schema must never be able to run functions while
    // SQLite is merely preparing a statement.
    connection.execute_batch("PRAGMA trusted_schema = OFF;")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_database(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("sample.db");
        let connection = Connection::open(&path).expect("create database");
        connection
            .execute_batch("CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (1);")
            .expect("seed database");
        path
    }

    #[test]
    fn read_only_handle_reads_but_cannot_write() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = sample_database(&dir);
        let connection = open_read_only(&path).expect("open read-only");

        let value: i64 = connection
            .query_row("SELECT v FROM t", [], |row| row.get(0))
            .expect("select");
        assert_eq!(value, 1);

        let error = connection
            .execute("INSERT INTO t VALUES (2)", [])
            .expect_err("read-only handle must reject writes");
        assert!(matches!(error, rusqlite::Error::SqliteFailure(_, _)));
    }

    #[test]
    fn read_only_handle_is_hardened() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = sample_database(&dir);
        let connection = open_read_only(&path).expect("open read-only");

        let trusted_schema: i64 = connection
            .pragma_query_value(None, "trusted_schema", |row| row.get(0))
            .expect("trusted_schema");
        assert_eq!(trusted_schema, 0);
        let query_only: i64 = connection
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .expect("query_only");
        assert_eq!(query_only, 1);
        assert!(connection
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .expect("defensive flag"));
    }

    #[test]
    fn missing_file_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("does-not-exist.db");
        assert!(open_read_only(&path).is_err());
    }

    #[test]
    fn directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let error = open_read_only(dir.path()).expect_err("directory");
        assert!(matches!(error, DatabaseError::NotAFile(_)));
    }

    #[test]
    fn user_version_round_trips() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("version.db");
        let connection = open_read_write(&path).expect("open writable");
        connection
            .pragma_update(None, "user_version", 7)
            .expect("set version");
        assert_eq!(user_version(&connection).expect("read version"), 7);
        require_user_version(&connection, 7).expect("matching version");
        let error = require_user_version(&connection, 1).expect_err("mismatch");
        assert!(matches!(
            error,
            DatabaseError::UnsupportedSchemaVersion {
                found: 7,
                expected: 1
            }
        ));
    }
}

pub mod cache;
