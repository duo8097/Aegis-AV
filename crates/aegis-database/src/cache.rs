//! Scan-cache and scan-session persistence.
//!
//! The cache workstream owns this module. It stores only `Complete` scan
//! results, keyed by path plus volume serial, file id, size, last-write time
//! and change time, with a TTL for clean entries.
//!
//! The operational state database (`data_dir\state\aegis-state.db`) is shared
//! by the M2 features, so its layout is versioned with `PRAGMA user_version`.
//! This module owns schema version 1 (`scan_cache` and `scan_session`); later
//! workstreams append their own migration step instead of editing version 1.

use std::path::Path;

use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, Row};

use crate::DatabaseError;

/// Schema version of the operational state database understood by this build.
pub const SCHEMA_VERSION: i64 = 1;

/// Verdict strings accepted in the scan cache.
///
/// They are the lowercase names of `aegis_common::Verdict`; this crate does not
/// depend on `aegis-common`, so the vocabulary is repeated here and validated
/// on both write and read.
pub const KNOWN_VERDICTS: [&str; 4] = ["clean", "suspicious", "malicious", "unknown"];

/// Longest accepted path/root text, in bytes (Windows allows ~32k UTF-16).
const MAX_PATH_LEN: usize = 32 * 1024;
/// Longest accepted verdict/version/hash text, in bytes.
const MAX_SHORT_TEXT_LEN: usize = 1024;
/// Longest accepted serialized detections text, in bytes.
const MAX_DETECTIONS_LEN: usize = 1024 * 1024;

const SCHEMA_V1: &str = "\
CREATE TABLE scan_cache (
    path TEXT PRIMARY KEY,
    volume_serial INTEGER NOT NULL,
    file_id BLOB NOT NULL,
    size INTEGER NOT NULL,
    last_write_time INTEGER NOT NULL,
    change_time INTEGER NOT NULL,
    sha256 BLOB NOT NULL,
    verdict TEXT NOT NULL,
    detections TEXT NOT NULL,
    signature_db_version TEXT NOT NULL,
    content_inputs_hash TEXT NOT NULL,
    scanned_at INTEGER NOT NULL
);
CREATE INDEX scan_cache_scanned_at ON scan_cache(scanned_at);
CREATE TABLE scan_session (
    id INTEGER PRIMARY KEY,
    root TEXT NOT NULL,
    last_path TEXT,
    status TEXT NOT NULL,
    started INTEGER NOT NULL,
    updated INTEGER NOT NULL
);
";

const UPSERT_SCAN_SQL: &str = "\
INSERT INTO scan_cache (
    path, volume_serial, file_id, size, last_write_time, change_time, sha256,
    verdict, detections, signature_db_version, content_inputs_hash, scanned_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
ON CONFLICT(path) DO UPDATE SET
    volume_serial = excluded.volume_serial,
    file_id = excluded.file_id,
    size = excluded.size,
    last_write_time = excluded.last_write_time,
    change_time = excluded.change_time,
    sha256 = excluded.sha256,
    verdict = excluded.verdict,
    detections = excluded.detections,
    signature_db_version = excluded.signature_db_version,
    content_inputs_hash = excluded.content_inputs_hash,
    scanned_at = excluded.scanned_at";

const LOOKUP_SCAN_SQL: &str = "\
SELECT
    path, volume_serial, file_id, size, last_write_time, change_time, sha256,
    verdict, detections, signature_db_version, content_inputs_hash, scanned_at
FROM scan_cache
WHERE path = ?1";

const UPSERT_SESSION_SQL: &str = "\
INSERT INTO scan_session (id, root, last_path, status, started, updated)
VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT(id) DO UPDATE SET
    root = excluded.root,
    last_path = excluded.last_path,
    status = excluded.status,
    started = excluded.started,
    updated = excluded.updated";

const LOOKUP_SESSION_SQL: &str = "\
SELECT id, root, last_path, status, started, updated
FROM scan_session
WHERE id = ?1";

/// Open (or create) the operational state database and its schema.
///
/// The handle is writable (`query_only` is explicitly off), but hardened like
/// every other Aegis connection: SQLite defensive mode, `trusted_schema = OFF`,
/// foreign keys on and a bounded busy timeout. A missing parent directory is
/// created. A version 0 database is migrated to [`SCHEMA_VERSION`]; a newer or
/// unknown version is rejected with
/// [`DatabaseError::UnsupportedSchemaVersion`].
///
/// # Errors
/// Returns [`DatabaseError`] if the database cannot be opened or migrated.
pub fn open_state(path: &Path) -> Result<Connection, DatabaseError> {
    if path.exists() && !path.metadata()?.is_file() {
        return Err(DatabaseError::NotAFile(path.to_path_buf()));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(crate::DEFAULT_BUSY_TIMEOUT)?;
    // Defensive mode blocks schema writes from untrusted SQL while still
    // allowing ordinary writes on this handle.
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA query_only = OFF;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;",
    )?;
    migrate(&connection)?;
    Ok(connection)
}

/// Bring `connection` up to [`SCHEMA_VERSION`].
///
/// Later workstreams add a new match arm for their version; never edit the
/// statements of an already shipped version.
fn migrate(connection: &Connection) -> Result<(), DatabaseError> {
    let found = crate::user_version(connection)?;
    match found {
        0 => {
            let transaction = connection.unchecked_transaction()?;
            transaction.execute_batch(SCHEMA_V1)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            transaction.commit()?;
            Ok(())
        }
        SCHEMA_VERSION => {
            // A database that claims v1 must actually contain the schema.
            ensure_table(connection, "scan_cache")?;
            ensure_table(connection, "scan_session")?;
            Ok(())
        }
        found => Err(DatabaseError::UnsupportedSchemaVersion {
            found,
            expected: SCHEMA_VERSION,
        }),
    }
}

/// Check that `table` exists by preparing a statement against it.
///
/// `table` is always a compile-time constant from this module.
fn ensure_table(connection: &Connection, table: &str) -> Result<(), DatabaseError> {
    let sql = format!("SELECT 1 FROM {table} LIMIT 0");
    if connection.prepare(&sql).is_err() {
        return Err(DatabaseError::Invalid(format!(
            "schema v{SCHEMA_VERSION} is missing table {table}"
        )));
    }
    Ok(())
}

/// One persisted scan-cache row.
///
/// Identity columns (`volume_serial`, `file_id`, `size`, `last_write_time`,
/// `change_time`) together with `path` form the cache key. `sha256` is exactly
/// 32 bytes, `verdict` one of [`KNOWN_VERDICTS`] and `detections` the
/// serialized detection list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCacheRecord {
    /// Normalized absolute path.
    pub path: String,
    /// Serial number of the volume holding the file.
    pub volume_serial: u64,
    /// 128-bit file id, unique on the volume.
    pub file_id: [u8; 16],
    /// File size in bytes.
    pub size: u64,
    /// Last-write time in 100 ns units since 1601-01-01 (FILETIME).
    pub last_write_time: u64,
    /// Change time in 100 ns units since 1601-01-01 (FILETIME).
    pub change_time: u64,
    /// SHA-256 of the file content.
    pub sha256: [u8; 32],
    /// Verdict string, one of [`KNOWN_VERDICTS`].
    pub verdict: String,
    /// Serialized detections.
    pub detections: String,
    /// Version of the signature database used.
    pub signature_db_version: String,
    /// Hash of the non-database engine inputs.
    pub content_inputs_hash: String,
    /// Unix timestamp of the scan.
    pub scanned_at: i64,
}

impl ScanCacheRecord {
    /// Reject values this module would refuse to read back.
    fn validate(&self) -> Result<(), DatabaseError> {
        validate_path_text("path", &self.path)?;
        if !KNOWN_VERDICTS.contains(&self.verdict.as_str()) {
            return Err(DatabaseError::Invalid(format!(
                "unknown verdict {:?}",
                self.verdict
            )));
        }
        validate_short_text("signature_db_version", &self.signature_db_version)?;
        validate_short_text("content_inputs_hash", &self.content_inputs_hash)?;
        if self.detections.len() > MAX_DETECTIONS_LEN {
            return Err(DatabaseError::Invalid(
                "detections exceed the size limit".to_owned(),
            ));
        }
        if self.scanned_at < 0 {
            return Err(DatabaseError::Invalid("scanned_at is negative".to_owned()));
        }
        for (field, value) in [
            ("volume_serial", self.volume_serial),
            ("size", self.size),
            ("last_write_time", self.last_write_time),
            ("change_time", self.change_time),
        ] {
            to_sql_integer(value, field)?;
        }
        Ok(())
    }
}

/// One persisted scan-session checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSessionRecord {
    /// Session id.
    pub id: i64,
    /// Root that is being scanned.
    pub root: String,
    /// Last completed path, for `--resume`.
    pub last_path: Option<String>,
    /// Free-form session status.
    pub status: String,
    /// Unix timestamp the session started.
    pub started: i64,
    /// Unix timestamp of the last checkpoint.
    pub updated: i64,
}

/// Writable handle for the operational state database.
///
/// It owns the hardened connection from [`open_state`] and exposes the
/// scan-cache and scan-session operations the scanner needs, so a caller can
/// use the cache without depending on `rusqlite` directly.
#[derive(Debug)]
pub struct StateStore {
    connection: Connection,
}

impl StateStore {
    /// Open (or create) the operational database at `path`.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the database cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, DatabaseError> {
        Ok(Self {
            connection: open_state(path)?,
        })
    }

    /// Wrap an already configured connection.
    #[must_use]
    pub fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// The underlying connection.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Insert or replace the row for `record.path`.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the record is invalid or cannot be written.
    pub fn upsert_scan(&self, record: &ScanCacheRecord) -> Result<(), DatabaseError> {
        record.validate()?;
        self.connection
            .prepare_cached(UPSERT_SCAN_SQL)?
            .execute(params![
                record.path,
                to_sql_integer(record.volume_serial, "volume_serial")?,
                record.file_id.as_slice(),
                to_sql_integer(record.size, "size")?,
                to_sql_integer(record.last_write_time, "last_write_time")?,
                to_sql_integer(record.change_time, "change_time")?,
                record.sha256.as_slice(),
                record.verdict,
                record.detections,
                record.signature_db_version,
                record.content_inputs_hash,
                record.scanned_at,
            ])?;
        Ok(())
    }

    /// Read the row for `path`.
    ///
    /// A row that fails validation (wrong digest length, unknown verdict,
    /// negative timestamp, ...) is deleted and reported as a miss instead of
    /// being returned or panicking.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] only for a real query failure.
    pub fn lookup_scan(&self, path: &str) -> Result<Option<ScanCacheRecord>, DatabaseError> {
        validate_path_text("path", path)?;
        let record = {
            let mut statement = self.connection.prepare_cached(LOOKUP_SCAN_SQL)?;
            let mut rows = statement.query(params![path])?;
            match rows.next()? {
                Some(row) => scan_record_from_row(row),
                None => return Ok(None),
            }
        };
        match record {
            Some(record) => Ok(Some(record)),
            None => {
                // Best effort: a corrupt row must never turn a lookup into an
                // error, and dropping it keeps the cache from growing garbage.
                self.delete_scan(path).ok();
                Ok(None)
            }
        }
    }

    /// Delete the row for `path`, returning whether one existed.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the delete fails.
    pub fn delete_scan(&self, path: &str) -> Result<bool, DatabaseError> {
        validate_path_text("path", path)?;
        let deleted = self
            .connection
            .prepare_cached("DELETE FROM scan_cache WHERE path = ?1")?
            .execute(params![path])?;
        Ok(deleted > 0)
    }

    /// Number of scan-cache rows.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the count fails.
    pub fn count_scans(&self) -> Result<u64, DatabaseError> {
        let count: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM scan_cache", [], |row| row.get(0))?;
        u64::try_from(count)
            .map_err(|_| DatabaseError::Invalid("negative scan-cache count".to_owned()))
    }

    /// Evict the oldest rows (by `scanned_at`, then path) so at most
    /// `max_rows` remain.
    ///
    /// Returns the number of deleted rows.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the eviction fails.
    pub fn evict_oldest_scans(&self, max_rows: u64) -> Result<u64, DatabaseError> {
        let count = self.count_scans()?;
        if count <= max_rows {
            return Ok(0);
        }
        let excess = i64::try_from(count - max_rows).map_err(|_| {
            DatabaseError::Invalid("eviction count does not fit in SQLite INTEGER".to_owned())
        })?;
        let deleted = self.connection.execute(
            "DELETE FROM scan_cache WHERE path IN (
                 SELECT path FROM scan_cache
                 ORDER BY scanned_at ASC, path ASC
                 LIMIT ?1
             )",
            params![excess],
        )?;
        u64::try_from(deleted)
            .map_err(|_| DatabaseError::Invalid("negative deletion count".to_owned()))
    }

    /// Insert or replace a scan-session checkpoint.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] if the session is invalid or cannot be written.
    pub fn save_session(&self, session: &ScanSessionRecord) -> Result<(), DatabaseError> {
        validate_session(session)?;
        self.connection
            .prepare_cached(UPSERT_SESSION_SQL)?
            .execute(params![
                session.id,
                session.root,
                session.last_path,
                session.status,
                session.started,
                session.updated,
            ])?;
        Ok(())
    }

    /// Read a scan-session checkpoint.
    ///
    /// An unreadable or invalid session row is reported as `None`.
    ///
    /// # Errors
    /// Returns [`DatabaseError`] only for a real query failure.
    pub fn load_session(&self, id: i64) -> Result<Option<ScanSessionRecord>, DatabaseError> {
        let mut statement = self.connection.prepare_cached(LOOKUP_SESSION_SQL)?;
        let mut rows = statement.query(params![id])?;
        match rows.next()? {
            Some(row) => Ok(session_record_from_row(row)),
            None => Ok(None),
        }
    }
}

fn validate_session(session: &ScanSessionRecord) -> Result<(), DatabaseError> {
    if session.id < 0 {
        return Err(DatabaseError::Invalid("session id is negative".to_owned()));
    }
    validate_path_text("root", &session.root)?;
    if let Some(last_path) = &session.last_path {
        validate_path_text("last_path", last_path)?;
    }
    if session.status.is_empty() || session.status.len() > MAX_SHORT_TEXT_LEN {
        return Err(DatabaseError::Invalid(
            "session status is empty or too long".to_owned(),
        ));
    }
    if session.started < 0 || session.updated < 0 {
        return Err(DatabaseError::Invalid(
            "session timestamps are negative".to_owned(),
        ));
    }
    Ok(())
}

fn validate_path_text(field: &str, value: &str) -> Result<(), DatabaseError> {
    if value.is_empty() || value.len() > MAX_PATH_LEN {
        return Err(DatabaseError::Invalid(format!(
            "{field} is empty or exceeds the size limit"
        )));
    }
    Ok(())
}

fn validate_short_text(field: &str, value: &str) -> Result<(), DatabaseError> {
    if value.is_empty() || value.len() > MAX_SHORT_TEXT_LEN {
        return Err(DatabaseError::Invalid(format!(
            "{field} is empty or exceeds the size limit"
        )));
    }
    Ok(())
}

/// Convert an unsigned value to the signed SQLite integer representation.
fn to_sql_integer(value: u64, field: &str) -> Result<i64, DatabaseError> {
    i64::try_from(value)
        .map_err(|_| DatabaseError::Invalid(format!("{field} does not fit in a SQLite INTEGER")))
}

/// Map a row to a record, returning `None` for any invalid value.
fn scan_record_from_row(row: &Row<'_>) -> Option<ScanCacheRecord> {
    let path = bounded_text(row.get_ref(0).ok()?, MAX_PATH_LEN)?;
    if path.is_empty() {
        return None;
    }
    let volume_serial = non_negative(row.get::<_, i64>(1).ok()?)?;
    let file_id = fixed_blob::<16>(row.get_ref(2).ok()?)?;
    let size = non_negative(row.get::<_, i64>(3).ok()?)?;
    let last_write_time = non_negative(row.get::<_, i64>(4).ok()?)?;
    let change_time = non_negative(row.get::<_, i64>(5).ok()?)?;
    let sha256 = fixed_blob::<32>(row.get_ref(6).ok()?)?;
    let verdict = bounded_text(row.get_ref(7).ok()?, MAX_SHORT_TEXT_LEN)?;
    if !KNOWN_VERDICTS.contains(&verdict.as_str()) {
        return None;
    }
    let detections = bounded_text(row.get_ref(8).ok()?, MAX_DETECTIONS_LEN)?;
    let signature_db_version = bounded_text(row.get_ref(9).ok()?, MAX_SHORT_TEXT_LEN)?;
    let content_inputs_hash = bounded_text(row.get_ref(10).ok()?, MAX_SHORT_TEXT_LEN)?;
    let scanned_at = row.get::<_, i64>(11).ok()?;
    if scanned_at < 0 {
        return None;
    }

    Some(ScanCacheRecord {
        path,
        volume_serial,
        file_id,
        size,
        last_write_time,
        change_time,
        sha256,
        verdict,
        detections,
        signature_db_version,
        content_inputs_hash,
        scanned_at,
    })
}

/// Map a row to a session, returning `None` for any invalid value.
fn session_record_from_row(row: &Row<'_>) -> Option<ScanSessionRecord> {
    let id = row.get::<_, i64>(0).ok()?;
    if id < 0 {
        return None;
    }
    let root = bounded_text(row.get_ref(1).ok()?, MAX_PATH_LEN)?;
    if root.is_empty() {
        return None;
    }
    let last_path = match row.get_ref(2).ok()? {
        ValueRef::Null => None,
        value => Some(bounded_text(value, MAX_PATH_LEN)?),
    };
    let status = bounded_text(row.get_ref(3).ok()?, MAX_SHORT_TEXT_LEN)?;
    if status.is_empty() {
        return None;
    }
    let started = row.get::<_, i64>(4).ok()?;
    let updated = row.get::<_, i64>(5).ok()?;
    if started < 0 || updated < 0 {
        return None;
    }

    Some(ScanSessionRecord {
        id,
        root,
        last_path,
        status,
        started,
        updated,
    })
}

/// Read a text column, rejecting non-UTF-8 and oversized values before
/// allocating.
fn bounded_text(value: ValueRef<'_>, max: usize) -> Option<String> {
    match value {
        ValueRef::Text(bytes) if bytes.len() <= max => {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
        _ => None,
    }
}

/// Read a blob column of exactly `N` bytes.
fn fixed_blob<const N: usize>(value: ValueRef<'_>) -> Option<[u8; N]> {
    match value {
        ValueRef::Blob(bytes) if bytes.len() == N => bytes.try_into().ok(),
        _ => None,
    }
}

fn non_negative(value: i64) -> Option<u64> {
    u64::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("temporary directory should be created")
    }

    fn record(path: &str) -> ScanCacheRecord {
        ScanCacheRecord {
            path: path.to_owned(),
            volume_serial: 0x1234_5678,
            file_id: [7u8; 16],
            size: 42,
            last_write_time: 100,
            change_time: 200,
            sha256: [9u8; 32],
            verdict: "clean".to_owned(),
            detections: "[]".to_owned(),
            signature_db_version: "db-1".to_owned(),
            content_inputs_hash: "engine-1".to_owned(),
            scanned_at: 1_000,
        }
    }

    #[test]
    fn open_state_creates_a_writable_hardened_schema() {
        let dir = tempdir();
        let path = dir.path().join("state").join("aegis-state.db");
        let connection = open_state(&path).expect("open state");

        assert_eq!(crate::user_version(&connection).expect("version"), 1);
        let query_only: i64 = connection
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .expect("query_only");
        assert_eq!(query_only, 0, "the state handle must be writable");
        let trusted_schema: i64 = connection
            .pragma_query_value(None, "trusted_schema", |row| row.get(0))
            .expect("trusted_schema");
        assert_eq!(trusted_schema, 0);
        assert!(connection
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .expect("defensive flag"));

        connection
            .execute(
                "INSERT INTO scan_cache (
                     path, volume_serial, file_id, size, last_write_time, change_time,
                     sha256, verdict, detections, signature_db_version,
                     content_inputs_hash, scanned_at
                 ) VALUES ('C:\\a', 1, x'00', 1, 1, 1, x'00', 'clean', '[]', 'db', 'engine', 1)",
                [],
            )
            .expect("writes must work on the state handle");
    }

    #[test]
    fn open_state_is_idempotent() {
        let dir = tempdir();
        let path = dir.path().join("aegis-state.db");
        {
            let first = open_state(&path).expect("first open");
            assert_eq!(crate::user_version(&first).expect("version"), 1);
        }
        let second = open_state(&path).expect("second open");
        assert_eq!(crate::user_version(&second).expect("version"), 1);
    }

    #[test]
    fn open_state_rejects_an_unknown_schema_version() {
        let dir = tempdir();
        let path = dir.path().join("future.db");
        {
            let connection = open_state(&path).expect("open state");
            connection
                .pragma_update(None, "user_version", 99)
                .expect("set future version");
        }
        let error = open_state(&path).expect_err("future schema must be rejected");
        assert!(matches!(
            error,
            DatabaseError::UnsupportedSchemaVersion {
                found: 99,
                expected: SCHEMA_VERSION
            }
        ));
    }

    #[test]
    fn open_state_rejects_a_directory() {
        let dir = tempdir();
        let error = open_state(dir.path()).expect_err("directory");
        assert!(matches!(error, DatabaseError::NotAFile(_)));
    }

    #[test]
    fn scan_rows_round_trip_and_overwrite() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");
        let mut row = record("C:\\Windows\\a.dll");
        store.upsert_scan(&row).expect("insert");
        assert_eq!(store.count_scans().expect("count"), 1);
        assert_eq!(
            store.lookup_scan(&row.path).expect("lookup"),
            Some(row.clone())
        );

        row.verdict = "malicious".to_owned();
        row.scanned_at = 2_000;
        store.upsert_scan(&row).expect("update");
        assert_eq!(store.count_scans().expect("count"), 1);
        assert_eq!(store.lookup_scan(&row.path).expect("lookup"), Some(row));
        assert_eq!(store.lookup_scan("C:\\missing").expect("miss"), None);
    }

    #[test]
    fn invalid_records_are_rejected_on_write() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");

        let mut bad = record("C:\\a");
        bad.verdict = "totally-fine".to_owned();
        assert!(matches!(
            store.upsert_scan(&bad),
            Err(DatabaseError::Invalid(_))
        ));

        let mut bad = record("C:\\a");
        bad.scanned_at = -1;
        assert!(matches!(
            store.upsert_scan(&bad),
            Err(DatabaseError::Invalid(_))
        ));

        let bad = record("");
        assert!(matches!(
            store.upsert_scan(&bad),
            Err(DatabaseError::Invalid(_))
        ));
        assert_eq!(store.count_scans().expect("count"), 0);
    }

    #[test]
    fn corrupt_rows_are_skipped_and_deleted() {
        let dir = tempdir();
        let path = dir.path().join("state.db");
        let store = StateStore::open(&path).expect("open store");
        store.upsert_scan(&record("C:\\good")).expect("insert");
        // Bypass the typed API to simulate a tampered database.
        let connection = store.connection();
        for (key, verdict, digest, scanned_at) in [
            ("C:\\bad-digest", "clean", vec![0u8; 3], 1),
            ("C:\\bad-verdict", "not-a-verdict", vec![0u8; 32], 1),
            ("C:\\bad-time", "clean", vec![0u8; 32], -1),
        ] {
            connection
                .execute(
                    "INSERT INTO scan_cache (
                         path, volume_serial, file_id, size, last_write_time,
                         change_time, sha256, verdict, detections,
                         signature_db_version, content_inputs_hash, scanned_at
                     ) VALUES (?1, 1, x'00', 1, 1, 1, ?2, ?3, '[]', 'db', 'engine', ?4)",
                    params![key, digest, verdict, scanned_at],
                )
                .expect("insert corrupt row");
        }
        assert_eq!(store.count_scans().expect("count"), 4);

        for key in ["C:\\bad-digest", "C:\\bad-verdict", "C:\\bad-time"] {
            assert_eq!(store.lookup_scan(key).expect("lookup"), None, "{key}");
        }
        assert_eq!(store.count_scans().expect("count"), 1);
        assert!(store.lookup_scan("C:\\good").expect("lookup").is_some());
    }

    #[test]
    fn delete_removes_a_row() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");
        store.upsert_scan(&record("C:\\a")).expect("insert");
        assert!(store.delete_scan("C:\\a").expect("delete"));
        assert!(!store.delete_scan("C:\\a").expect("delete again"));
        assert_eq!(store.lookup_scan("C:\\a").expect("lookup"), None);
    }

    #[test]
    fn eviction_keeps_the_newest_rows() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");
        for index in 0..5 {
            let mut row = record(&format!("C:\\file-{index}"));
            row.scanned_at = i64::from(index);
            store.upsert_scan(&row).expect("insert");
        }

        assert_eq!(store.evict_oldest_scans(3).expect("evict"), 2);
        assert_eq!(store.count_scans().expect("count"), 3);
        for index in 0..2 {
            assert_eq!(
                store
                    .lookup_scan(&format!("C:\\file-{index}"))
                    .expect("lookup"),
                None
            );
        }
        for index in 2..5 {
            assert!(store
                .lookup_scan(&format!("C:\\file-{index}"))
                .expect("lookup")
                .is_some());
        }
        assert_eq!(store.evict_oldest_scans(3).expect("no-op"), 0);
    }

    #[test]
    fn sessions_round_trip() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");
        let session = ScanSessionRecord {
            id: 1,
            root: "C:\\".to_owned(),
            last_path: Some("C:\\Windows\\a.dll".to_owned()),
            status: "running".to_owned(),
            started: 10,
            updated: 20,
        };
        store.save_session(&session).expect("save");
        assert_eq!(store.load_session(1).expect("load"), Some(session.clone()));

        let resumed = ScanSessionRecord {
            last_path: None,
            status: "complete".to_owned(),
            updated: 30,
            ..session
        };
        store.save_session(&resumed).expect("update");
        assert_eq!(store.load_session(1).expect("load"), Some(resumed));
        assert_eq!(store.load_session(2).expect("missing"), None);
    }

    #[test]
    fn invalid_sessions_are_rejected_and_skipped() {
        let dir = tempdir();
        let store = StateStore::open(&dir.path().join("state.db")).expect("open store");

        let invalid = ScanSessionRecord {
            id: 1,
            root: "C:\\".to_owned(),
            last_path: None,
            status: String::new(),
            started: 0,
            updated: 0,
        };
        assert!(matches!(
            store.save_session(&invalid),
            Err(DatabaseError::Invalid(_))
        ));

        store
            .connection()
            .execute(
                "INSERT INTO scan_session (id, root, last_path, status, started, updated)
                 VALUES (2, 'C:\\', NULL, 'running', -1, 0)",
                [],
            )
            .expect("insert corrupt session");
        assert_eq!(store.load_session(2).expect("load"), None);
    }
}
