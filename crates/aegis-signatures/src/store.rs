//! Read-only SQLite-backed signature store.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use aegis_common::{Confidence, Severity, Sha256Digest};
use aegis_database::require_user_version;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, Row};

use crate::schema::{
    METADATA_KEYS, META_CONTENT_SHA256, META_DATABASE_VERSION, META_FORMAT_VERSION,
    META_GENERATED_AT, META_SIGNATURE_COUNT, META_SOURCE, SCHEMA_VERSION,
};
use crate::{
    DatabaseManifest, DatabaseMetadata, Signature, SignatureError, SignatureStore, MAX_TEXT_LEN,
};

const LOOKUP_SQL: &str = "\
SELECT id, sha256, name, severity, confidence, source, first_seen, last_verified
FROM signatures
WHERE sha256 = ?1";

/// A signature database opened read-only.
///
/// The connection is wrapped in a [`Mutex`] so the store is `Send + Sync` and
/// can be shared by scanner workers.
#[derive(Debug)]
pub struct SqliteSignatureStore {
    connection: Mutex<Connection>,
    metadata: DatabaseMetadata,
    len: usize,
}

impl SqliteSignatureStore {
    /// Open a signature database read-only.
    ///
    /// Rejects an unknown `user_version`, runs `PRAGMA quick_check`, loads and
    /// validates the metadata and checks the declared signature count.
    ///
    /// # Errors
    /// Returns [`SignatureError`] if the file is not a valid schema-v1
    /// database.
    pub fn open(path: &Path) -> Result<Self, SignatureError> {
        let connection = aegis_database::open_read_only(path)?;
        require_user_version(&connection, SCHEMA_VERSION)?;

        let quick_check: String =
            connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if quick_check != "ok" {
            return Err(SignatureError::Invalid(format!(
                "integrity check failed: {quick_check}"
            )));
        }

        let metadata = load_metadata(&connection)?;
        if i64::from(metadata.format_version) != SCHEMA_VERSION {
            return Err(SignatureError::Invalid(format!(
                "metadata format_version {} does not match schema version {SCHEMA_VERSION}",
                metadata.format_version
            )));
        }

        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM signatures", [], |row| row.get(0))?;
        let len = usize::try_from(count)
            .map_err(|_| SignatureError::Invalid("negative signature count".to_owned()))?;
        let declared = usize::try_from(metadata.signature_count).map_err(|_| {
            SignatureError::Invalid("metadata signature_count does not fit in usize".to_owned())
        })?;
        if len != declared {
            return Err(SignatureError::Invalid(format!(
                "metadata declares {declared} signatures but the database contains {len}"
            )));
        }

        Ok(Self {
            connection: Mutex::new(connection),
            metadata,
            len,
        })
    }

    /// Verify the file against `manifest`, then open it and cross-check the
    /// manifest's optional metadata fields.
    ///
    /// # Errors
    /// Returns [`SignatureError`] on a digest mismatch or an invalid database.
    pub fn open_verified(path: &Path, manifest: &DatabaseManifest) -> Result<Self, SignatureError> {
        // Note: this is an integrity check, not a race-proof authenticity
        // boundary. M5 adds signed manifests and rollback protection.
        manifest.verify_file(path)?;
        let store = Self::open(path)?;
        if let Some(expected) = &manifest.database_version {
            if expected != &store.metadata.database_version {
                return Err(SignatureError::Invalid(format!(
                    "manifest database_version {expected} does not match database version {}",
                    store.metadata.database_version
                )));
            }
        }
        if let Some(expected) = manifest.signature_count {
            if expected != store.metadata.signature_count {
                return Err(SignatureError::Invalid(format!(
                    "manifest signature_count {expected} does not match database count {}",
                    store.metadata.signature_count
                )));
            }
        }
        Ok(store)
    }
}

impl SignatureStore for SqliteSignatureStore {
    fn metadata(&self) -> &DatabaseMetadata {
        &self.metadata
    }

    fn lookup(&self, digest: &Sha256Digest) -> Result<Option<Signature>, SignatureError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SignatureError::LockPoisoned)?;
        let mut statement = connection.prepare_cached(LOOKUP_SQL)?;
        let mut rows = statement.query(params![digest.as_bytes().as_slice()])?;
        match rows.next()? {
            Some(row) => Ok(Some(signature_from_row(row)?)),
            None => Ok(None),
        }
    }

    fn len(&self) -> usize {
        self.len
    }
}

fn load_metadata(connection: &Connection) -> Result<DatabaseMetadata, SignatureError> {
    let mut statement = connection.prepare("SELECT key, value FROM metadata")?;
    let mut pairs: BTreeMap<String, String> = BTreeMap::new();
    {
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            // Length is validated on the borrowed `ValueRef` before any
            // `String` is allocated from the untrusted row.
            let key = bounded_text(row.get_ref(0)?, "metadata key")?;
            let value = bounded_text(row.get_ref(1)?, "metadata value")?;
            if !METADATA_KEYS.contains(&key.as_str()) {
                return Err(SignatureError::Invalid(format!(
                    "unknown metadata key {key:?}"
                )));
            }
            if pairs.insert(key.clone(), value).is_some() {
                return Err(SignatureError::Invalid(format!(
                    "duplicate metadata key {key:?}"
                )));
            }
        }
    }
    drop(statement);

    let format_version = parse_metadata(&pairs, META_FORMAT_VERSION)?;
    let database_version = metadata_text(&pairs, META_DATABASE_VERSION)?;
    let generated_at = parse_metadata(&pairs, META_GENERATED_AT)?;
    let source = metadata_text(&pairs, META_SOURCE)?;
    let signature_count = parse_metadata(&pairs, META_SIGNATURE_COUNT)?;
    let content_sha256 = parse_metadata(&pairs, META_CONTENT_SHA256)?;

    Ok(DatabaseMetadata {
        format_version,
        database_version,
        generated_at,
        source,
        signature_count,
        content_sha256,
    })
}

fn parse_metadata<T: std::str::FromStr>(
    pairs: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<T, SignatureError> {
    let value = pairs
        .get(key)
        .ok_or_else(|| SignatureError::Invalid(format!("missing metadata key {key}")))?;
    value
        .parse()
        .map_err(|_| SignatureError::Invalid(format!("invalid metadata value for {key}")))
}

fn metadata_text(
    pairs: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<String, SignatureError> {
    let value = pairs
        .get(key)
        .ok_or_else(|| SignatureError::Invalid(format!("missing metadata key {key}")))?;
    crate::validate_text(key, value)?;
    Ok(value.clone())
}

/// Read a text column, rejecting oversized values before allocating.
fn bounded_text(value: ValueRef<'_>, field: &'static str) -> Result<String, SignatureError> {
    match value {
        ValueRef::Text(bytes) if bytes.len() <= MAX_TEXT_LEN => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| SignatureError::Invalid(format!("{field} is not valid UTF-8"))),
        ValueRef::Text(_) => Err(SignatureError::Invalid(format!(
            "{field} exceeds the size limit"
        ))),
        _ => Err(SignatureError::Invalid(format!("{field} is not text"))),
    }
}

fn signature_from_row(row: &Row<'_>) -> Result<Signature, SignatureError> {
    let id: i64 = row.get(0)?;
    if id <= 0 {
        return Err(SignatureError::Invalid(format!(
            "signature id {id} is not positive"
        )));
    }

    // Validate the blob length on the borrowed value, so a crafted row cannot
    // make us copy an arbitrary amount of data into a Vec first.
    let digest: [u8; 32] = match row.get_ref(1)? {
        ValueRef::Blob(bytes) => bytes
            .try_into()
            .map_err(|_| SignatureError::Invalid("signature digest is not 32 bytes".to_owned()))?,
        _ => {
            return Err(SignatureError::Invalid(
                "signature digest is not a blob".to_owned(),
            ))
        }
    };

    let name = bounded_text(row.get_ref(2)?, "name")?;
    crate::validate_text("name", &name)?;

    let severity_raw: i64 = row.get(3)?;
    let severity_value = u8::try_from(severity_raw).map_err(|_| {
        SignatureError::Invalid(format!("severity {severity_raw} is out of range 0..=4"))
    })?;
    let severity = Severity::from_u8(severity_value).ok_or_else(|| {
        SignatureError::Invalid(format!("severity {severity_raw} is out of range 0..=4"))
    })?;

    let confidence_raw: i64 = row.get(4)?;
    let confidence_value = u8::try_from(confidence_raw).map_err(|_| {
        SignatureError::Invalid(format!(
            "confidence {confidence_raw} is out of range 0..={}",
            Confidence::MAX
        ))
    })?;
    if confidence_value > Confidence::MAX {
        return Err(SignatureError::Invalid(format!(
            "confidence {confidence_raw} is out of range 0..={}",
            Confidence::MAX
        )));
    }
    // The value is already validated, so `new` cannot clamp here.
    let confidence = Confidence::new(confidence_value);

    let source = bounded_text(row.get_ref(5)?, "source")?;
    crate::validate_text("source", &source)?;

    let first_seen: Option<i64> = row.get(6)?;
    let last_verified: Option<i64> = row.get(7)?;
    for (field, value) in [("first_seen", first_seen), ("last_verified", last_verified)] {
        if value.is_some_and(|timestamp| timestamp < 0) {
            return Err(SignatureError::Invalid(format!(
                "{field} timestamp is negative"
            )));
        }
    }

    Ok(Signature {
        id,
        sha256: Sha256Digest::from_bytes(digest),
        name,
        severity,
        confidence,
        source,
        first_seen,
        last_verified,
    })
}

#[cfg(test)]
mod tests {
    use aegis_common::Sha256Digest;

    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    /// Create a schema-v1-shaped database without CHECK constraints, the shape
    /// a tampered or third-party file can have. Metadata starts valid.
    fn tampered_database(path: &Path) {
        let connection = aegis_database::open_read_write(path).expect("read-write open");
        connection
            .execute_batch(
                "PRAGMA user_version = 1;
                 CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
                 CREATE TABLE signatures (
                     id INTEGER PRIMARY KEY,
                     sha256 BLOB NOT NULL UNIQUE,
                     name TEXT NOT NULL,
                     severity INTEGER NOT NULL,
                     confidence INTEGER NOT NULL,
                     source TEXT NOT NULL,
                     first_seen INTEGER,
                     last_verified INTEGER
                 );
                 CREATE INDEX signatures_sha256 ON signatures(sha256);",
            )
            .expect("schema");
        for (key, value) in [
            ("format_version", "1"),
            ("database_version", "tampered"),
            ("generated_at", "0"),
            ("source", "unit-test"),
            ("signature_count", "0"),
            ("content_sha256", HEX),
        ] {
            connection
                .execute(
                    "INSERT INTO metadata (key, value) VALUES (?1, ?2)",
                    params![key, value],
                )
                .expect("metadata row");
        }
    }

    #[test]
    fn oversized_metadata_key_and_value_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let huge = "a".repeat(MAX_TEXT_LEN + 1);

        let path = dir.path().join("oversized-value.db");
        tampered_database(&path);
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .execute(
                    "UPDATE metadata SET value = ?1 WHERE key = 'source'",
                    params![huge],
                )
                .expect("oversized value");
        }
        let error = SqliteSignatureStore::open(&path).expect_err("oversized value");
        assert!(matches!(error, SignatureError::Invalid(_)));

        let path = dir.path().join("oversized-key.db");
        tampered_database(&path);
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .execute(
                    "INSERT INTO metadata (key, value) VALUES (?1, '1')",
                    params!["k".repeat(MAX_TEXT_LEN + 1)],
                )
                .expect("oversized key");
        }
        let error = SqliteSignatureStore::open(&path).expect_err("oversized key");
        assert!(matches!(error, SignatureError::Invalid(_)));
    }

    #[test]
    fn oversized_signature_fields_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("oversized-signature.db");
        tampered_database(&path);
        let huge = "x".repeat(MAX_TEXT_LEN + 1);
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .execute(
                    "INSERT INTO signatures (sha256, name, severity, confidence, source) \
                     VALUES (?1, ?2, 1, 50, 'unit-test')",
                    params![digest(1).as_bytes().as_slice(), huge],
                )
                .expect("oversized name");
            connection
                .execute(
                    "INSERT INTO signatures (sha256, name, severity, confidence, source) \
                     VALUES (?1, 'Ok.Name', 1, 50, ?2)",
                    params![digest(2).as_bytes().as_slice(), huge],
                )
                .expect("oversized source");
            connection
                .execute(
                    "INSERT INTO signatures (sha256, name, severity, confidence, source) \
                     VALUES (?1, 'Huge.Digest', 1, 50, 'unit-test')",
                    params![vec![0u8; 1024]],
                )
                .expect("oversized digest");
            connection
                .execute(
                    "UPDATE metadata SET value = '3' WHERE key = 'signature_count'",
                    [],
                )
                .expect("fix count");
        }

        let store = SqliteSignatureStore::open(&path).expect("metadata is valid");
        for byte in [1u8, 2] {
            let error = store.lookup(&digest(byte)).expect_err("oversized text");
            assert!(matches!(error, SignatureError::Invalid(_)));
        }

        // A lookup can never match an oversized digest (the query parameter is
        // 32 bytes), so exercise the row mapper directly.
        let connection = aegis_database::open_read_only(&path).expect("read-only open");
        let mut statement = connection
            .prepare(
                "SELECT id, sha256, name, severity, confidence, source, first_seen, last_verified \
                 FROM signatures WHERE name = 'Huge.Digest'",
            )
            .expect("prepare");
        let mut rows = statement.query([]).expect("query");
        let row = rows.next().expect("one row").expect("row");
        let error = signature_from_row(row).expect_err("oversized digest");
        assert!(matches!(error, SignatureError::Invalid(_)));
    }
}
