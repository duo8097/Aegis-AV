//! Read-only SQLite-backed signature store.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use aegis_common::{Confidence, Severity, Sha256Digest};
use aegis_database::require_user_version;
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
            let key: String = row.get(0)?;
            let value: String = row.get(1)?;
            if key.len() > MAX_TEXT_LEN || value.len() > MAX_TEXT_LEN {
                return Err(SignatureError::Invalid(
                    "metadata key or value exceeds the size limit".to_owned(),
                ));
            }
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

fn signature_from_row(row: &Row<'_>) -> Result<Signature, SignatureError> {
    let id: i64 = row.get(0)?;
    if id <= 0 {
        return Err(SignatureError::Invalid(format!(
            "signature id {id} is not positive"
        )));
    }

    let digest: Vec<u8> = row.get(1)?;
    let digest: [u8; 32] = digest
        .try_into()
        .map_err(|_| SignatureError::Invalid("signature digest is not 32 bytes".to_owned()))?;

    let name: String = row.get(2)?;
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

    let source: String = row.get(5)?;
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
