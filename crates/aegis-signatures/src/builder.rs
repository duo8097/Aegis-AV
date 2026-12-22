//! Atomic writer for native signature databases.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_common::Sha256Digest;
use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::manifest::file_sha256;
use crate::schema::{
    META_CONTENT_SHA256, META_DATABASE_VERSION, META_FORMAT_VERSION, META_GENERATED_AT,
    META_SIGNATURE_COUNT, META_SOURCE, SCHEMA_V1, SCHEMA_VERSION,
};
use crate::{DatabaseManifest, SignatureError, SignatureRecord};

/// Domain separator for the logical content digest stored in metadata.
const CONTENT_DIGEST_DOMAIN: &[u8] = b"aegis-signatures-content-v1\0";

/// How often a unique temporary file name is retried on collision.
const TEMP_FILE_ATTEMPTS: u32 = 16;

/// Builds a schema-v1 signature database and publishes it atomically.
///
/// Records are kept sorted by digest, so insertion order does not affect the
/// resulting file or content digest.
#[derive(Debug, Clone)]
pub struct SignatureDatabaseBuilder {
    database_version: String,
    generated_at: i64,
    source: String,
    records: BTreeMap<Sha256Digest, SignatureRecord>,
}

impl SignatureDatabaseBuilder {
    /// Start a builder for a database with the given content version and
    /// provenance. `generated_at` defaults to the current time.
    #[must_use]
    pub fn new(database_version: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            database_version: database_version.into(),
            generated_at: now_unix(),
            source: source.into(),
            records: BTreeMap::new(),
        }
    }

    /// Override the generation timestamp (useful for reproducible builds).
    #[must_use]
    pub fn generated_at(mut self, timestamp: i64) -> Self {
        self.generated_at = timestamp;
        self
    }

    /// Add one signature.
    ///
    /// # Errors
    /// Rejects a duplicate digest or an invalid record.
    pub fn insert(&mut self, record: SignatureRecord) -> Result<(), SignatureError> {
        validate_record(&record)?;
        if self.records.contains_key(&record.sha256) {
            return Err(SignatureError::DuplicateSignature(record.sha256));
        }
        self.records.insert(record.sha256, record);
        Ok(())
    }

    /// Number of queued signatures.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no signature has been queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Write and atomically publish the database, returning its manifest.
    ///
    /// The database is written to a temporary file in the target directory,
    /// fsynced, hashed and then renamed over `path`. The previous file stays
    /// untouched until the rename succeeds.
    ///
    /// # Errors
    /// Returns [`SignatureError`] on invalid content or I/O failure.
    pub fn build(&self, path: &Path) -> Result<DatabaseManifest, SignatureError> {
        self.build_inner(path, None)
    }

    /// Like [`Self::build`], and also write the manifest to `manifest_path`.
    ///
    /// The manifest is prepared before the database is published, so a
    /// manifest I/O error leaves the old database in place. A crash between
    /// the two renames leaves a manifest that does not match the database,
    /// which is rejected by verification (fail closed).
    ///
    /// # Errors
    /// Returns [`SignatureError`] on invalid content or I/O failure.
    pub fn build_with_manifest(
        &self,
        database_path: &Path,
        manifest_path: &Path,
    ) -> Result<DatabaseManifest, SignatureError> {
        self.build_inner(database_path, Some(manifest_path))
    }

    fn build_inner(
        &self,
        database_path: &Path,
        manifest_path: Option<&Path>,
    ) -> Result<DatabaseManifest, SignatureError> {
        self.validate()?;
        let content_sha256 = self.content_digest()?;

        let temporary_database = TempFile::reserve(database_path)?;
        write_database(self, temporary_database.path(), content_sha256)?;
        temporary_database.sync()?;
        let sha256 = file_sha256(temporary_database.path())?;
        let manifest = DatabaseManifest {
            sha256,
            database_version: Some(self.database_version.clone()),
            signature_count: Some(self.signature_count()?),
        };

        // Reserve and fill the manifest first: if this fails, the database is
        // still the old one.
        let pending_manifest = match manifest_path {
            Some(path) => {
                let temporary = TempFile::reserve(path)?;
                temporary.write_and_sync(manifest.to_text().as_bytes())?;
                Some((temporary, path))
            }
            None => None,
        };

        temporary_database.publish(database_path)?;
        if let Some((temporary, path)) = pending_manifest {
            temporary.publish(path)?;
        }
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), SignatureError> {
        crate::validate_text("database_version", &self.database_version)?;
        crate::validate_text("source", &self.source)?;
        let _ = self.signature_count()?;
        for record in self.records.values() {
            validate_record(record)?;
        }
        Ok(())
    }

    fn signature_count(&self) -> Result<u64, SignatureError> {
        u64::try_from(self.records.len())
            .map_err(|_| SignatureError::Invalid("too many signatures".to_owned()))
    }

    /// SHA-256 over a canonical encoding of the metadata fields that matter
    /// for content identity and every signature, sorted by digest.
    fn content_digest(&self) -> Result<Sha256Digest, SignatureError> {
        let mut hasher = Sha256::new();
        hasher.update(CONTENT_DIGEST_DOMAIN);
        update_length_prefixed(&mut hasher, self.database_version.as_bytes())?;
        hasher.update(self.signature_count()?.to_le_bytes());
        for record in self.records.values() {
            hasher.update(record.sha256.as_bytes());
            update_length_prefixed(&mut hasher, record.name.as_bytes())?;
            hasher.update([record.severity.as_u8(), record.confidence.get()]);
            update_length_prefixed(&mut hasher, record.source.as_bytes())?;
            update_optional_timestamp(&mut hasher, record.first_seen);
            update_optional_timestamp(&mut hasher, record.last_verified);
        }
        let digest = hasher.finalize();
        let bytes: [u8; 32] = digest
            .as_slice()
            .try_into()
            .map_err(|_| SignatureError::Invalid("unexpected SHA-256 output length".to_owned()))?;
        Ok(Sha256Digest::from_bytes(bytes))
    }

    fn metadata_pairs(
        &self,
        content_sha256: Sha256Digest,
    ) -> Result<Vec<(&'static str, String)>, SignatureError> {
        Ok(vec![
            (META_FORMAT_VERSION, SCHEMA_VERSION.to_string()),
            (META_DATABASE_VERSION, self.database_version.clone()),
            (META_GENERATED_AT, self.generated_at.to_string()),
            (META_SOURCE, self.source.clone()),
            (META_SIGNATURE_COUNT, self.signature_count()?.to_string()),
            (META_CONTENT_SHA256, content_sha256.to_hex()),
        ])
    }
}

fn write_database(
    builder: &SignatureDatabaseBuilder,
    path: &Path,
    content_sha256: Sha256Digest,
) -> Result<(), SignatureError> {
    let mut connection = aegis_database::open_read_write(path)?;
    // Keep journal files in memory: the published database must be a single
    // file, and a failed build is discarded anyway.
    let _: String = connection.query_row("PRAGMA journal_mode = MEMORY", [], |row| row.get(0))?;
    connection.execute_batch("PRAGMA synchronous = FULL;")?;
    connection.execute_batch(SCHEMA_V1)?;

    {
        let transaction = connection.transaction()?;
        {
            let mut insert_metadata =
                transaction.prepare("INSERT INTO metadata (key, value) VALUES (?1, ?2)")?;
            for (key, value) in builder.metadata_pairs(content_sha256)? {
                insert_metadata.execute(params![key, value])?;
            }

            let mut insert_signature = transaction.prepare(
                "INSERT INTO signatures \
                 (sha256, name, severity, confidence, source, first_seen, last_verified) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for record in builder.records.values() {
                insert_signature.execute(params![
                    record.sha256.as_bytes().as_slice(),
                    record.name,
                    i64::from(record.severity.as_u8()),
                    i64::from(record.confidence.get()),
                    record.source,
                    record.first_seen,
                    record.last_verified,
                ])?;
            }
        }
        transaction.commit()?;
    }

    let quick_check: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if quick_check != "ok" {
        return Err(SignatureError::Invalid(format!(
            "new database failed its integrity check: {quick_check}"
        )));
    }
    connection
        .close()
        .map_err(|(_, error)| SignatureError::from(error))?;
    Ok(())
}

fn update_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), SignatureError> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| SignatureError::Invalid("field exceeds the u32 length limit".to_owned()))?;
    hasher.update(length.to_le_bytes());
    hasher.update(bytes);
    Ok(())
}

fn update_optional_timestamp(hasher: &mut Sha256, value: Option<i64>) {
    match value {
        Some(timestamp) => {
            hasher.update([1u8]);
            hasher.update(timestamp.to_le_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn validate_record(record: &SignatureRecord) -> Result<(), SignatureError> {
    crate::validate_text("signature name", &record.name)?;
    crate::validate_text("signature source", &record.source)?;
    for (field, value) in [
        ("first_seen", record.first_seen),
        ("last_verified", record.last_verified),
    ] {
        if value.is_some_and(|timestamp| timestamp < 0) {
            return Err(SignatureError::Invalid(format!(
                "{field} timestamp is negative"
            )));
        }
    }
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// A reserved temporary file that is removed on drop unless published.
struct TempFile {
    path: PathBuf,
    published: bool,
}

impl TempFile {
    fn reserve(target: &Path) -> Result<Self, SignatureError> {
        let file_name = target
            .file_name()
            .ok_or_else(|| SignatureError::Invalid(format!("path {target:?} has no file name")))?;
        let parent = target.parent().unwrap_or_else(|| Path::new(""));
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        for _ in 0..TEMP_FILE_ATTEMPTS {
            let attempt = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let mut name = OsString::from(file_name);
            name.push(format!(".tmp-{}-{nanos}-{attempt}", std::process::id()));
            let path = parent.join(name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    drop(file);
                    return Ok(Self {
                        path,
                        published: false,
                    });
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(SignatureError::Invalid(
            "could not create a unique temporary file".to_owned(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn sync(&self) -> Result<(), SignatureError> {
        // Windows requires a writable handle for FlushFileBuffers.
        OpenOptions::new()
            .write(true)
            .open(&self.path)?
            .sync_all()?;
        Ok(())
    }

    fn write_and_sync(&self, bytes: &[u8]) -> Result<(), SignatureError> {
        let mut file = OpenOptions::new().write(true).open(&self.path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn publish(mut self, target: &Path) -> Result<(), SignatureError> {
        // `rename` replaces an existing file atomically on both Unix and
        // Windows (MoveFileEx with MOVEFILE_REPLACE_EXISTING).
        std::fs::rename(&self.path, target)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use aegis_common::{Confidence, Severity};

    use super::*;
    use crate::{SignatureStore, SqliteSignatureStore};

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    fn record(byte: u8) -> SignatureRecord {
        SignatureRecord {
            sha256: digest(byte),
            name: format!("Test.Signature.{byte}"),
            severity: Severity::High,
            confidence: Confidence::new(80),
            source: "unit-test".to_owned(),
            first_seen: Some(1_700_000_000),
            last_verified: Some(1_700_000_100),
        }
    }

    fn builder() -> SignatureDatabaseBuilder {
        let mut builder =
            SignatureDatabaseBuilder::new("2026.12.22", "unit-test").generated_at(1_700_000_000);
        for byte in 1..=3 {
            builder.insert(record(byte)).expect("insert");
        }
        builder
    }

    #[test]
    fn schema_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        let manifest = builder().build(&path).expect("build");

        let store = SqliteSignatureStore::open(&path).expect("open");
        assert_eq!(store.len(), 3);
        assert!(!store.is_empty());
        assert_eq!(store.metadata().format_version, 1);
        assert_eq!(store.metadata().database_version, "2026.12.22");
        assert_eq!(store.metadata().generated_at, 1_700_000_000);
        assert_eq!(store.metadata().source, "unit-test");
        assert_eq!(store.metadata().signature_count, 3);
        assert_eq!(manifest.signature_count, Some(3));
        assert_eq!(manifest.database_version.as_deref(), Some("2026.12.22"));
        assert_eq!(manifest.sha256, file_sha256(&path).expect("hash"));

        for byte in 1..=3 {
            let found = store.lookup(&digest(byte)).expect("lookup").expect("hit");
            assert_eq!(found.sha256, digest(byte));
            assert_eq!(found.name, format!("Test.Signature.{byte}"));
            assert_eq!(found.severity, Severity::High);
            assert_eq!(found.confidence.get(), 80);
            assert_eq!(found.source, "unit-test");
            assert_eq!(found.first_seen, Some(1_700_000_000));
            assert_eq!(found.last_verified, Some(1_700_000_100));
            assert_eq!(found.id, i64::from(byte));
        }

        let connection = aegis_database::open_read_only(&path).expect("read-only open");
        assert_eq!(
            aegis_database::user_version(&connection).expect("version"),
            1
        );
    }

    #[test]
    fn lookup_miss_and_empty_database() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("empty.db");
        let empty = SignatureDatabaseBuilder::new("empty", "unit-test").generated_at(0);
        assert!(empty.is_empty());
        let manifest = empty.build(&path).expect("build");
        assert_eq!(manifest.signature_count, Some(0));

        let store = SqliteSignatureStore::open(&path).expect("open");
        assert_eq!(store.len(), 0);
        assert!(store.is_empty());
        assert!(store.lookup(&digest(1)).expect("lookup").is_none());
    }

    #[test]
    fn duplicate_digest_is_rejected() {
        let mut only_one = SignatureDatabaseBuilder::new("v1", "unit-test");
        only_one.insert(record(1)).expect("first insert");
        let error = only_one.insert(record(1)).expect_err("duplicate insert");
        assert!(matches!(error, SignatureError::DuplicateSignature(d) if d == digest(1)));

        // The UNIQUE constraint also protects databases written directly.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        builder().build(&path).expect("build");
        let connection = aegis_database::open_read_write(&path).expect("read-write open");
        let error = connection
            .execute(
                "INSERT INTO signatures (sha256, name, severity, confidence, source) \
                 VALUES (?1, 'duplicate', 1, 50, 'test')",
                params![digest(1).as_bytes().as_slice()],
            )
            .expect_err("unique constraint");
        assert!(matches!(error, rusqlite::Error::SqliteFailure(_, _)));
    }

    #[test]
    fn unknown_user_version_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        builder().build(&path).expect("build");
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .pragma_update(None, "user_version", 2)
                .expect("bump version");
        }
        let error = SqliteSignatureStore::open(&path).expect_err("must reject");
        assert!(matches!(
            error,
            SignatureError::Database(aegis_database::DatabaseError::UnsupportedSchemaVersion {
                found: 2,
                expected: 1
            })
        ));
    }

    #[test]
    fn corrupted_files_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");

        let garbage = dir.path().join("garbage.db");
        std::fs::write(&garbage, b"this is definitely not a sqlite database")
            .expect("write garbage");
        assert!(SqliteSignatureStore::open(&garbage).is_err());

        let truncated = dir.path().join("truncated.db");
        builder().build(&truncated).expect("build");
        let length = std::fs::metadata(&truncated).expect("metadata").len();
        assert!(length > 1);
        OpenOptions::new()
            .write(true)
            .open(&truncated)
            .expect("open for truncation")
            .set_len(length / 2)
            .expect("truncate");
        assert!(SqliteSignatureStore::open(&truncated).is_err());
    }

    #[test]
    fn manifest_mismatch_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        let manifest = builder().build(&path).expect("build");

        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open for append");
        file.write_all(b"tampered").expect("append");
        drop(file);

        let error = manifest.verify_file(&path).expect_err("mismatch");
        assert!(matches!(error, SignatureError::ManifestMismatch { .. }));
        let error = SqliteSignatureStore::open_verified(&path, &manifest)
            .expect_err("mismatch before open");
        assert!(matches!(error, SignatureError::ManifestMismatch { .. }));
    }

    #[test]
    fn manifest_metadata_is_cross_checked() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        let manifest = builder().build(&path).expect("build");

        let mut wrong = manifest.clone();
        wrong.database_version = Some("other".to_owned());
        let error = SqliteSignatureStore::open_verified(&path, &wrong).expect_err("version");
        assert!(matches!(error, SignatureError::Invalid(_)));

        let mut wrong = manifest;
        wrong.signature_count = Some(99);
        let error = SqliteSignatureStore::open_verified(&path, &wrong).expect_err("count");
        assert!(matches!(error, SignatureError::Invalid(_)));
    }

    #[test]
    fn build_is_deterministic_and_replaces_atomically() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");

        let forward = builder().build(&path).expect("first build");
        let first_bytes = std::fs::read(&path).expect("read first");

        let mut reverse =
            SignatureDatabaseBuilder::new("2026.12.22", "unit-test").generated_at(1_700_000_000);
        for byte in (1..=3).rev() {
            reverse.insert(record(byte)).expect("insert");
        }
        let second = reverse.build(&path).expect("second build");
        assert_eq!(forward.sha256, second.sha256);
        assert_eq!(first_bytes, std::fs::read(&path).expect("read second"));
        second.verify_file(&path).expect("manifest matches");
    }

    #[test]
    fn failed_build_keeps_the_old_database() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        let old_manifest = builder().build(&path).expect("first build");
        let old_bytes = std::fs::read(&path).expect("read old database");

        let mut replacement =
            SignatureDatabaseBuilder::new("2026.12.23", "unit-test").generated_at(1_700_000_100);
        for byte in 1..=4 {
            replacement.insert(record(byte)).expect("insert");
        }
        // The manifest directory does not exist, so the manifest is reserved
        // before the database is published and the build fails early.
        let missing = dir.path().join("missing").join("signatures.manifest");
        replacement
            .build_with_manifest(&path, &missing)
            .expect_err("build must fail");

        assert_eq!(
            old_bytes,
            std::fs::read(&path).expect("old database intact")
        );
        old_manifest
            .verify_file(&path)
            .expect("old manifest matches");
        let store = SqliteSignatureStore::open(&path).expect("old database opens");
        assert_eq!(store.metadata().database_version, "2026.12.22");
    }

    #[test]
    fn out_of_range_severity_and_confidence_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        for (file, severity, confidence) in [
            ("bad-severity.db", 9, 50),
            ("bad-confidence.db", 1, 200),
            ("negative-confidence.db", 1, -1),
        ] {
            let path = dir.path().join(file);
            write_unchecked_database(&path, severity, confidence);
            let store = SqliteSignatureStore::open(&path).expect("structure is valid");
            let error = store.lookup(&digest(1)).expect_err("row must be rejected");
            assert!(matches!(error, SignatureError::Invalid(_)));
        }
    }

    #[test]
    fn unknown_metadata_key_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        builder().build(&path).expect("build");
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .execute(
                    "INSERT INTO metadata (key, value) VALUES ('surprise', '1')",
                    [],
                )
                .expect("insert unknown key");
        }
        assert!(SqliteSignatureStore::open(&path).is_err());
    }

    #[test]
    fn signature_count_mismatch_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("signatures.db");
        builder().build(&path).expect("build");
        {
            let connection = aegis_database::open_read_write(&path).expect("read-write open");
            connection
                .execute("DELETE FROM signatures WHERE id = 1", [])
                .expect("delete row");
        }
        let error = SqliteSignatureStore::open(&path).expect_err("count mismatch");
        assert!(matches!(error, SignatureError::Invalid(_)));
    }

    #[test]
    fn invalid_text_fields_are_rejected() {
        let mut builder = SignatureDatabaseBuilder::new("v1", "unit-test");
        let mut bad = record(1);
        bad.name = "bad\nname".to_owned();
        let error = builder.insert(bad).expect_err("control character");
        assert!(matches!(error, SignatureError::Invalid(_)));

        let dir = tempfile::tempdir().expect("temp dir");
        let error = SignatureDatabaseBuilder::new(" padded", "unit-test")
            .build(&dir.path().join("never-written.db"))
            .expect_err("surrounding whitespace");
        assert!(matches!(error, SignatureError::Invalid(_)));
        assert!(!dir.path().join("never-written.db").exists());
    }

    #[test]
    fn store_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SqliteSignatureStore>();
    }

    /// Writes a schema-v1-shaped database without CHECK constraints, to prove
    /// the row mapper rejects out-of-range values instead of clamping them.
    fn write_unchecked_database(path: &Path, severity: i64, confidence: i64) {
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
            ("signature_count", "1"),
            ("content_sha256", HEX),
        ] {
            connection
                .execute(
                    "INSERT INTO metadata (key, value) VALUES (?1, ?2)",
                    params![key, value],
                )
                .expect("metadata row");
        }
        connection
            .execute(
                "INSERT INTO signatures (sha256, name, severity, confidence, source) \
                 VALUES (?1, 'Tampered.Signature', ?2, ?3, 'unit-test')",
                params![digest(1).as_bytes().as_slice(), severity, confidence],
            )
            .expect("signature row");
    }
}
