//! Native signature database types.
//!
//! The database is SQLite (schema v1, see [`SCHEMA_V1`]). It is always opened
//! read-only through `aegis-database` with defensive settings, and its file
//! SHA-256 can be checked against a sidecar [`DatabaseManifest`] before use.
//! Updates are written to a temporary file and published with an atomic
//! rename, keeping the previous file until the new one is complete.

mod builder;
mod manifest;
mod schema;
mod store;

pub use builder::SignatureDatabaseBuilder;
pub use manifest::{file_sha256, DatabaseManifest, ManifestError};
pub use schema::{SCHEMA_V1, SCHEMA_VERSION};
pub use store::SqliteSignatureStore;

pub mod devtool;

use aegis_common::{Confidence, Severity, Sha256Digest};

/// Upper bound for every free-form text field read from a database or
/// manifest. Keeps allocation from untrusted input bounded.
pub(crate) const MAX_TEXT_LEN: usize = 4096;

/// Returns why `value` is not acceptable as a free-form text field.
pub(crate) fn text_problem(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        Some("is empty")
    } else if value.len() > MAX_TEXT_LEN {
        Some("exceeds the size limit")
    } else if value.trim() != value {
        Some("has surrounding whitespace")
    } else if value.chars().any(char::is_control) {
        Some("contains control characters")
    } else {
        None
    }
}

/// Validate a free-form text field read from a database or supplied by a
/// caller.
pub(crate) fn validate_text(field: &'static str, value: &str) -> Result<(), SignatureError> {
    match text_problem(value) {
        Some(problem) => Err(SignatureError::Invalid(format!("{field} {problem}"))),
        None => Ok(()),
    }
}

/// Metadata describing a loaded signature database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseMetadata {
    /// On-disk schema version.
    pub format_version: u32,
    /// Content version of the signature set.
    pub database_version: String,
    /// Unix timestamp when the database was generated.
    pub generated_at: i64,
    /// Provenance of the signature set.
    pub source: String,
    /// Number of signatures in the database.
    pub signature_count: u64,
    /// SHA-256 of the database content.
    pub content_sha256: Sha256Digest,
}

/// One hash signature as stored in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Row id in the signature database.
    pub id: i64,
    /// Hash this signature matches.
    pub sha256: Sha256Digest,
    /// Human-readable name.
    pub name: String,
    /// How serious a match is.
    pub severity: Severity,
    /// How certain a match is.
    pub confidence: Confidence,
    /// Provenance of this signature.
    pub source: String,
    /// Unix timestamp when the sample was first seen.
    pub first_seen: Option<i64>,
    /// Unix timestamp when the sample was last verified.
    pub last_verified: Option<i64>,
}

/// One signature to insert into a database. Unlike [`Signature`] it has no
/// row id yet; the database assigns one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureRecord {
    /// Hash this signature matches.
    pub sha256: Sha256Digest,
    /// Human-readable name.
    pub name: String,
    /// How serious a match is.
    pub severity: Severity,
    /// How certain a match is.
    pub confidence: Confidence,
    /// Provenance of this signature.
    pub source: String,
    /// Unix timestamp when the sample was first seen.
    pub first_seen: Option<i64>,
    /// Unix timestamp when the sample was last verified.
    pub last_verified: Option<i64>,
}

/// Errors from the signature layer.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// Underlying database failure.
    #[error("database error: {0}")]
    Database(#[from] aegis_database::DatabaseError),
    /// File-system failure while reading, writing or publishing a database.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The database content is invalid.
    #[error("invalid signature database: {0}")]
    Invalid(String),
    /// The sidecar manifest is invalid.
    #[error("invalid signature manifest: {0}")]
    Manifest(#[from] ManifestError),
    /// The database file does not match its manifest.
    #[error("database file SHA-256 mismatch: manifest {expected}, file {actual}")]
    ManifestMismatch {
        /// Digest declared by the manifest.
        expected: Sha256Digest,
        /// Digest of the file that was found.
        actual: Sha256Digest,
    },
    /// A digest was inserted twice.
    #[error("duplicate signature digest: {0}")]
    DuplicateSignature(Sha256Digest),
    /// The store mutex was poisoned by a panic in another thread.
    #[error("signature database lock is poisoned")]
    LockPoisoned,
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

impl From<rusqlite::Error> for SignatureError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(aegis_database::DatabaseError::from(error))
    }
}

/// Read-only signature lookup.
pub trait SignatureStore {
    /// Metadata of the loaded database.
    fn metadata(&self) -> &DatabaseMetadata;

    /// Look up a digest.
    ///
    /// # Errors
    /// Returns [`SignatureError`] if the lookup fails.
    fn lookup(&self, digest: &Sha256Digest) -> Result<Option<Signature>, SignatureError>;

    /// Number of loaded signatures.
    fn len(&self) -> usize;

    /// Whether the store is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
