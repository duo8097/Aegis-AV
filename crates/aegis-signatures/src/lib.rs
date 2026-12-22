//! Native signature database types.
//!
//! The signature workstream owns this crate; Phase 0 fixes the interface.

use aegis_common::{Confidence, Severity, Sha256Digest};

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

/// One hash signature.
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

/// Errors from the signature layer.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// Underlying database failure.
    #[error("database error: {0}")]
    Database(#[from] aegis_database::DatabaseError),
    /// The database content is invalid.
    #[error("invalid signature database: {0}")]
    Invalid(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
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
