//! SQLite schema v1 for the native signature database.
//!
//! The schema is fixed by `docs/architecture/m1-detection-design.md`. An
//! unknown `user_version` is always rejected by [`crate::SqliteSignatureStore`].

/// `PRAGMA user_version` of this schema.
pub const SCHEMA_VERSION: i64 = 1;

/// Metadata key: content format version.
pub const META_FORMAT_VERSION: &str = "format_version";
/// Metadata key: signature set version.
pub const META_DATABASE_VERSION: &str = "database_version";
/// Metadata key: generation timestamp.
pub const META_GENERATED_AT: &str = "generated_at";
/// Metadata key: provenance of the signature set.
pub const META_SOURCE: &str = "source";
/// Metadata key: number of signature rows.
pub const META_SIGNATURE_COUNT: &str = "signature_count";
/// Metadata key: digest of the logical signature content.
pub const META_CONTENT_SHA256: &str = "content_sha256";

/// Every metadata key understood by schema v1.
pub const METADATA_KEYS: [&str; 6] = [
    META_FORMAT_VERSION,
    META_DATABASE_VERSION,
    META_GENERATED_AT,
    META_SOURCE,
    META_SIGNATURE_COUNT,
    META_CONTENT_SHA256,
];

/// Schema v1 exactly as designed.
pub const SCHEMA_V1: &str = r"
PRAGMA user_version = 1;

CREATE TABLE metadata (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE signatures (
  id            INTEGER PRIMARY KEY,
  sha256        BLOB NOT NULL UNIQUE CHECK (length(sha256) = 32),
  name          TEXT NOT NULL,
  severity      INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
  confidence    INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  source        TEXT NOT NULL,
  first_seen    INTEGER,
  last_verified INTEGER
);

CREATE INDEX signatures_sha256 ON signatures(sha256);
";
