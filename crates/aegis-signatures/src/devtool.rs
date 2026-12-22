//! Developer tool support: build a signature database from a text file of
//! SHA-256 hashes.
//!
//! This is not part of the product's detection path. It exists so developers
//! and tests can provision a database plus its sidecar manifest from a plain
//! list of hashes, without any malware.

use std::collections::BTreeSet;
use std::io::BufRead;
use std::path::Path;

use aegis_common::{Confidence, Severity, Sha256Digest};

use crate::{SignatureDatabaseBuilder, SignatureError, SignatureRecord};

/// Severity assigned to hashes imported by this tool.
pub const IMPORTED_SEVERITY: Severity = Severity::High;
/// Confidence assigned to hashes imported by this tool.
pub const IMPORTED_CONFIDENCE: u8 = 90;

/// Build a signature database and its sidecar manifest from a hash list.
///
/// The input is one SHA-256 digest per line. Blank lines and lines starting
/// with `#` are ignored, and duplicate digests are skipped. Every imported
/// record is named `Aegis.Hash.<first 12 hex characters>` with
/// [`IMPORTED_SEVERITY`] and [`IMPORTED_CONFIDENCE`].
///
/// Returns the number of imported signatures.
///
/// # Errors
/// Returns [`SignatureError`] if a line is not a SHA-256 digest (with its line
/// number), or if the database cannot be written.
pub fn build_database_from_hash_list(
    reader: impl BufRead,
    database_path: &Path,
    manifest_path: &Path,
) -> Result<usize, SignatureError> {
    let mut builder = SignatureDatabaseBuilder::new("dev", "aegis-sigbuild");
    let mut seen = BTreeSet::new();
    let mut imported = 0usize;

    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let digest: Sha256Digest = trimmed
            .parse()
            .map_err(|error| SignatureError::Invalid(format!("line {}: {error}", index + 1)))?;
        if !seen.insert(digest) {
            continue;
        }

        let hex = digest.to_hex();
        let short = hex.get(..12).unwrap_or(&hex);
        builder.insert(SignatureRecord {
            sha256: digest,
            name: format!("Aegis.Hash.{short}"),
            severity: IMPORTED_SEVERITY,
            confidence: Confidence::new(IMPORTED_CONFIDENCE),
            source: "aegis-sigbuild".to_owned(),
            first_seen: None,
            last_verified: None,
        })?;
        imported += 1;
    }

    builder.build_with_manifest(database_path, manifest_path)?;
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tempfile::tempdir;

    use crate::{DatabaseManifest, SignatureStore, SqliteSignatureStore};

    use super::*;

    fn digest(seed: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([seed; Sha256Digest::LENGTH])
    }

    #[test]
    fn builds_a_verified_database_from_a_hash_list() {
        let dir = tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        let manifest = dir.path().join("signatures.db.manifest");
        let input = format!("# dev hashes\n\n{}\n{}\n", digest(1), digest(2));

        let imported =
            build_database_from_hash_list(Cursor::new(input), &database, &manifest).expect("build");

        assert_eq!(imported, 2);
        let manifest = DatabaseManifest::from_file(&manifest).expect("read manifest");
        let store = SqliteSignatureStore::open_verified(&database, &manifest).expect("open store");
        assert_eq!(store.len(), 2);
        let signature = store
            .lookup(&digest(1))
            .expect("lookup")
            .expect("signature is present");
        assert_eq!(signature.severity, IMPORTED_SEVERITY);
        assert_eq!(signature.confidence.get(), IMPORTED_CONFIDENCE);
    }

    #[test]
    fn blank_lines_comments_and_duplicates_are_ignored() {
        let dir = tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        let manifest = dir.path().join("signatures.db.manifest");
        let input = format!("\n  \n# comment\n{0}\n{0}\n", digest(3));

        let imported =
            build_database_from_hash_list(Cursor::new(input), &database, &manifest).expect("build");

        assert_eq!(imported, 1);
    }

    #[test]
    fn invalid_hash_reports_its_line_number() {
        let dir = tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        let manifest = dir.path().join("signatures.db.manifest");
        let input = "# comment\nnot-a-hash\n";

        let error = build_database_from_hash_list(Cursor::new(input), &database, &manifest)
            .expect_err("invalid hash must fail");

        assert!(error.to_string().contains("line 2"), "got {error}");
    }
}
