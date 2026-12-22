//! Sidecar manifest for a native signature database file.
//!
//! M1 only carries a SHA-256 of the database file. M5 adds Ed25519 signatures
//! and rollback protection on top of the same file.
//!
//! Text format (UTF-8, `key=value` lines, `#` comments and blank lines are
//! ignored):
//!
//! ```text
//! aegis-signature-manifest/v1
//! sha256=0123...cdef
//! database_version=2026.12.22
//! signature_count=42
//! ```
//!
//! `sha256` is required; the other fields are optional. Unknown and duplicate
//! keys are rejected.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use aegis_common::Sha256Digest;
use sha2::{Digest, Sha256};

use crate::SignatureError;

/// First line of a manifest.
pub const MANIFEST_HEADER: &str = "aegis-signature-manifest/v1";

/// Largest manifest accepted. Manifests are a few hundred bytes; this bound
/// keeps parsing allocation bounded.
pub const MAX_MANIFEST_LEN: usize = 16 * 1024;

/// Buffer used when hashing a database file.
const HASH_BUFFER_LEN: usize = 64 * 1024;

/// Why a manifest could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Input exceeds [`MAX_MANIFEST_LEN`].
    #[error("manifest is larger than the {MAX_MANIFEST_LEN}-byte limit")]
    TooLarge,
    /// Input is not valid UTF-8.
    #[error("manifest is not valid UTF-8")]
    NotUtf8,
    /// The first meaningful line is not [`MANIFEST_HEADER`].
    #[error("manifest header is missing")]
    MissingHeader,
    /// A line is neither a comment, blank nor `key=value`.
    #[error("manifest line is not a key=value pair")]
    InvalidLine,
    /// A key outside the schema was found.
    #[error("unknown manifest key")]
    UnknownKey,
    /// A key appeared twice.
    #[error("duplicate manifest key")]
    DuplicateKey,
    /// A required key is absent.
    #[error("missing manifest field {0}")]
    MissingField(&'static str),
    /// A value could not be parsed.
    #[error("invalid manifest value for {key}")]
    InvalidValue {
        /// Key whose value was rejected.
        key: &'static str,
    },
}

/// Integrity information for one signature database file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseManifest {
    /// SHA-256 of the database file bytes.
    pub sha256: Sha256Digest,
    /// Expected signature set version, when known.
    pub database_version: Option<String>,
    /// Expected number of signatures, when known.
    pub signature_count: Option<u64>,
}

impl DatabaseManifest {
    /// Parse a manifest from raw bytes.
    ///
    /// # Errors
    /// Returns [`ManifestError`] for malformed input.
    pub fn parse(input: &[u8]) -> Result<Self, ManifestError> {
        if input.len() > MAX_MANIFEST_LEN {
            return Err(ManifestError::TooLarge);
        }
        let text = std::str::from_utf8(input).map_err(|_| ManifestError::NotUtf8)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);

        let mut sha256 = None;
        let mut database_version = None;
        let mut signature_count = None;
        let mut header_seen = false;

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !header_seen {
                if line != MANIFEST_HEADER {
                    return Err(ManifestError::MissingHeader);
                }
                header_seen = true;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(ManifestError::InvalidLine);
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "sha256" => {
                    if sha256.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    sha256 = Some(
                        value
                            .parse::<Sha256Digest>()
                            .map_err(|_| ManifestError::InvalidValue { key: "sha256" })?,
                    );
                }
                "database_version" => {
                    if database_version.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    if crate::text_problem(value).is_some() {
                        return Err(ManifestError::InvalidValue {
                            key: "database_version",
                        });
                    }
                    database_version = Some(value.to_owned());
                }
                "signature_count" => {
                    if signature_count.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    signature_count =
                        Some(
                            value
                                .parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: "signature_count",
                                })?,
                        );
                }
                _ => return Err(ManifestError::UnknownKey),
            }
        }

        if !header_seen {
            return Err(ManifestError::MissingHeader);
        }
        let sha256 = sha256.ok_or(ManifestError::MissingField("sha256"))?;
        Ok(Self {
            sha256,
            database_version,
            signature_count,
        })
    }

    /// Render the manifest in its canonical text form.
    #[must_use]
    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        out.push_str(MANIFEST_HEADER);
        out.push('\n');
        // Writing to a String is infallible.
        let _ = writeln!(out, "sha256={}", self.sha256);
        if let Some(version) = &self.database_version {
            let _ = writeln!(out, "database_version={version}");
        }
        if let Some(count) = self.signature_count {
            let _ = writeln!(out, "signature_count={count}");
        }
        out
    }

    /// Read and parse a manifest file with a bounded read.
    ///
    /// # Errors
    /// Returns [`SignatureError`] on I/O errors or malformed content.
    pub fn from_file(path: &Path) -> Result<Self, SignatureError> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file).take((MAX_MANIFEST_LEN as u64) + 1);
        let mut buffer = Vec::new();
        reader.read_to_end(&mut buffer)?;
        if buffer.len() > MAX_MANIFEST_LEN {
            return Err(ManifestError::TooLarge.into());
        }
        Ok(Self::parse(&buffer)?)
    }

    /// Verify that the file at `path` has the SHA-256 recorded here.
    ///
    /// This detects corruption. It is not an authenticity check: an attacker
    /// able to replace the database can usually replace the manifest too. M5
    /// adds signed manifests and rollback protection.
    ///
    /// # Errors
    /// Returns [`SignatureError::ManifestMismatch`] on a digest mismatch and
    /// [`SignatureError::Io`] if the file cannot be read.
    pub fn verify_file(&self, path: &Path) -> Result<(), SignatureError> {
        let actual = file_sha256(path)?;
        if actual != self.sha256 {
            return Err(SignatureError::ManifestMismatch {
                expected: self.sha256,
                actual,
            });
        }
        Ok(())
    }
}

/// Stream the SHA-256 of a file with one bounded buffer.
///
/// # Errors
/// Returns [`SignatureError::Io`] if the file cannot be read.
pub fn file_sha256(path: &Path) -> Result<Sha256Digest, SignatureError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; HASH_BUFFER_LEN];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = buffer
            .get(..read)
            .ok_or_else(|| SignatureError::Invalid("short hash read".to_owned()))?;
        hasher.update(chunk);
    }
    let digest = hasher.finalize();
    let bytes: [u8; 32] = digest
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::Invalid("unexpected SHA-256 output length".to_owned()))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid_manifest() -> DatabaseManifest {
        DatabaseManifest {
            sha256: HEX.parse().expect("valid digest"),
            database_version: Some("2026.12.22".to_owned()),
            signature_count: Some(3),
        }
    }

    #[test]
    fn text_round_trips() {
        let manifest = valid_manifest();
        let text = manifest.to_text();
        assert_eq!(
            DatabaseManifest::parse(text.as_bytes()).expect("parse"),
            manifest
        );
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let text = format!("# a comment\n\n{MANIFEST_HEADER}\n\n# another\nsha256={HEX}\n");
        let manifest = DatabaseManifest::parse(text.as_bytes()).expect("parse");
        assert_eq!(manifest.sha256.to_hex(), HEX);
        assert_eq!(manifest.database_version, None);
        assert_eq!(manifest.signature_count, None);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            DatabaseManifest::parse(b"sha256=00"),
            Err(ManifestError::MissingHeader)
        );
        assert_eq!(
            DatabaseManifest::parse(format!("{MANIFEST_HEADER}\n").as_bytes()),
            Err(ManifestError::MissingField("sha256"))
        );
        assert_eq!(
            DatabaseManifest::parse(format!("{MANIFEST_HEADER}\nsha256=zz\n").as_bytes()),
            Err(ManifestError::InvalidValue { key: "sha256" })
        );
        assert_eq!(
            DatabaseManifest::parse(
                format!("{MANIFEST_HEADER}\nsha256={HEX}\nsha256={HEX}\n").as_bytes()
            ),
            Err(ManifestError::DuplicateKey)
        );
        assert_eq!(
            DatabaseManifest::parse(format!("{MANIFEST_HEADER}\nunknown=1\n").as_bytes()),
            Err(ManifestError::UnknownKey)
        );
        assert_eq!(
            DatabaseManifest::parse(format!("{MANIFEST_HEADER}\njust-a-line\n").as_bytes()),
            Err(ManifestError::InvalidLine)
        );
        assert_eq!(
            DatabaseManifest::parse(&[0xff, 0xfe]),
            Err(ManifestError::NotUtf8)
        );
        assert_eq!(
            DatabaseManifest::parse(&vec![b'x'; MAX_MANIFEST_LEN + 1]),
            Err(ManifestError::TooLarge)
        );
    }

    #[test]
    fn verify_file_accepts_matching_and_rejects_changed_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("data.bin");
        std::fs::write(&path, b"hello").expect("write");
        let manifest = DatabaseManifest {
            sha256: file_sha256(&path).expect("hash"),
            database_version: None,
            signature_count: None,
        };
        manifest.verify_file(&path).expect("matching manifest");

        std::fs::write(&path, b"hello!").expect("rewrite");
        let error = manifest.verify_file(&path).expect_err("changed file");
        assert!(matches!(error, SignatureError::ManifestMismatch { .. }));
    }
}
