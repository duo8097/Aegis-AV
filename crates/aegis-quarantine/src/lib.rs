//! Quarantine storage and restore.
//!
//! Two safety invariants live here, in the type system rather than in callers:
//!
//! - only reports that are malicious for a *trusted* reason can become a
//!   [`QuarantineCandidate`];
//! - protected Windows paths can never be quarantined or restored into.
//!
//! The storage workstream owns `store.rs` (encryption, metadata) and
//! `restore.rs` (path safety, purge); Phase 0 fixes their interfaces.

pub mod restore;
pub mod store;

use std::path::{Component, Path, PathBuf};

use aegis_common::{
    Config, Detection, DetectionSource, FileReport, Severity, Sha256Digest, Verdict,
};
use thiserror::Error;

/// Minimum severity for a detection to justify quarantine.
pub const QUARANTINE_MIN_SEVERITY: Severity = Severity::High;
/// Minimum confidence for a detection to justify quarantine.
pub const QUARANTINE_MIN_CONFIDENCE: u8 = 70;

/// Errors from quarantine operations.
#[derive(Debug, Error)]
pub enum QuarantineError {
    /// The report is not malicious for a trusted reason.
    #[error("not eligible for quarantine: {0}")]
    NotEligible(String),
    /// File-system failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Operational database failure.
    #[error("database error: {0}")]
    Database(#[from] aegis_database::DatabaseError),
    /// Encryption or key failure.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// Stored content does not match its recorded hash.
    #[error("integrity check failed for {0}")]
    Integrity(String),
    /// The item does not exist.
    #[error("quarantine item {0} not found")]
    NotFound(String),
    /// The path is protected and must never be quarantined or restored into.
    #[error("protected path: {0}")]
    ProtectedPath(PathBuf),
    /// The restore destination already exists.
    #[error("restore destination already exists: {0}")]
    DestinationExists(PathBuf),
    /// The original directory is gone.
    #[error("the original directory {0} no longer exists; pass --to <existing directory>")]
    OriginalDirectoryMissing(PathBuf),
    /// The operation needs elevation.
    #[error("quarantine requires administrator privileges: {0}")]
    RequiresElevation(String),
    /// The operation needs explicit user confirmation.
    #[error("confirmation required for {0}")]
    ConfirmationRequired(String),
    /// A path is malformed or unsafe.
    #[error("invalid path: {0}")]
    InvalidPath(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// A file approved for quarantine.
///
/// The only constructor validates the report, so `Suspicious`, `Unknown`,
/// `Clean` and heuristic-only results can never reach the storage layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineCandidate {
    original_path: PathBuf,
    sha256: Sha256Digest,
    detections: Vec<Detection>,
}

impl QuarantineCandidate {
    /// Validate a file report and build a candidate.
    ///
    /// Eligible only when the verdict is [`Verdict::Malicious`] *and* at least
    /// one `Hash` or `Yara` detection has severity >= [`QUARANTINE_MIN_SEVERITY`]
    /// and confidence >= [`QUARANTINE_MIN_CONFIDENCE`]. Heuristic detections
    /// never qualify.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotEligible`] otherwise.
    pub fn try_new(report: &FileReport) -> Result<Self, QuarantineError> {
        if report.verdict != Verdict::Malicious {
            return Err(QuarantineError::NotEligible(format!(
                "verdict is {:?}, not malicious",
                report.verdict
            )));
        }

        let trusted = report.detections.iter().any(|detection| {
            matches!(
                detection.source,
                DetectionSource::Hash | DetectionSource::Yara
            ) && detection.severity >= QUARANTINE_MIN_SEVERITY
                && detection.confidence.get() >= QUARANTINE_MIN_CONFIDENCE
        });
        if !trusted {
            return Err(QuarantineError::NotEligible(
                "no Hash or YARA detection with severity >= High and confidence >= 70".to_owned(),
            ));
        }

        let sha256 = report.sha256.ok_or_else(|| {
            QuarantineError::NotEligible("the file has no SHA-256 digest".to_owned())
        })?;

        Ok(Self {
            original_path: report.path.clone(),
            sha256,
            detections: report.detections.clone(),
        })
    }

    /// Path the file was read from.
    #[must_use]
    pub fn original_path(&self) -> &Path {
        &self.original_path
    }

    /// SHA-256 of the content that was detected.
    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        self.sha256
    }

    /// Detections that justified quarantine.
    #[must_use]
    pub fn detections(&self) -> &[Detection] {
        &self.detections
    }
}

/// Paths that must never be quarantined or used as a restore destination.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    roots: Vec<PathBuf>,
}

impl ProtectedPaths {
    /// Build the protection list for a configuration.
    ///
    /// Always includes the Windows directory, boot/recovery/system-volume
    /// directories, Defender's data, Aegis's own data and install directories,
    /// plus `protected_paths_extra` from the configuration.
    #[must_use]
    pub fn for_config(config: &Config) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();

        for variable in ["SystemRoot", "windir"] {
            if let Some(value) = std::env::var_os(variable) {
                roots.push(PathBuf::from(value));
            }
        }
        if let Some(program_data) = std::env::var_os("ProgramData") {
            roots.push(
                PathBuf::from(&program_data)
                    .join("Microsoft")
                    .join("Windows Defender"),
            );
        }
        if let Some(system_drive) = std::env::var_os("SystemDrive") {
            let drive = PathBuf::from(system_drive);
            for dir in ["EFI", "Boot", "Recovery", "System Volume Information"] {
                roots.push(drive.join(dir));
            }
        } else {
            // Without a drive letter the Windows directory still covers the
            // critical system trees; boot-file names are checked separately.
        }

        roots.push(config.data_dir.clone());
        if let Ok(executable) = std::env::current_exe() {
            if let Some(parent) = executable.parent() {
                roots.push(parent.to_path_buf());
            }
        }
        roots.extend(config.protected_paths_extra.iter().cloned());

        roots.retain(|root| !root.as_os_str().is_empty());
        Self { roots }
    }

    /// Whether `path` is protected.
    ///
    /// The check is lexical (no filesystem access) and case-insensitive, and
    /// also rejects device namespaces and the root boot files.
    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }

        let normalized = normalize(path);
        if normalized.is_empty() {
            return true;
        }

        // Device namespaces are never trusted as file paths.
        if normalized.starts_with(r"\\.\") || normalized.starts_with(r"\\?\globalroot") {
            return true;
        }

        if self
            .roots
            .iter()
            .any(|root| starts_with_component(&normalized, &normalize(root)))
        {
            return true;
        }

        // Boot files and kernel memory files live at the root of the system drive.
        if let Some(system_drive) = std::env::var_os("SystemDrive") {
            let root = PathBuf::from(format!("{}\\", system_drive.to_string_lossy()));
            if let Ok(relative) = path.strip_prefix(&root) {
                if relative.components().count() == 1 {
                    let name = relative
                        .file_name()
                        .map(|name| name.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    const BOOT_FILES: &[&str] = &[
                        "bootmgr",
                        "bootnxt",
                        "pagefile.sys",
                        "hiberfil.sys",
                        "swapfile.sys",
                        "ntuser.dat",
                    ];
                    if BOOT_FILES.contains(&name.as_str()) {
                        return true;
                    }
                }
            }
        }

        false
    }
}

/// Lexically normalize a path: make it absolute, resolve `.`/`..` without
/// touching the filesystem, and lowercase it for Windows-style comparison.
fn normalize(path: &Path) -> String {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = String::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                normalized.push_str(&prefix.as_os_str().to_string_lossy().to_ascii_lowercase())
            }
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(index) = normalized.rfind('\\') {
                    normalized.truncate(index);
                }
            }
            Component::Normal(part) => {
                normalized.push('\\');
                normalized.push_str(&part.to_string_lossy().to_ascii_lowercase());
            }
        }
    }
    normalized
}

/// Component-aware prefix check on normalized paths.
fn starts_with_component(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use aegis_common::{Confidence, Detection};

    use super::*;

    fn detection(source: DetectionSource, severity: Severity, confidence: u8) -> Detection {
        Detection {
            rule_id: "test".to_owned(),
            name: "test".to_owned(),
            severity,
            confidence: Confidence::new(confidence),
            source,
            description: "test".to_owned(),
        }
    }

    fn report(verdict: Verdict, detections: Vec<Detection>) -> FileReport {
        FileReport {
            path: PathBuf::from(r"C:\Users\public\sample.bin"),
            sha256: Some(Sha256Digest::from_bytes([7u8; 32])),
            size: Some(10),
            status: aegis_common::ScanStatus::Complete,
            verdict,
            detections,
            errors: Vec::new(),
        }
    }

    #[test]
    fn malicious_hash_can_be_quarantined() {
        let candidate = QuarantineCandidate::try_new(&report(
            Verdict::Malicious,
            vec![detection(DetectionSource::Hash, Severity::High, 90)],
        ))
        .expect("a malicious hash is eligible");
        assert_eq!(candidate.sha256(), Sha256Digest::from_bytes([7u8; 32]));
    }

    #[test]
    fn suspicious_or_heuristic_only_is_never_eligible() {
        for (verdict, detections) in [
            (
                Verdict::Suspicious,
                vec![detection(DetectionSource::Hash, Severity::High, 90)],
            ),
            (
                Verdict::Malicious,
                vec![detection(
                    DetectionSource::Heuristic,
                    Severity::Critical,
                    100,
                )],
            ),
            (
                Verdict::Malicious,
                vec![detection(DetectionSource::Yara, Severity::Medium, 100)],
            ),
            (
                Verdict::Malicious,
                vec![detection(DetectionSource::Yara, Severity::High, 69)],
            ),
            (Verdict::Unknown, Vec::new()),
            (Verdict::Clean, Vec::new()),
        ] {
            assert!(
                QuarantineCandidate::try_new(&report(verdict, detections)).is_err(),
                "must not be eligible"
            );
        }
    }

    #[test]
    fn system_paths_are_protected() {
        let config = Config::default();
        let protected = ProtectedPaths::for_config(&config);
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
        assert!(protected.is_protected(
            &PathBuf::from(system_root)
                .join("System32")
                .join("kernel32.dll")
        ));
        assert!(protected.is_protected(&config.data_dir.join("quarantine")));
        assert!(protected.is_protected(Path::new(r"\\.\PhysicalDrive0")));
        assert!(!protected.is_protected(Path::new(r"C:\Users\public\download.exe")));
    }
}
