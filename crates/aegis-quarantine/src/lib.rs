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
    /// Root of the drive holding the Windows directory, derived from the OS
    /// (`GetWindowsDirectoryW`), never from the environment.
    system_drive: Option<PathBuf>,
}

impl ProtectedPaths {
    /// Build the protection list for a configuration.
    ///
    /// Always includes the Windows directory, the system directory,
    /// boot/recovery/system-volume directories, Defender's data, Aegis's own
    /// data and install directories, plus `protected_paths_extra` from the
    /// configuration.
    ///
    /// Every system location comes from the Win32 API
    /// (`GetWindowsDirectoryW`, `GetSystemDirectoryW`,
    /// `SHGetKnownFolderPath`, `GetLogicalDrives`), never from environment
    /// variables, so a scrubbed or poisoned environment cannot remove the
    /// protection of `C:\Windows`.
    #[must_use]
    pub fn for_config(config: &Config) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();

        if let Ok(windows_directory) = aegis_common::win32::windows_directory() {
            roots.push(windows_directory);
        }
        if let Ok(system_directory) = aegis_common::win32::system_directory() {
            if !roots
                .iter()
                .any(|root| normalize(root) == normalize(&system_directory))
            {
                roots.push(system_directory);
            }
        }
        if let Ok(program_data) = aegis_common::win32::program_data_directory() {
            roots.push(program_data.join("Microsoft").join("Windows Defender"));
        }
        if let Ok(system_drive) = aegis_common::win32::system_drive_root() {
            let defender = system_drive
                .join("ProgramData")
                .join("Microsoft")
                .join("Windows Defender");
            if !roots
                .iter()
                .any(|root| normalize(root) == normalize(&defender))
            {
                roots.push(defender);
            }
        }
        // Protect the boot/recovery trees on *every* fixed volume, not only
        // the system drive: a second disk can hold an EFI system partition, a
        // recovery image or a shadow-copy store. Drive enumeration failures
        // are ignored; the Windows directory still covers the critical trees.
        let mut volumes = aegis_common::win32::fixed_drive_roots().unwrap_or_default();
        let system_drive = aegis_common::win32::system_drive_root().ok();
        if let Some(root) = &system_drive {
            let normalized = normalize(root);
            if !volumes.iter().any(|volume| normalize(volume) == normalized) {
                volumes.push(root.clone());
            }
        }
        for volume in &volumes {
            for dir in ["EFI", "Boot", "Recovery", "System Volume Information"] {
                roots.push(volume.join(dir));
            }
        }

        roots.push(config.data_dir.clone());
        if let Ok(executable) = std::env::current_exe() {
            if let Some(parent) = executable.parent() {
                roots.push(parent.to_path_buf());
            }
        }
        roots.extend(config.protected_paths_extra.iter().cloned());

        roots.retain(|root| !root.as_os_str().is_empty());
        Self {
            roots,
            system_drive,
        }
    }

    /// Whether `path` is protected.
    ///
    /// The lexical check runs first as a fast pre-check (no filesystem
    /// access). When the path exists it is also canonicalized: that resolves
    /// `.`/`..`, trailing dots, verbatim forms and junctions, which the
    /// lexical form alone cannot see (`\\?\C:\Windows\...` and
    /// `C:\Windows.\...` open the real `C:\Windows`).
    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        if self.is_protected_lexically(path) {
            return true;
        }
        match canonicalize_lenient(path) {
            Some(canonical) => self.is_protected_lexically(&canonical),
            None => false,
        }
    }

    /// Lexical, case-insensitive protection check.
    fn is_protected_lexically(&self, path: &Path) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }

        // Device namespaces are never trusted as file paths. This is checked
        // on the raw text because normalization strips verbatim prefixes.
        let raw = path.to_string_lossy().to_ascii_lowercase();
        if raw.starts_with(r"\\.\") || raw.starts_with(r"\\?\globalroot") {
            return true;
        }

        let normalized = normalized_components(path);
        if normalized.is_empty() {
            return true;
        }

        if self.roots.iter().any(|root| {
            // Compare against both the configured form and its canonical form:
            // the configured root may use 8.3 short names or a different case
            // than the resolved path (e.g. RUNNER~1 on CI runners).
            if starts_with_components(&normalized, &normalized_components(root)) {
                return true;
            }
            std::fs::canonicalize(root).is_ok_and(|canonical| {
                starts_with_components(&normalized, &normalized_components(&canonical))
            })
        }) {
            return true;
        }

        // Boot files and kernel memory files live at the root of the system drive.
        if let Some(system_drive) = &self.system_drive {
            let root_components = normalized_components(system_drive);
            if normalized.len() == root_components.len() + 1
                && normalized[..root_components.len()] == root_components[..]
            {
                let name = normalized.last().map(String::as_str).unwrap_or_default();
                const BOOT_FILES: &[&str] = &[
                    "bootmgr",
                    "bootnxt",
                    "pagefile.sys",
                    "hiberfil.sys",
                    "swapfile.sys",
                    "ntuser.dat",
                ];
                if BOOT_FILES.contains(&name) {
                    return true;
                }
            }
        }

        false
    }
}

/// Normalize a path into lowercase components.
///
/// Strips Win32 verbatim prefixes, makes the path absolute, resolves `.`/`..`
/// lexically (never above the root), and lowercases each component. Comparing
/// component lists is exact: `C:\Windows2` never matches `C:\Windows`.
fn normalized_components(path: &Path) -> Vec<String> {
    let stripped = strip_verbatim_prefix(path);
    let absolute = std::path::absolute(&stripped).unwrap_or(stripped);
    let mut components: Vec<String> = Vec::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                components.push(prefix.as_os_str().to_string_lossy().to_ascii_lowercase())
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if components.len() > 1 {
                    components.pop();
                }
            }
            Component::Normal(part) => components.push(part.to_string_lossy().to_ascii_lowercase()),
        }
    }
    components
}

/// Component-wise prefix check; never a string-prefix match.
fn starts_with_components(path: &[String], prefix: &[String]) -> bool {
    !prefix.is_empty() && path.len() >= prefix.len() && path[..prefix.len()] == *prefix
}

/// Human-readable normalized form (components joined by `\`).
fn normalize(path: &Path) -> String {
    normalized_components(path).join("\\")
}

/// Canonicalize `path`, tolerating missing trailing components.
///
/// The deepest existing ancestor is canonicalized (resolving 8.3 short names,
/// junctions and case) and the missing components are appended unchanged. This
/// matters for restore destinations and candidates that do not exist yet.
fn canonicalize_lenient(path: &Path) -> Option<PathBuf> {
    let mut suffix: Vec<&std::ffi::OsStr> = Vec::new();
    let mut current = path;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(current) {
            let mut resolved = canonical;
            for component in suffix.iter().rev() {
                resolved.push(component);
            }
            return Some(resolved);
        }
        let name = current.file_name()?;
        suffix.push(name);
        current = current.parent()?;
    }
}

/// Remove a Win32 verbatim prefix: `\\?\C:\...` becomes `C:\...` and
/// `\\?\UNC\server\share\...` becomes `\\server\share\...`.
///
/// Both forms name the same files as the plain forms, so the protection check
/// must not treat them as different paths. Other `\\?\` namespaces (such as
/// `\\?\globalroot`) are left untouched: un-prefixing them would yield a
/// relative path, and device namespaces are rejected separately.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        // Only drive-letter verbatim paths (`\\?\C:\...`) are un-prefixed.
        if rest.as_bytes().get(1) == Some(&b':') {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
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

    #[cfg(windows)]
    fn system_root() -> PathBuf {
        aegis_common::win32::windows_directory().expect("the Windows directory must resolve")
    }

    #[cfg(windows)]
    #[test]
    fn system_paths_are_protected() {
        let config = Config::default();
        let protected = ProtectedPaths::for_config(&config);
        assert!(protected.is_protected(
            &aegis_common::win32::windows_directory()
                .expect("the Windows directory must resolve")
                .join("System32")
                .join("kernel32.dll")
        ));
        assert!(protected.is_protected(&config.data_dir.join("quarantine")));
        assert!(protected.is_protected(Path::new(r"\\.\PhysicalDrive0")));
        assert!(!protected.is_protected(Path::new(r"C:\Users\public\download.exe")));
    }

    #[cfg(windows)]
    #[test]
    fn normalize_strips_verbatim_prefixes() {
        assert_eq!(
            normalize(Path::new(r"\\?\C:\Windows\System32")),
            r"c:\windows\system32"
        );
        assert_eq!(
            normalize(Path::new(r"\\?\UNC\server\share\dir")),
            r"\\server\share\dir"
        );
        // Device namespaces are kept verbatim so they stay recognizable.
        assert_eq!(
            normalize(Path::new(r"\\?\globalroot\Device\HarddiskVolume1")),
            r"\\?\globalroot\device\harddiskvolume1"
        );
    }

    #[cfg(windows)]
    #[test]
    fn win32_aliases_of_system_paths_are_protected() {
        let protected = ProtectedPaths::for_config(&Config::default());
        let system_root = system_root();
        let target = system_root.join("System32").join("kernel32.dll");
        assert!(target.exists(), "{} should exist", target.display());

        let verbatim = PathBuf::from(format!(r"\\?\{}", target.display()));
        assert!(
            protected.is_protected(&verbatim),
            "the verbatim form must be protected: {}",
            verbatim.display()
        );

        let trailing_dot = PathBuf::from(format!("{}.", system_root.to_string_lossy()))
            .join("System32")
            .join("kernel32.dll");
        assert!(
            protected.is_protected(&trailing_dot),
            "the trailing-dot form must be protected: {}",
            trailing_dot.display()
        );

        let temp = tempfile::tempdir().expect("temp dir");
        let benign = temp.path().join("benign.bin");
        std::fs::write(&benign, b"benign").expect("write benign file");
        assert!(
            !protected.is_protected(&benign),
            "a temporary file must not be protected: {}",
            benign.display()
        );
    }

    #[cfg(windows)]
    #[test]
    fn short_names_mixed_case_and_junctions_are_protected() {
        let workspace = tempfile::tempdir().expect("temp dir");
        let long_root = workspace.path().join("Aegis Protected Root With Long Name");
        std::fs::create_dir_all(&long_root).expect("create long dir");

        let config = Config {
            protected_paths_extra: vec![long_root.clone()],
            ..Config::default()
        };
        let protected = ProtectedPaths::for_config(&config);

        // Mixed case.
        let mixed = PathBuf::from(long_root.to_string_lossy().to_uppercase()).join("sample.exe");
        assert!(
            protected.is_protected(&mixed),
            "mixed case must be protected: {}",
            mixed.display()
        );

        // 8.3 short form.
        let short = aegis_common::win32::short_path(&long_root).expect("short path query");
        if short
            .to_string_lossy()
            .eq_ignore_ascii_case(&long_root.to_string_lossy())
        {
            panic!(
                "8.3 short names are disabled on this volume; the short-name bypass cannot be verified"
            );
        }
        assert!(
            protected.is_protected(&short.join("sample.exe")),
            "the 8.3 short form must be protected: {}",
            short.display()
        );

        // Junction pointing at the protected root.
        let junction = workspace.path().join("junction");
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&long_root)
            .output()
            .expect("run mklink");
        assert!(
            output.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            protected.is_protected(&junction.join("sample.exe")),
            "a junction to a protected root must be protected"
        );
    }

    #[cfg(windows)]
    const B1_CHILD_ENV: &str = "AEGIS_B1_PROTECTED_CHILD";
    #[cfg(windows)]
    const B1_EXPECT_WINDOWS_ENV: &str = "AEGIS_B1_EXPECT_WINDOWS";
    #[cfg(windows)]
    const B1_EXPECT_SYSTEM_ENV: &str = "AEGIS_B1_EXPECT_SYSTEM";

    /// Subprocess test (B1): with `SystemRoot`/`windir`/`ProgramData`/
    /// `SystemDrive` removed, poisoned with a fake local tree, relative or UNC,
    /// the protected-path set still protects the real Windows tree and ignores
    /// the poisoned values.
    #[cfg(windows)]
    #[test]
    fn protected_paths_ignore_a_scrubbed_or_poisoned_environment() {
        if std::env::var_os(B1_CHILD_ENV).is_some() {
            let expected_windows = PathBuf::from(
                std::env::var_os(B1_EXPECT_WINDOWS_ENV).expect("expected windows directory"),
            );
            let expected_system = PathBuf::from(
                std::env::var_os(B1_EXPECT_SYSTEM_ENV).expect("expected system directory"),
            );
            let actual_windows =
                aegis_common::win32::windows_directory().expect("windows directory");
            let actual_system = aegis_common::win32::system_directory().expect("system directory");
            assert_eq!(
                normalize(&actual_windows),
                normalize(&expected_windows),
                "GetWindowsDirectoryW must win over the environment"
            );
            assert_eq!(
                normalize(&actual_system),
                normalize(&expected_system),
                "GetSystemDirectoryW must win over the environment"
            );
            assert!(
                actual_windows.is_absolute() && actual_system.is_absolute(),
                "system directories must be absolute"
            );

            let config = Config {
                data_dir: PathBuf::from(r"C:\Aegis-B1-Test-Data"),
                ..Config::default()
            };
            let protected = ProtectedPaths::for_config(&config);
            assert!(
                protected.is_protected(&actual_windows.join("System32").join("kernel32.dll")),
                "the real Windows system tree must stay protected"
            );
            assert!(
                protected.is_protected(&actual_system.join("kernel32.dll")),
                "the OS-resolved system directory must be protected"
            );
            let defender = aegis_common::win32::program_data_directory()
                .expect("ProgramData")
                .join("Microsoft")
                .join("Windows Defender")
                .join("MpCmdRun.exe");
            assert!(
                protected.is_protected(&defender),
                "Defender data must stay protected"
            );
            let poisoned = PathBuf::from(r"C:\Aegis-B1-Poisoned\Windows");
            assert!(
                !protected.is_protected(&poisoned.join("note.txt")),
                "a poisoned SystemRoot must not become a protected root"
            );
            return;
        }

        let expected_windows = aegis_common::win32::windows_directory().expect("windows directory");
        let expected_system = aegis_common::win32::system_directory().expect("system directory");
        let executable = std::env::current_exe().expect("test executable");
        let test_name = "tests::protected_paths_ignore_a_scrubbed_or_poisoned_environment";
        let cases: Vec<Vec<(&str, Option<&str>)>> = vec![
            vec![
                ("SystemRoot", None),
                ("windir", None),
                ("ProgramData", None),
                ("SystemDrive", None),
            ],
            vec![
                ("SystemRoot", Some(r"C:\Aegis-B1-Poisoned\Windows")),
                ("windir", Some(r"C:\Aegis-B1-Poisoned\Windows")),
                ("ProgramData", Some(r"C:\Aegis-B1-Poisoned\ProgramData")),
                ("SystemDrive", Some("Q:")),
            ],
            vec![
                ("SystemRoot", Some("Windows")),
                ("windir", Some("relative")),
                ("ProgramData", Some("relative")),
                ("SystemDrive", Some("C")),
            ],
            vec![
                ("SystemRoot", Some(r"\\server\share\Windows")),
                ("windir", Some(r"\\server\share\Windows")),
                ("ProgramData", Some(r"\\server\share\ProgramData")),
                ("SystemDrive", Some(r"\\server\share")),
            ],
        ];

        for case in cases {
            let mut command = std::process::Command::new(&executable);
            command.args(["--exact", test_name, "--nocapture"]);
            for (key, value) in &case {
                match value {
                    Some(value) => {
                        command.env(key, value);
                    }
                    None => {
                        command.env_remove(key);
                    }
                }
            }
            command.env(B1_CHILD_ENV, "1");
            command.env(B1_EXPECT_WINDOWS_ENV, &expected_windows);
            command.env(B1_EXPECT_SYSTEM_ENV, &expected_system);
            let output = command.output().expect("run the child test process");
            assert!(
                output.status.success(),
                "child failed for environment case {case:?}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
