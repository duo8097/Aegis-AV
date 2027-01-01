//! Quarantine storage and restore.
//!
//! Two safety invariants live here, in the type system rather than in callers:
//!
//! - only reports that are `Complete` and malicious for a *trusted* reason can
//!   become a [`QuarantineCandidate`];
//! - protected Windows paths can never be quarantined or restored into.
//!
//! The storage workstream owns `store.rs` (encryption, metadata) and
//! `restore.rs` (path safety, purge); Phase 0 fixes their interfaces.

mod candidate;
pub mod restore;
pub mod store;

use std::path::{Component, Path, PathBuf};

use aegis_common::Config;
use thiserror::Error;

pub use candidate::{QuarantineCandidate, QUARANTINE_MIN_CONFIDENCE, QUARANTINE_MIN_SEVERITY};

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

        // Device and volume namespaces are never trusted as file paths.
        // They cannot be folded lexically against the drive-letter roots —
        // `\??\Volume{GUID}\Windows` and `\Device\HarddiskVolume1\Windows`
        // name the real Windows directory under a spelling that never
        // prefix-matches `c:\windows` — so any such path is treated as
        // protected (fail closed), exactly like `\\.\`. This is checked on
        // the raw text because normalization only rewrites verbatim disk,
        // UNC and administrative-share forms.
        let raw = path.to_string_lossy().to_ascii_lowercase();
        if raw.starts_with(r"\\.\")
            || raw.starts_with(r"\\?\globalroot")
            || raw.starts_with(r"\\?\volume{")
            || raw.starts_with(r"\??\volume{")
            || raw.starts_with(r"\device\")
        {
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

/// Whether `path` is inside `root` (same path or a descendant), component-wise.
///
/// Compares lexical normalized forms and canonicalized forms (resolves 8.3 short
/// names, junctions, case) when available. If a path does not exist, lexical
/// comparison is still performed so deleted/missing event paths are not missed.
#[must_use]
pub fn path_is_within(path: &Path, root: &Path) -> bool {
    let root_norm = normalized_components(root);
    let path_norm = normalized_components(path);
    if starts_with_components(&path_norm, &root_norm) {
        return true;
    }

    let root_canon_norm = canonicalize_lenient(root).map(|p| normalized_components(&p));
    if let Some(ref rc) = root_canon_norm {
        if starts_with_components(&path_norm, rc) {
            return true;
        }
    }

    if let Some(path_canon) = canonicalize_lenient(path) {
        let path_canon_norm = normalized_components(&path_canon);
        if starts_with_components(&path_canon_norm, &root_norm) {
            return true;
        }
        if let Some(ref rc) = root_canon_norm {
            if starts_with_components(&path_canon_norm, rc) {
                return true;
            }
        }
    }

    false
}

/// Normalize a path into lowercase components.
///
/// Rewrites local aliases first (verbatim and device-namespace prefixes,
/// administrative shares — see [`localize_alias`]), makes the path absolute,
/// resolves `.`/`..` lexically (never above the root), and lowercases each
/// component. Comparing component lists is exact: `C:\Windows2` never
/// matches `C:\Windows`.
fn normalized_components(path: &Path) -> Vec<String> {
    let stripped = localize_alias(path);
    let absolute = std::path::absolute(&stripped).unwrap_or(stripped);
    let mut components: Vec<String> = Vec::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => components.push(normalized_prefix(prefix)),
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

/// Lowercased comparison form of a path prefix.
///
/// Administrative shares name the root of a volume: `\\server\C$\Windows`
/// is the same directory as `C:\Windows`, so the share part is folded to
/// the drive letter (`c:`) and prefix-matches the drive-letter roots. This
/// is what catches the loopback spellings — `\\localhost\C$\...`,
/// `\\127.0.0.1\C$\...`, `\\[::1]\C$\...`, the machine's own name — which
/// otherwise never compare equal to `C:\...`. Every other prefix keeps its
/// `server\share` or `\\?\...` spelling, lowercased.
fn normalized_prefix(prefix: std::path::PrefixComponent<'_>) -> String {
    use std::path::Prefix;

    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            format!("{}:", char::from(letter).to_ascii_lowercase())
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            let share = share.to_string_lossy().to_ascii_lowercase();
            if let Some(letter) = admin_share_volume(&share) {
                return letter;
            }
            format!(
                r"\\{}\{}",
                server.to_string_lossy().to_ascii_lowercase(),
                share
            )
        }
        // `\\?\Volume{...}`, `\\?\globalroot\...` and `\\.\...` keep their
        // spelling: they are recognized (or rejected) on the raw text.
        Prefix::Verbatim(_) | Prefix::DeviceNS(_) => {
            prefix.as_os_str().to_string_lossy().to_ascii_lowercase()
        }
    }
}

/// `c$` — the administrative share of volume `c:` — as `c:`.
fn admin_share_volume(share: &str) -> Option<String> {
    let bytes = share.as_bytes();
    if bytes.len() == 2 && bytes[1] == b'$' && bytes[0].is_ascii_alphabetic() {
        Some(format!("{}:", char::from(bytes[0])))
    } else {
        None
    }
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

/// Rewrite local aliases of a path to their plain DOS spelling.
///
/// - `\\?\C:\...` → `C:\...` and `\\?\UNC\server\share\...` →
///   `\\server\share\...`, in any letter case (the old check only matched
///   the exact `\\?\UNC\` spelling).
/// - `\??\C:\...` → `C:\...` and `\??\UNC\server\share\...` →
///   `\\server\share\...`: the NT device namespace spells the same paths.
/// - `\\server\C$\...` → `C:\...`: an administrative share names the root
///   of that volume on the target machine, and for the loopback/local
///   spellings (`localhost`, `127.0.0.1`, `[::1]`, this machine's name)
///   that is *this* machine's volume. The fold is applied for any server
///   name so a protected path can never be reached through a
///   differently-spelled share: a remote admin share is over-protected
///   rather than the local one under-protected.
///
/// Other `\\?\` namespaces (`\\?\globalroot`, `\\?\Volume{...}`) and the
/// device paths (`\Device\HarddiskVolume1`, `\??\Volume{...}`) are left
/// untouched here: they cannot be folded lexically and are rejected
/// separately in `is_protected_lexically`.
fn localize_alias(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy().to_ascii_lowercase();

    let stripped = if let Some(rest) = text.strip_prefix(r"\\?\unc\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        // Only drive-letter verbatim paths (`\\?\C:\...`) are un-prefixed.
        if rest.as_bytes().get(1) == Some(&b':') {
            rest.to_owned()
        } else {
            text.clone()
        }
    } else if let Some(rest) = text.strip_prefix(r"\??\") {
        if rest.as_bytes().get(1) == Some(&b':') {
            rest.to_owned()
        } else if let Some(unc) = rest.strip_prefix(r"unc\") {
            format!(r"\\{unc}")
        } else {
            text.clone()
        }
    } else {
        text.clone()
    };

    if let Some(rewritten) = admin_share_to_drive(&stripped) {
        return PathBuf::from(rewritten);
    }
    if stripped == text {
        path.to_path_buf()
    } else {
        PathBuf::from(stripped)
    }
}

/// `\\server\c$\rest` → `c:\rest` for an administrative share.
///
/// Returns `None` for every other path (including ordinary UNC shares such
/// as `\\nas\share\...`).
fn admin_share_to_drive(text: &str) -> Option<String> {
    let rest = text.strip_prefix(r"\\")?;
    let (server, tail) = rest.split_once('\\')?;
    if server.is_empty() {
        return None;
    }
    let (share, remainder) = match tail.split_once('\\') {
        Some((share, remainder)) => (share, Some(remainder)),
        None => (tail, None),
    };
    admin_share_volume(share).map(|drive| match remainder {
        Some(rest) => format!("{drive}\\{rest}"),
        None => format!("{drive}\\"),
    })
}

#[cfg(test)]
mod tests {
    use aegis_common::{
        Confidence, Detection, DetectionSource, FileReport, ScanStatus, Severity, Sha256Digest,
        Verdict,
    };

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
            status: ScanStatus::Complete,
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
    fn administrative_shares_normalize_to_drive_roots() {
        // An admin share names the root of the volume, in any loopback or
        // remote spelling, so it must compare exactly like the drive letter.
        assert_eq!(
            normalize(Path::new(r"\\localhost\C$\Windows")),
            r"c:\windows"
        );
        assert_eq!(normalize(Path::new(r"\\127.0.0.1\D$\Dir")), r"d:\dir");
        assert_eq!(
            normalize(Path::new(r"\\?\UNC\localhost\C$\Windows")),
            r"c:\windows"
        );
        assert_eq!(
            normalize(Path::new(r"\\?\unc\localhost\C$\Windows")),
            r"c:\windows"
        );
        assert_eq!(
            normalize(Path::new(r"\??\C:\Windows\System32")),
            r"c:\windows\system32"
        );
        // Ordinary shares are not drive roots and keep their UNC form.
        assert_eq!(normalize(Path::new(r"\\nas\share\dir")), r"\\nas\share\dir");
    }

    #[cfg(windows)]
    #[test]
    fn admin_share_aliases_of_system_paths_are_protected() {
        let protected = ProtectedPaths::for_config(&Config::default());
        let system =
            aegis_common::win32::windows_directory().expect("the Windows directory must resolve");
        let text = system.to_string_lossy();
        let (drive, tail) = text.split_once('\\').expect("a drive-letter Windows path");
        let share = format!("{}$", drive.trim_end_matches(':').to_ascii_lowercase());
        let file = format!(r"{tail}\System32\kernel32.dll");

        // Loopback, IPv6-loopback and foreign server spellings all fold to
        // the drive letter: a protected path must never be reachable under
        // a differently-spelled root (over-protection, not under-protection).
        for server in ["localhost", "127.0.0.1", "[::1]", "some-other-host"] {
            let alias = format!(r"\\{server}\{share}\{file}");
            assert!(
                protected.is_protected(Path::new(&alias)),
                "{alias} must be protected"
            );
        }

        let verbatim = format!(r"\\?\UNC\localhost\{share}\{file}");
        assert!(
            protected.is_protected(Path::new(&verbatim)),
            "{verbatim} must be protected"
        );
        let verbatim_lower = format!(r"\\?\unc\localhost\{share}\{file}");
        assert!(
            protected.is_protected(Path::new(&verbatim_lower)),
            "{verbatim_lower} must be protected"
        );
        let rooted = format!(r"\??\{drive}\{file}");
        assert!(
            protected.is_protected(Path::new(&rooted)),
            "{rooted} must be protected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn volume_and_device_namespace_paths_are_protected() {
        let protected = ProtectedPaths::for_config(&Config::default());
        for alias in [
            r"\\?\Volume{0ec93520-8e0a-4d1e-9a8b-1234567890ab}\EFI\Boot\bootx64.efi",
            r"\??\Volume{0ec93520-8e0a-4d1e-9a8b-1234567890ab}\EFI\Boot\bootx64.efi",
            r"\Device\HarddiskVolume1\Windows\System32\kernel32.dll",
            r"\\.\C$\Windows\System32\kernel32.dll",
        ] {
            assert!(
                protected.is_protected(Path::new(alias)),
                "{alias} must be protected"
            );
        }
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
