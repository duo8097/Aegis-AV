//! Restore and purge with path safety.
//!
//! The restore workstream owns this module. Restores are explicit and
//! user-confirmed, never overwrite an existing file, and refuse protected
//! destinations.
//!
//! The untrusted path stored with a quarantined item is only ever used
//! lexically ([`resolve_destination`]) and then joined to a canonical,
//! verified directory. No untrusted name is ever passed to a shell.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use aegis_common::Sha256Digest;
use sha2::{Digest as _, Sha256};

use crate::store::{QuarantineStatus, QuarantineStore};
use crate::{ProtectedPaths, QuarantineError};

/// Options for restoring an item.
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Explicit destination directory. Required when the original directory no
    /// longer exists.
    pub destination: Option<PathBuf>,
    /// The caller already obtained confirmation from the user.
    pub confirmed: bool,
}

/// Result of a successful restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Where the file was written.
    pub destination: PathBuf,
    /// SHA-256 of the restored content.
    pub sha256: Sha256Digest,
}

/// Resolve where a quarantined item will be written.
///
/// `original` is the untrusted path stored with the item. It must be absolute
/// and free of `..` (and drive-relative or device-namespace) components. When
/// `destination` (`--to`) is given it must be absolute too, and the file keeps
/// the original file name inside it; otherwise the file returns to its original
/// path.
///
/// This is purely lexical: it never touches the file system and never yields a
/// path outside `destination` when one is given.
///
/// # Errors
/// Returns [`QuarantineError::InvalidPath`] for empty, relative, drive-relative
/// or `..`-containing paths, device namespaces, alternate data streams,
/// reserved device names, or a path without a file name.
pub fn resolve_destination(
    original: &Path,
    destination: Option<&Path>,
) -> Result<PathBuf, QuarantineError> {
    validate_untrusted_path(original, "original path")?;
    let file_name = original.file_name().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "original path has no file name: {}",
            original.display()
        ))
    })?;
    validate_file_name(file_name)?;

    match destination {
        Some(directory) => {
            validate_untrusted_path(directory, "restore destination")?;
            Ok(directory.join(file_name))
        }
        None => Ok(original.to_path_buf()),
    }
}

/// Restore a quarantined item.
///
/// Writes to a temporary file in the destination directory, verifies the
/// decrypted hash, then publishes it without replacing an existing file (a
/// hard link, or a no-replace copy where links are unsupported). Refuses
/// when the destination exists, when the original directory is gone and no
/// `--to` was given, and for protected paths.
///
/// If the file was written but marking the item restored fails, the error is
/// returned and the destination is left in place (never deleted).
///
/// # Errors
/// Returns [`QuarantineError`] if the restore is refused or fails.
pub fn restore(
    store: &mut QuarantineStore,
    id: &str,
    options: &RestoreOptions,
    protected: &ProtectedPaths,
) -> Result<RestoreOutcome, QuarantineError> {
    if !options.confirmed {
        return Err(confirmation_required("restoring"));
    }

    let item = store.get(id)?;
    if item.status != QuarantineStatus::Active {
        return Err(QuarantineError::NotEligible(format!(
            "quarantine item {id} is not active (status {:?})",
            item.status
        )));
    }

    let resolved = resolve_destination(&item.original_path, options.destination.as_deref())?;
    let destination = prepare_destination(&resolved, options.destination.is_some(), protected)?;

    let destination_parent = destination.parent().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "restore destination has no parent directory: {}",
            destination.display()
        ))
    })?;
    // Freeze the destination directory's identity before anything is created
    // in it. Every later location check compares against this handle, so a
    // directory swapped for a junction cannot make the string comparisons
    // agree with themselves: canonicalizing both sides after the swap would
    // resolve through the junction and pass.
    let pinned_parent = aegis_common::win32::pin_path(destination_parent)?;

    let (temp_path, mut file) = create_temp_file(&destination)?;
    // Removes the temporary file on every exit path; after publishing, the
    // destination already holds the complete content.
    let guard = TempFileGuard::new(temp_path.clone());

    // Check protection on the path the opened handle really refers to, not on
    // the lexical destination: a junction swapped in meanwhile could otherwise
    // redirect the elevated restore into a protected location.
    let final_temp = aegis_common::win32::final_path(&file)?;
    if protected.is_protected(&final_temp) {
        return Err(QuarantineError::ProtectedPath(final_temp));
    }

    let (stored_digest, written_digest) = {
        let mut writer = HashingWriter::new(&mut file);
        let stored = store.decrypt_to(id, &mut writer)?;
        writer.flush()?;
        let (_, written) = writer.finish();
        (stored, written)
    };

    if stored_digest != item.sha256 || written_digest != item.sha256 {
        return Err(QuarantineError::Integrity(format!(
            "restored content for item {id} does not match its recorded SHA-256"
        )));
    }

    file.sync_all()?;
    drop(file);

    // The destination directory was canonicalized before the temporary file
    // was created. Check it against the pinned handle — not against another
    // string canonicalization, which would follow a junction swapped in
    // meanwhile and pass whatever it now points at — and confirm the temp
    // file is still inside it. On a mismatch the guard below removes the
    // temporary file.
    verify_temp_location(&pinned_parent, destination_parent, &temp_path)?;

    // Re-check protection on the destination immediately before publishing,
    // now that the directory identity is pinned as well.
    if protected.is_protected(&destination) {
        return Err(QuarantineError::ProtectedPath(destination));
    }

    // `std::fs::rename` replaces an existing destination on Windows, so the
    // finished file is published under its final name without replacement:
    // a hard link fails atomically when the name already exists, and where
    // links are unsupported a `create_new` copy keeps the same guarantee and
    // re-hashes the bytes while copying them.
    publish(&temp_path, &destination, &item.sha256)?;
    drop(guard);

    store.mark_restored(id)?;

    Ok(RestoreOutcome {
        destination,
        sha256: written_digest,
    })
}

/// Permanently delete a quarantined item after explicit confirmation.
///
/// # Errors
/// Returns [`QuarantineError`] if the purge is refused or fails.
pub fn purge(
    store: &mut QuarantineStore,
    id: &str,
    confirmed: bool,
) -> Result<(), QuarantineError> {
    if !confirmed {
        return Err(confirmation_required("purging"));
    }
    store.purge(id)
}

/// Refusal for an operation that the user has not explicitly confirmed.
fn confirmation_required(operation: &str) -> QuarantineError {
    QuarantineError::ConfirmationRequired(format!(
        "{operation} requires explicit confirmation (--yes)"
    ))
}

/// Lexically validate an untrusted path.
fn validate_untrusted_path(path: &Path, what: &str) -> Result<(), QuarantineError> {
    if path.as_os_str().is_empty() {
        return Err(QuarantineError::InvalidPath(format!("{what} is empty")));
    }
    if !path.is_absolute() {
        return Err(QuarantineError::InvalidPath(format!(
            "{what} is not absolute: {}",
            path.display()
        )));
    }

    let mut components = path.components();
    if let Some(Component::Prefix(prefix)) = components.next() {
        if matches!(prefix.kind(), std::path::Prefix::DeviceNS(_)) {
            return Err(QuarantineError::InvalidPath(format!(
                "{what} uses a device namespace: {}",
                path.display()
            )));
        }
        // An absolute path has its root right after the prefix; anything else
        // is drive-relative (`C:file`) and resolves against a per-drive cwd.
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(QuarantineError::InvalidPath(format!(
                "{what} is drive-relative: {}",
                path.display()
            )));
        }
    }

    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(QuarantineError::InvalidPath(format!(
            "{what} contains '..': {}",
            path.display()
        )));
    }

    Ok(())
}

/// Windows device names that can never be an ordinary file name.
///
/// They are reserved with or without an extension (`CON.txt` still opens the
/// console device), so the check is on the part before the first dot. Windows
/// also reserves the superscript digit forms (`COM¹`, `LPT²`, ...).
const RESERVED_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "COM¹", "COM²", "COM³", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8",
    "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Reject the final file name if it names an alternate data stream or a
/// reserved Windows device.
fn validate_file_name(name: &std::ffi::OsStr) -> Result<(), QuarantineError> {
    let text = name.to_string_lossy();

    // A colon in the final component selects an alternate data stream
    // (`sample.exe:evil`), which would write outside the intended file.
    if text.contains(':') {
        return Err(QuarantineError::InvalidPath(format!(
            "file name selects an alternate data stream: {text}"
        )));
    }

    // Windows ignores trailing spaces and everything after the first dot when
    // resolving a device name, and is case-insensitive.
    let stem = text
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if RESERVED_DEVICE_NAMES.contains(&stem.as_str()) {
        return Err(QuarantineError::InvalidPath(format!(
            "file name is a reserved Windows device name: {text}"
        )));
    }

    Ok(())
}

/// Verify the destination directory and return the final, canonical path.
fn prepare_destination(
    resolved: &Path,
    explicit: bool,
    protected: &ProtectedPaths,
) -> Result<PathBuf, QuarantineError> {
    let parent = resolved.parent().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "restore destination has no parent directory: {}",
            resolved.display()
        ))
    })?;

    let metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(if explicit {
                QuarantineError::InvalidPath(format!(
                    "restore destination directory does not exist: {}",
                    parent.display()
                ))
            } else {
                QuarantineError::OriginalDirectoryMissing(parent.to_path_buf())
            });
        }
        Err(error) => return Err(QuarantineError::Io(error)),
    };
    if !metadata.is_dir() {
        return Err(QuarantineError::InvalidPath(format!(
            "restore destination is not a directory: {}",
            parent.display()
        )));
    }
    if is_reparse_point(&metadata) {
        return Err(QuarantineError::InvalidPath(format!(
            "restore destination is a reparse point: {}",
            parent.display()
        )));
    }

    let canonical = simplify_verbatim(&fs::canonicalize(parent)?);
    let file_name = resolved.file_name().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "restore destination has no file name: {}",
            resolved.display()
        ))
    })?;
    let destination = canonical.join(file_name);

    if protected.is_protected(&destination) {
        return Err(QuarantineError::ProtectedPath(destination));
    }

    match fs::symlink_metadata(&destination) {
        Ok(_) => return Err(QuarantineError::DestinationExists(destination)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(QuarantineError::Io(error)),
    }

    Ok(destination)
}

/// Create a uniquely named temporary file next to the destination.
fn create_temp_file(destination: &Path) -> Result<(PathBuf, File), QuarantineError> {
    let directory = destination.parent().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "restore destination has no parent directory: {}",
            destination.display()
        ))
    })?;

    for _ in 0..8 {
        let name = format!(
            ".aegis-restore-{:016x}-{:08x}.tmp",
            rand::random::<u64>(),
            std::process::id()
        );
        let path = directory.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(QuarantineError::Io(error)),
        }
    }

    Err(QuarantineError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temporary restore file",
    )))
}

/// Publish `temp` as `destination` without ever replacing it.
fn publish(
    temp: &Path,
    destination: &Path,
    expected: &Sha256Digest,
) -> Result<(), QuarantineError> {
    publish_with_link(temp, destination, true, expected)
}

/// Publish with a hard link when `try_link` is true, falling back to a
/// no-replace copy when the file system has no link support.
///
/// `try_link = false` is only used by tests to force the copy fallback.
fn publish_with_link(
    temp: &Path,
    destination: &Path,
    try_link: bool,
    expected: &Sha256Digest,
) -> Result<(), QuarantineError> {
    if try_link {
        match fs::hard_link(temp, destination) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(QuarantineError::DestinationExists(
                    destination.to_path_buf(),
                ));
            }
            // FAT32/exFAT and some USB or network shares cannot create hard
            // links; the copy below keeps the no-overwrite guarantee.
            Err(error) if is_link_unsupported(&error) => {}
            Err(error) => return Err(QuarantineError::Io(error)),
        }
    }
    copy_no_replace(temp, destination, expected)
}

/// Whether a hard-link failure means the file system does not support links.
fn is_link_unsupported(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    // ERROR_INVALID_FUNCTION / ERROR_NOT_SUPPORTED on Windows, EPERM /
    // EOPNOTSUPP on Unix file systems without links. A real permission
    // problem still fails in the copy fallback with its own error.
    matches!(error.raw_os_error(), Some(1 | 50 | 95))
}

/// Copy `source` into a brand-new `destination`, fsync it, and remove the
/// partial destination if anything fails.
///
/// `create_new` keeps the no-overwrite guarantee atomic even without links.
/// The bytes are hashed while they are copied and must equal `expected`, so
/// a source swapped or rewritten between the integrity check and the copy
/// can never be published: a mismatch removes the partial destination and
/// fails the restore.
fn copy_no_replace(
    source: &Path,
    destination: &Path,
    expected: &Sha256Digest,
) -> Result<(), QuarantineError> {
    let mut input = File::open(source)?;
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(QuarantineError::DestinationExists(
                destination.to_path_buf(),
            ));
        }
        Err(error) => return Err(QuarantineError::Io(error)),
    };

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let copied = (|| -> io::Result<()> {
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            output.write_all(&buffer[..read])?;
            hasher.update(&buffer[..read]);
        }
        output.sync_all()
    })();
    if let Err(error) = copied {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(QuarantineError::Io(error));
    }
    let mut digest = [0u8; Sha256Digest::LENGTH];
    digest.copy_from_slice(&hasher.finalize());
    if Sha256Digest::from_bytes(digest) != *expected {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(QuarantineError::Integrity(
            "restored content did not match its recorded SHA-256 while it was copied".to_owned(),
        ));
    }
    Ok(())
}

/// Re-verify, after the temporary file has been written, that it and its
/// parent directory still resolve inside the expected directory.
///
/// The parent is compared against the handle pinned before the write, not
/// against a fresh string canonicalization: canonicalizing both sides after
/// a junction swap would resolve through the new link and agree with itself,
/// which is exactly the check the pin replaces. The string comparison stays
/// as a second, independent check that the temp file is inside that object.
fn verify_temp_location(
    pinned_parent: &aegis_common::win32::PinnedPath,
    expected: &Path,
    temp_path: &Path,
) -> Result<(), QuarantineError> {
    pinned_parent.verify(expected).map_err(|error| {
        QuarantineError::InvalidPath(format!(
            "restore destination changed while writing: {} no longer names the directory the file was written into ({error})",
            expected.display()
        ))
    })?;

    let parent = temp_path.parent().ok_or_else(|| {
        QuarantineError::InvalidPath(format!(
            "temporary restore file has no parent directory: {}",
            temp_path.display()
        ))
    })?;
    // Canonicalize the expected side too: it may contain 8.3 short names or
    // different case than the resolved path (e.g. RUNNER~1 on CI runners).
    let expected = simplify_verbatim(&fs::canonicalize(expected)?);
    let canonical_temp = simplify_verbatim(&fs::canonicalize(temp_path)?);
    let canonical_parent = simplify_verbatim(&fs::canonicalize(parent)?);

    if !canonical_temp.starts_with(&expected) || !canonical_parent.starts_with(&expected) {
        return Err(QuarantineError::InvalidPath(format!(
            "restore destination changed while writing: {} is no longer inside {}",
            temp_path.display(),
            expected.display()
        )));
    }
    Ok(())
}

/// Removes a temporary file when dropped.
struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // Best effort: a failed cleanup must not hide the real outcome.
        let _ = fs::remove_file(&self.path);
    }
}

/// Writer that hashes everything it writes, so the restored bytes are checked
/// independently of the storage layer.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> (W, Sha256Digest) {
        let digest = self.hasher.finalize();
        let mut bytes = [0u8; Sha256Digest::LENGTH];
        for (slot, byte) in bytes.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
        (self.inner, Sha256Digest::from_bytes(bytes))
    }
}

impl<W: io::Write> io::Write for HashingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Whether `metadata` describes a reparse point (symlink, junction, ...).
#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    /// `FILE_ATTRIBUTE_REPARSE_POINT` from `windows-sys` (not a dependency here).
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    use std::os::windows::fs::MetadataExt as _;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Whether `metadata` describes a symbolic link.
#[cfg(not(windows))]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// Strip a Windows verbatim prefix from a canonicalized path.
///
/// `std::fs::canonicalize` returns `\\?\C:\...` on Windows, which would bypass
/// the lexical protected-path check, so it is reduced back to `C:\...` (and
/// `\\?\UNC\server\share` to `\\server\share`).
#[cfg(windows)]
fn simplify_verbatim(path: &Path) -> PathBuf {
    use std::path::Prefix;

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path.to_path_buf();
    };
    let base = match prefix.kind() {
        Prefix::VerbatimDisk(letter) => format!("{}:\\", char::from(letter)),
        Prefix::VerbatimUNC(server, share) => format!(
            "\\\\{}\\{}",
            server.to_string_lossy(),
            share.to_string_lossy()
        ),
        _ => return path.to_path_buf(),
    };

    let mut simplified = PathBuf::from(base);
    for component in components {
        if let Component::Normal(part) = component {
            simplified.push(part);
        }
    }
    simplified
}

/// Paths are already plain on non-Windows platforms.
#[cfg(not(windows))]
fn simplify_verbatim(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use aegis_common::{
        Confidence, Config, Detection, DetectionSource, FileReport, ScanStatus, Severity, Verdict,
    };
    use proptest::prelude::*;
    use sha2::Sha256;
    use tempfile::TempDir;

    use super::*;
    use crate::store::QuarantineStatus;
    use crate::QuarantineCandidate;

    /// Test-safety guard: restore/purge tests may only touch paths that the
    /// test itself created inside its temporary root. Panics otherwise, so a
    /// mistake can never reach `%PROGRAMDATA%\Aegis` or a system path.
    fn guard(root: &Path, path: &Path) {
        assert!(
            path.starts_with(root),
            "test tried to touch {path:?}, which is outside its temporary root {root:?}"
        );
    }

    fn sha256_of(bytes: &[u8]) -> Sha256Digest {
        let digest = Sha256::digest(bytes);
        let mut output = [0u8; Sha256Digest::LENGTH];
        for (slot, byte) in output.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
        Sha256Digest::from_bytes(output)
    }

    fn candidate_for(path: &Path, bytes: &[u8]) -> QuarantineCandidate {
        let detection = Detection {
            rule_id: "test-restore".to_owned(),
            name: "test-restore".to_owned(),
            severity: Severity::High,
            confidence: Confidence::new(90),
            source: DetectionSource::Hash,
            description: "restore test".to_owned(),
        };
        let report = FileReport {
            path: path.to_path_buf(),
            sha256: Some(sha256_of(bytes)),
            size: Some(bytes.len() as u64),
            status: ScanStatus::Complete,
            verdict: Verdict::Malicious,
            detections: vec![detection],
            errors: Vec::new(),
        };
        QuarantineCandidate::try_new(&report).expect("a malicious hash report is eligible")
    }

    /// A quarantined sample and its store, all inside one temporary root.
    struct Fixture {
        temp: TempDir,
        store: QuarantineStore,
        id: String,
        original: PathBuf,
        bytes: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("temporary directory");
            let root = temp.path();

            let store_root = root.join("store");
            let state_db = root.join("state").join("aegis-state.db");
            guard(root, &store_root);
            guard(root, &state_db);
            fs::create_dir_all(&store_root).expect("store root");
            let mut store = QuarantineStore::open(&store_root, &state_db, [0x5a; 32])
                .expect("open the test store");

            let original_dir = root.join("original");
            guard(root, &original_dir);
            fs::create_dir_all(&original_dir).expect("original directory");
            let original = original_dir.join("sample.bin");
            guard(root, &original);
            let bytes = b"Aegis restore test payload".repeat(32);
            fs::write(&original, &bytes).expect("write sample");

            let candidate = candidate_for(&original, &bytes);
            let id = store
                .quarantine(&candidate, &ProtectedPaths::default())
                .expect("quarantine");
            assert!(!original.exists(), "quarantine must remove the original");

            Self {
                temp,
                store,
                id,
                original,
                bytes,
            }
        }

        fn root(&self) -> &Path {
            self.temp.path()
        }

        fn restore(&mut self, options: &RestoreOptions) -> Result<RestoreOutcome, QuarantineError> {
            restore(
                &mut self.store,
                &self.id,
                options,
                &ProtectedPaths::default(),
            )
        }

        fn restore_confirmed(&mut self) -> Result<RestoreOutcome, QuarantineError> {
            self.restore(&RestoreOptions {
                destination: None,
                confirmed: true,
            })
        }

        fn status(&self) -> QuarantineStatus {
            self.store.get(&self.id).expect("item exists").status
        }
    }

    // Destination resolution: pure, always runnable.

    #[test]
    fn resolve_keeps_an_absolute_original_path() {
        let original = Path::new(r"C:\Users\public\sample.exe");
        assert_eq!(
            resolve_destination(original, None).expect("valid path"),
            original
        );
    }

    #[test]
    fn resolve_to_directory_keeps_the_original_file_name() {
        let resolved = resolve_destination(
            Path::new(r"C:\Users\public\sample.exe"),
            Some(Path::new(r"D:\Restored")),
        )
        .expect("valid path");
        assert_eq!(resolved, PathBuf::from(r"D:\Restored\sample.exe"));
    }

    #[test]
    fn resolve_rejects_relative_or_empty_original() {
        for original in ["", "sample.exe", r".\sample.exe", r"..\sample.exe"] {
            assert!(
                resolve_destination(Path::new(original), None).is_err(),
                "{original:?} must be rejected"
            );
        }
    }

    #[test]
    fn resolve_rejects_parent_dir_in_original() {
        assert!(resolve_destination(Path::new(r"C:\Users\..\Windows\evil.exe"), None).is_err());
    }

    #[test]
    fn resolve_rejects_drive_relative_original() {
        assert!(resolve_destination(Path::new(r"C:evil.exe"), None).is_err());
    }

    #[test]
    fn resolve_rejects_device_namespace() {
        assert!(resolve_destination(Path::new(r"\\.\PhysicalDrive0"), None).is_err());
    }

    #[test]
    fn resolve_rejects_a_directory_without_file_name() {
        assert!(resolve_destination(Path::new(r"C:\"), None).is_err());
    }

    #[test]
    fn resolve_rejects_relative_destination() {
        assert!(resolve_destination(
            Path::new(r"C:\Users\public\sample.exe"),
            Some(Path::new("Restored"))
        )
        .is_err());
    }

    #[test]
    fn resolve_rejects_parent_dir_in_destination() {
        assert!(resolve_destination(
            Path::new(r"C:\Users\public\sample.exe"),
            Some(Path::new(r"C:\Restored\..\Windows"))
        )
        .is_err());
    }

    #[test]
    fn resolve_rejects_alternate_data_streams() {
        assert!(resolve_destination(Path::new(r"C:\Users\public\sample.bin:evil"), None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn resolve_rejects_reserved_device_names() {
        for name in [
            "CON",
            "con",
            "CON.txt",
            "NUL",
            "nul.log",
            "AUX",
            "PRN",
            "COM1",
            "com9.dat",
            "LPT1",
            "COM¹",
            "com².txt",
            "LPT³",
            "lpt¹",
        ] {
            let path = PathBuf::from(format!(r"C:\Users\public\{name}"));
            assert!(
                resolve_destination(&path, None).is_err(),
                "{name} must be rejected"
            );
        }
        for name in ["CONSOLE", "COM0", "COM10", "sample.con", "auxiliary.txt"] {
            let path = PathBuf::from(format!(r"C:\Users\public\{name}"));
            assert!(
                resolve_destination(&path, None).is_ok(),
                "{name} must be accepted"
            );
        }
    }

    #[test]
    fn publish_copy_fallback_never_overwrites() {
        let temp = tempfile::tempdir().expect("temp dir");
        let source = temp.path().join("source.tmp");
        let destination = temp.path().join("destination.bin");
        fs::write(&source, b"publish payload").expect("source");
        let expected = sha256_of(b"publish payload");

        // `try_link = false` forces the copy path used on FAT32/exFAT/USB.
        publish_with_link(&source, &destination, false, &expected).expect("copy fallback");
        assert_eq!(
            fs::read(&destination).expect("destination"),
            b"publish payload"
        );
        assert!(
            source.exists(),
            "the caller's guard removes the temporary file"
        );

        let error = publish_with_link(&source, &destination, false, &expected)
            .expect_err("must not overwrite");
        assert!(matches!(error, QuarantineError::DestinationExists(_)));
        assert_eq!(
            fs::read(&destination).expect("destination"),
            b"publish payload"
        );
    }

    /// The no-replace copy fallback must hash the bytes it copies: a source
    /// swapped or rewritten between the integrity check and the publish can
    /// never reach the destination under the item's recorded digest.
    #[test]
    fn copy_fallback_refuses_swapped_bytes() {
        let temp = tempfile::tempdir().expect("temp dir");
        let source = temp.path().join("source.tmp");
        let destination = temp.path().join("destination.bin");
        let expected = sha256_of(b"the bytes that were verified");

        // The source no longer holds what was verified.
        fs::write(&source, b"different bytes entirely").expect("source");

        let error = copy_no_replace(&source, &destination, &expected)
            .expect_err("a swapped source must not be published");
        assert!(
            matches!(error, QuarantineError::Integrity(_)),
            "expected an integrity refusal, got {error:?}"
        );
        assert!(
            !destination.exists(),
            "the partial destination must be removed"
        );
    }

    #[test]
    fn link_support_classification() {
        assert!(is_link_unsupported(&io::Error::from_raw_os_error(1)));
        assert!(is_link_unsupported(&io::Error::from_raw_os_error(50)));
        assert!(is_link_unsupported(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        // A sharing violation is not "links unsupported".
        assert!(!is_link_unsupported(&io::Error::from_raw_os_error(32)));
        assert!(!is_link_unsupported(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn verify_temp_location_rejects_a_swapped_directory() {
        let temp = tempfile::tempdir().expect("temp dir");
        let expected = temp.path().join("expected");
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir_all(&expected).expect("expected dir");
        fs::create_dir_all(&elsewhere).expect("elsewhere dir");
        let file = elsewhere.join(".aegis-restore.tmp");
        fs::write(&file, b"payload").expect("temp file");

        let pinned_expected = aegis_common::win32::pin_path(&expected).expect("pin expected");
        let pinned_elsewhere = aegis_common::win32::pin_path(&elsewhere).expect("pin elsewhere");

        assert!(
            verify_temp_location(&pinned_expected, &expected, &file).is_err(),
            "a temporary file outside the expected directory must be refused"
        );
        assert!(verify_temp_location(&pinned_elsewhere, &elsewhere, &file).is_ok());
    }

    /// Create an NTFS directory junction; available to standard users, unlike
    /// symbolic links. Returns false when the platform cannot create one.
    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// The directory a restore writes into is swapped for a junction after
    /// the temporary file was created. The old string check canonicalized
    /// *both* sides after the swap — through the junction — so it agreed with
    /// itself and passed; the pinned handle sees that the name now leads to a
    /// different object.
    #[cfg(windows)]
    #[test]
    fn junction_swap_defeats_canonicalize_but_not_the_pinned_parent() {
        let temp = tempfile::tempdir().expect("temp dir");
        let original = temp.path().join("destination-dir");
        let target = temp.path().join("elsewhere");
        fs::create_dir_all(&original).expect("destination dir");
        fs::create_dir_all(&target).expect("junction target");
        let name = ".aegis-restore-deadbeef00000001-00000001.tmp";
        let temp_file = original.join(name);
        fs::write(&temp_file, b"restored bytes").expect("temp file");

        // Freeze the identity of the real directory, as `restore` does before
        // it creates the temporary file.
        let pinned = aegis_common::win32::pin_path(&original).expect("pin the directory");

        // Swap: the original name now leads to `target`, which contains a
        // byte-identical file so that every string-based check passes.
        fs::rename(&original, temp.path().join("destination-dir.old")).expect("rename aside");
        assert!(
            create_junction(&original, &target),
            "junction creation is required for this test"
        );
        fs::write(target.join(name), b"restored bytes").expect("planted twin");

        // Proof that the string check is defeated: both sides canonicalize
        // through the junction to the same prefix and therefore agree.
        let canonical_expected = fs::canonicalize(&original).expect("canonicalize the name");
        let canonical_temp =
            fs::canonicalize(&temp_file).expect("canonicalize through the junction");
        assert!(
            canonical_temp.starts_with(&canonical_expected),
            "the canonicalize-based check would pass after the swap"
        );

        let error = verify_temp_location(&pinned, &original, &temp_file)
            .expect_err("the pinned parent must detect the swap");
        assert!(
            error.to_string().contains("changed while writing"),
            "expected the location refusal, got {error}"
        );
    }

    proptest! {
        #[test]
        fn resolve_stays_inside_the_chosen_directory(name in "[A-Za-z0-9._ -]{1,32}") {
            let original = PathBuf::from(format!(r"C:\Users\public\{name}"));
            let destination = PathBuf::from(r"D:\Restored");
            if let Ok(resolved) = resolve_destination(&original, Some(&destination)) {
                prop_assert!(resolved.starts_with(&destination));
                prop_assert_eq!(resolved.file_name(), original.file_name());
            }
        }
    }

    // Restore/purge against the store interface.

    #[test]
    fn restore_round_trip_returns_the_original_bytes() {
        let mut fixture = Fixture::new();
        let outcome = fixture.restore_confirmed().expect("restore");
        assert_eq!(outcome.sha256, sha256_of(&fixture.bytes));
        assert_eq!(
            outcome.destination.file_name(),
            Some(std::ffi::OsStr::new("sample.bin"))
        );
        guard(fixture.root(), &fixture.original);
        assert_eq!(
            fs::read(&fixture.original).expect("read restored file"),
            fixture.bytes
        );
        assert_eq!(fixture.status(), QuarantineStatus::Restored);
    }

    #[test]
    fn restore_refuses_an_existing_destination() {
        let mut fixture = Fixture::new();
        guard(fixture.root(), &fixture.original);
        fs::write(&fixture.original, b"keep me").expect("blocking file");

        let error = fixture.restore_confirmed().expect_err("must refuse");
        assert!(
            matches!(error, QuarantineError::DestinationExists(_)),
            "unexpected error: {error}"
        );
        assert_eq!(
            fs::read(&fixture.original).expect("blocking file"),
            b"keep me"
        );
        assert_eq!(fixture.status(), QuarantineStatus::Active);
    }

    #[test]
    fn restore_refuses_when_the_original_directory_is_gone() {
        let mut fixture = Fixture::new();
        let directory = fixture.original.parent().expect("parent").to_path_buf();
        guard(fixture.root(), &directory);
        fs::remove_dir_all(&directory).expect("remove original directory");

        let error = fixture.restore_confirmed().expect_err("must refuse");
        assert!(
            matches!(error, QuarantineError::OriginalDirectoryMissing(_)),
            "unexpected error: {error}"
        );
        assert_eq!(fixture.status(), QuarantineStatus::Active);
    }

    #[test]
    fn restore_to_an_explicit_directory_works() {
        let mut fixture = Fixture::new();
        let destination = fixture.root().join("elsewhere");
        guard(fixture.root(), &destination);
        fs::create_dir_all(&destination).expect("destination directory");

        let outcome = fixture
            .restore(&RestoreOptions {
                destination: Some(destination.clone()),
                confirmed: true,
            })
            .expect("restore with --to");

        let restored = destination.join("sample.bin");
        guard(fixture.root(), &restored);
        assert_eq!(
            fs::read(&restored).expect("read restored file"),
            fixture.bytes
        );
        assert_eq!(
            outcome.destination.file_name(),
            Some(std::ffi::OsStr::new("sample.bin"))
        );
        assert!(!fixture.original.exists());
        assert_eq!(fixture.status(), QuarantineStatus::Restored);
    }

    #[test]
    fn restore_refuses_a_protected_destination() {
        let mut fixture = Fixture::new();
        let protected_dir = fixture.root().join("protected");
        guard(fixture.root(), &protected_dir);
        fs::create_dir_all(&protected_dir).expect("protected directory");

        let config = Config {
            data_dir: protected_dir.clone(),
            ..Config::default()
        };
        let protected = ProtectedPaths::for_config(&config);
        let options = RestoreOptions {
            destination: Some(protected_dir.clone()),
            confirmed: true,
        };

        let error = restore(&mut fixture.store, &fixture.id, &options, &protected)
            .expect_err("must refuse");
        assert!(
            matches!(error, QuarantineError::ProtectedPath(_)),
            "unexpected error: {error}"
        );
        let final_path = protected_dir.join("sample.bin");
        guard(fixture.root(), &final_path);
        assert!(!final_path.exists());
        assert_eq!(fixture.status(), QuarantineStatus::Active);
    }

    #[test]
    fn restore_and_purge_require_confirmation() {
        let mut fixture = Fixture::new();

        let error = fixture
            .restore(&RestoreOptions {
                destination: None,
                confirmed: false,
            })
            .expect_err("unconfirmed restore must be refused");
        assert!(error.to_string().contains("confirm"), "unexpected: {error}");

        let error = purge(&mut fixture.store, &fixture.id, false)
            .expect_err("unconfirmed purge must be refused");
        assert!(error.to_string().contains("confirm"), "unexpected: {error}");

        assert_eq!(fixture.status(), QuarantineStatus::Active);
        assert!(!fixture.original.exists());
    }

    #[test]
    fn purge_removes_the_item_after_confirmation() {
        let mut fixture = Fixture::new();
        purge(&mut fixture.store, &fixture.id, true).expect("purge");
        assert!(matches!(
            fixture.store.get(&fixture.id),
            Err(QuarantineError::NotFound(_))
        ));
        assert!(fixture.store.list().expect("list").is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn restore_refuses_a_protected_destination_in_short_form() {
        let mut fixture = Fixture::new();
        let workspace = tempfile::tempdir().expect("temp dir");
        let long_root = workspace.path().join("Aegis Protected Root With Long Name");
        fs::create_dir_all(&long_root).expect("create long dir");
        let short = aegis_common::win32::short_path(&long_root).expect("short path");
        if short
            .to_string_lossy()
            .eq_ignore_ascii_case(&long_root.to_string_lossy())
        {
            panic!(
                "8.3 short names are disabled on this volume; the short-name bypass cannot be verified"
            );
        }

        let config = Config {
            protected_paths_extra: vec![long_root],
            ..Config::default()
        };
        let protected = ProtectedPaths::for_config(&config);
        let options = RestoreOptions {
            destination: Some(short),
            confirmed: true,
        };

        let error = restore(&mut fixture.store, &fixture.id, &options, &protected)
            .expect_err("a protected destination in short form must be refused");
        assert!(
            matches!(error, QuarantineError::ProtectedPath(_)),
            "unexpected error: {error:?}"
        );
        assert_eq!(fixture.status(), QuarantineStatus::Active);
    }
}
