//! Deterministic, bounded directory walking.
//!
//! The walk is iterative (an explicit stack, never recursion) and returns
//! entries sorted by path, so the same tree always yields the same result.
//! Reparse points (symbolic links, junctions, mount points) are a policy
//! decision, not a failure: by default they are reported as
//! [`WalkEntryKind::ExcludedReparsePoint`] and never traversed. With
//! [`WalkOptions::follow_links`] they are resolved only when the target stays
//! inside the scan root and has not been visited before, which also breaks
//! cycles.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Default directory depth cap.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Hard cap on the number of entries one walk may materialize.
///
/// Without a cap a full-drive walk would grow the returned entry list (and the
/// pending stack) with the whole file system. When the cap is hit the walk
/// stops and records a [`WalkEntryKind::Unreadable`] marker explaining that
/// the remaining tree was not enumerated, so callers report an incomplete
/// scan instead of a clean one. The marker counts toward the cap: a walk
/// returns at most `MAX_WALK_ENTRIES` entries.
pub const MAX_WALK_ENTRIES: usize = 1_000_000;

/// One entry produced by the walker.
///
/// A path may appear more than once: a `Directory` entry can be followed by a
/// problem entry (unreadable or depth limit) for the same path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Path of the entry.
    pub path: PathBuf,
    /// What the entry is.
    pub kind: WalkEntryKind,
}

/// Classification of a walked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkEntryKind {
    /// A regular file.
    File,
    /// A directory that was descended into.
    Directory,
    /// A symbolic link, junction or other reparse point excluded by policy.
    ExcludedReparsePoint,
    /// An entry that could not be inspected, read or scanned (a directory
    /// whose contents cannot be listed, a non-regular file, ...). The reason
    /// is recorded so the scanner reports it as skipped instead of silently
    /// dropping it.
    Unreadable(String),
    /// A directory whose contents were not walked because
    /// [`WalkOptions::max_depth`] was reached.
    DepthLimit,
}

/// Walk policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOptions {
    /// Follow symbolic links, junctions and reparse points.
    pub follow_links: bool,
    /// Maximum directory depth.
    pub max_depth: usize,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            follow_links: false,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Errors from the walker.
#[derive(Debug, Error)]
pub enum WalkError {
    /// Filesystem failure at a path.
    #[error("i/o error at {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
}

/// Walk `root`, returning entries in deterministic (sorted) order.
///
/// The root itself is always included. Without
/// [`WalkOptions::follow_links`], symbolic links, junctions and other reparse
/// points are reported as [`WalkEntryKind::ExcludedReparsePoint`] and never
/// traversed - including when the root itself is a link. With it, a reparse
/// point is followed only when its canonical target stays inside the
/// canonical root and was not visited yet; otherwise it is reported as
/// excluded. Unreadable entries below the root are reported as
/// [`WalkEntryKind::Unreadable`] instead of being silently dropped, and a
/// directory at the depth cap is reported as [`WalkEntryKind::DepthLimit`].
/// The walk is bounded by [`MAX_WALK_ENTRIES`]: when the cap is reached it
/// stops and its last problem entry says so.
///
/// # Errors
/// Returns [`WalkError`] if the root cannot be inspected or read.
pub fn walk(root: &Path, options: &WalkOptions) -> Result<Vec<WalkEntry>, WalkError> {
    walk_with_limit(root, options, MAX_WALK_ENTRIES)
}

/// [`walk`] with an explicit entry cap, so tests can exercise the limit.
fn walk_with_limit(
    root: &Path,
    options: &WalkOptions,
    max_entries: usize,
) -> Result<Vec<WalkEntry>, WalkError> {
    // The root is not optional: failing to resolve it is an error, unlike an
    // unreadable entry deeper in the tree.
    std::fs::symlink_metadata(root).map_err(|source| WalkError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let canonical_root = if options.follow_links {
        Some(root.canonicalize().map_err(|source| WalkError::Io {
            path: root.to_path_buf(),
            source,
        })?)
    } else {
        None
    };

    let mut entries: Vec<WalkEntry> = Vec::new();
    let mut visited: HashSet<FileId> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((path, depth)) = stack.pop() {
        if at_entry_limit(entries.len(), stack.len(), max_entries) {
            entries.push(unreadable(&path, entry_limit_reason(max_entries)));
            tracing::warn!(path = %path.display(), limit = max_entries, "walk entry limit reached");
            break;
        }
        let is_root = path.as_path() == root;
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(source) if is_root => {
                return Err(WalkError::Io { path, source });
            }
            Err(source) => {
                entries.push(unreadable(&path, format!("metadata: {source}")));
                continue;
            }
        };

        if is_reparse_point(&metadata) {
            if !options.follow_links {
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::ExcludedReparsePoint,
                });
                continue;
            }

            let canonical = match path.canonicalize() {
                Ok(canonical) => canonical,
                Err(source) => {
                    tracing::warn!(path = %path.display(), error = %source, "excluding unresolvable reparse point");
                    entries.push(WalkEntry {
                        path,
                        kind: WalkEntryKind::ExcludedReparsePoint,
                    });
                    continue;
                }
            };
            if !canonical_root
                .as_ref()
                .is_some_and(|root| canonical.starts_with(root))
            {
                tracing::warn!(path = %path.display(), target = %canonical.display(), "excluding reparse point that escapes the scan root");
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::ExcludedReparsePoint,
                });
                continue;
            }

            let target = match std::fs::metadata(&canonical) {
                Ok(target) => target,
                Err(source) => {
                    tracing::warn!(path = %path.display(), error = %source, "excluding reparse point with unreadable target");
                    entries.push(WalkEntry {
                        path,
                        kind: WalkEntryKind::ExcludedReparsePoint,
                    });
                    continue;
                }
            };
            if !visited.insert(file_id(&target, &canonical)) {
                // The target was already walked: this is a cycle or a
                // duplicate route to the same directory.
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::ExcludedReparsePoint,
                });
                continue;
            }
            if target.is_dir() {
                entries.push(WalkEntry {
                    path: path.clone(),
                    kind: WalkEntryKind::Directory,
                });
                if depth < options.max_depth {
                    if push_children(&path, depth, is_root, &mut stack, &mut entries, max_entries)?
                    {
                        break;
                    }
                } else {
                    entries.push(WalkEntry {
                        path,
                        kind: WalkEntryKind::DepthLimit,
                    });
                }
            } else if target.is_file() {
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::File,
                });
            } else {
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::ExcludedReparsePoint,
                });
            }
        } else if metadata.is_dir() {
            if options.follow_links && !visited.insert(file_id(&metadata, &path)) {
                // Already descended into through a reparse point.
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::Directory,
                });
                continue;
            }
            entries.push(WalkEntry {
                path: path.clone(),
                kind: WalkEntryKind::Directory,
            });
            if depth < options.max_depth {
                if push_children(&path, depth, is_root, &mut stack, &mut entries, max_entries)? {
                    break;
                }
            } else {
                entries.push(WalkEntry {
                    path,
                    kind: WalkEntryKind::DepthLimit,
                });
            }
        } else if metadata.is_file() {
            entries.push(WalkEntry {
                path,
                kind: WalkEntryKind::File,
            });
        } else {
            entries.push(unreadable(&path, "not a regular file".to_owned()));
        }
    }

    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

/// Queue the children of `path` for a depth-first walk.
///
/// Names are sorted and pushed in reverse so the stack pops them in ascending
/// order, which makes the traversal deterministic.
///
/// A failure to read the root directory is fatal, because the user explicitly
/// asked to scan it. Deeper failures are recorded as
/// [`WalkEntryKind::Unreadable`] entries so the report can mark the scan
/// incomplete instead of pretending the missing subtree was clean.
///
/// Returns `true` when the entry cap was reached: a marker entry was appended
/// and the caller must stop the walk.
fn push_children(
    path: &Path,
    depth: usize,
    is_root: bool,
    stack: &mut Vec<(PathBuf, usize)>,
    entries: &mut Vec<WalkEntry>,
    max_entries: usize,
) -> Result<bool, WalkError> {
    let read_dir = match std::fs::read_dir(path) {
        Ok(read_dir) => read_dir,
        Err(source) => {
            if is_root {
                return Err(WalkError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
            entries.push(unreadable(path, format!("cannot read directory: {source}")));
            return Ok(false);
        }
    };

    let mut names: Vec<OsString> = Vec::new();
    for entry in read_dir {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(source) => {
                if is_root {
                    return Err(WalkError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
                }
                entries.push(unreadable(
                    path,
                    format!("cannot read directory entry: {source}"),
                ));
            }
        }
    }
    names.sort();

    let child_depth = depth.saturating_add(1);
    for name in names.into_iter().rev() {
        if at_entry_limit(entries.len(), stack.len(), max_entries) {
            entries.push(unreadable(path, entry_limit_reason(max_entries)));
            tracing::warn!(path = %path.display(), limit = max_entries, "walk entry limit reached");
            return Ok(true);
        }
        stack.push((path.join(name), child_depth));
    }
    Ok(false)
}

/// Whether the walk has reached its entry cap.
///
/// `pending` counts queued paths that will still become entries, so the check
/// bounds the returned list and the memory held while walking.
fn at_entry_limit(entries: usize, pending: usize, max_entries: usize) -> bool {
    entries.saturating_add(pending).saturating_add(1) >= max_entries.max(1)
}

/// Reason recorded when the entry cap stopped the walk.
fn entry_limit_reason(limit: usize) -> String {
    format!("walk entry limit ({limit}) reached; remaining entries were not enumerated")
}

/// An entry that could not be scanned, with the reason kept for the report.
fn unreadable(path: &Path, reason: String) -> WalkEntry {
    WalkEntry {
        path: path.to_path_buf(),
        kind: WalkEntryKind::Unreadable(reason),
    }
}

/// Whether `metadata` describes a reparse point (symlink, junction, ...).
fn is_reparse_point(metadata: &Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        /// `FILE_ATTRIBUTE_REPARSE_POINT` from `winnt.h`.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Identity of a filesystem object, used to detect cycles.
///
/// Unix uses the native device and inode. Windows has no stable
/// `MetadataExt` file ID on this toolchain (`volume_serial_number` and
/// `file_index` are still unstable), so the canonical path is used instead:
/// it is unique per target and normalizes junctions, which is all cycle
/// detection needs.
#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(not(unix))]
type FileId = PathBuf;

/// Stable identity of `path` for cycle detection.
#[cfg(unix)]
fn file_id(metadata: &Metadata, path: &Path) -> FileId {
    use std::os::unix::fs::MetadataExt;
    let _ = path;
    (metadata.dev(), metadata.ino())
}

/// Stable identity of `path` for cycle detection.
#[cfg(not(unix))]
fn file_id(_metadata: &Metadata, path: &Path) -> FileId {
    canonical_or_original(path)
}

/// `path.canonicalize()`, falling back to `path` itself.
fn canonical_or_original(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn policy(follow_links: bool) -> WalkOptions {
        WalkOptions {
            follow_links,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }

    fn write_file(path: &Path, contents: &[u8]) {
        fs::write(path, contents).expect("test file should be written");
    }

    fn create_dir(path: &Path) {
        fs::create_dir_all(path).expect("test directory should be created");
    }

    fn kind_of(entries: &[WalkEntry], path: &Path) -> Option<WalkEntryKind> {
        entries
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| entry.kind.clone())
    }

    fn file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::other("symbolic links are unsupported"))
        }
    }

    fn dir_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(target, link)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::other("symbolic links are unsupported"))
        }
    }

    fn junction(link: &Path, target: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .status()?;
            if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "mklink /J exited with {status}"
                )))
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (link, target);
            Err(std::io::Error::other("junctions are Windows-only"))
        }
    }

    /// Require that a link was created.
    ///
    /// The tests using this are ignored by default on Windows because the
    /// environment may deny link creation; CI runs ignored tests, so a denied
    /// environment fails there instead of counting as a pass.
    #[track_caller]
    fn created(result: std::io::Result<()>, what: &str) {
        if let Err(error) = result {
            panic!("could not create {what} ({error}); this test requires link-creation rights");
        }
    }

    fn root_dir() -> TempDir {
        tempfile::tempdir().expect("temporary directory should be created")
    }

    #[test]
    fn walks_tree_in_sorted_order() {
        let dir = root_dir();
        create_dir(&dir.path().join("beta"));
        write_file(&dir.path().join("beta").join("two.txt"), b"2");
        write_file(&dir.path().join("alpha.txt"), b"1");

        let entries = walk(dir.path(), &policy(false)).expect("walk should succeed");
        let paths: Vec<PathBuf> = entries.iter().map(|entry| entry.path.clone()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted, "entries must be sorted by path");

        assert_eq!(
            kind_of(&entries, dir.path()),
            Some(WalkEntryKind::Directory)
        );
        assert_eq!(
            kind_of(&entries, &dir.path().join("alpha.txt")),
            Some(WalkEntryKind::File)
        );
        assert_eq!(
            kind_of(&entries, &dir.path().join("beta")),
            Some(WalkEntryKind::Directory)
        );
        assert_eq!(
            kind_of(&entries, &dir.path().join("beta").join("two.txt")),
            Some(WalkEntryKind::File)
        );
    }

    #[test]
    fn repeated_walks_are_deterministic() {
        let dir = root_dir();
        for name in ["b", "a", "c"] {
            write_file(&dir.path().join(name), b"x");
        }
        let first = walk(dir.path(), &policy(false)).expect("walk should succeed");
        let second = walk(dir.path(), &policy(false)).expect("walk should succeed");
        assert_eq!(first, second);
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn file_symlink_is_excluded_by_default() {
        let dir = root_dir();
        let target = dir.path().join("target.txt");
        write_file(&target, b"data");
        let link = dir.path().join("link.txt");
        created(file_symlink(&target, &link), "file symlink");

        let entries = walk(dir.path(), &policy(false)).expect("walk should succeed");
        assert_eq!(
            kind_of(&entries, &link),
            Some(WalkEntryKind::ExcludedReparsePoint)
        );
        assert_eq!(kind_of(&entries, &target), Some(WalkEntryKind::File));
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn dir_symlink_is_excluded_by_default() {
        let dir = root_dir();
        let target = dir.path().join("target");
        create_dir(&target);
        write_file(&target.join("inner.txt"), b"data");
        let link = dir.path().join("link");
        created(dir_symlink(&target, &link), "directory symlink");

        let entries = walk(dir.path(), &policy(false)).expect("walk should succeed");
        assert_eq!(
            kind_of(&entries, &link),
            Some(WalkEntryKind::ExcludedReparsePoint)
        );
        assert!(
            !entries
                .iter()
                .any(|entry| entry.path == link.join("inner.txt")),
            "excluded directory links must not be traversed"
        );
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn explicit_symlink_root_is_excluded_by_default() {
        let dir = root_dir();
        let target = dir.path().join("target.txt");
        write_file(&target, b"data");
        let link = dir.path().join("link.txt");
        created(file_symlink(&target, &link), "file symlink");

        let entries = walk(&link, &policy(false)).expect("walk should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, WalkEntryKind::ExcludedReparsePoint);
        assert_eq!(entries[0].path, link);
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn follows_file_symlink_when_enabled() {
        let dir = root_dir();
        let target = dir.path().join("target.txt");
        write_file(&target, b"data");
        let link = dir.path().join("link.txt");
        created(file_symlink(&target, &link), "file symlink");

        let entries = walk(dir.path(), &policy(true)).expect("walk should succeed");
        assert_eq!(kind_of(&entries, &link), Some(WalkEntryKind::File));
        assert_eq!(kind_of(&entries, &target), Some(WalkEntryKind::File));
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn follows_dir_symlink_and_visits_target_once() {
        let dir = root_dir();
        let target = dir.path().join("target");
        create_dir(&target);
        write_file(&target.join("inner.txt"), b"data");
        let link = dir.path().join("link");
        created(dir_symlink(&target, &link), "directory symlink");

        let entries = walk(dir.path(), &policy(true)).expect("walk should succeed");
        let inner: Vec<&WalkEntry> = entries
            .iter()
            .filter(|entry| entry.path.file_name() == Some("inner.txt".as_ref()))
            .collect();
        assert_eq!(inner.len(), 1, "the target must be walked exactly once");
        assert_eq!(inner[0].kind, WalkEntryKind::File);
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn symlink_loop_terminates() {
        let dir = root_dir();
        let sub = dir.path().join("sub");
        create_dir(&sub);
        write_file(&sub.join("file.txt"), b"data");
        let link = sub.join("loop");
        created(dir_symlink(dir.path(), &link), "directory symlink loop");

        let entries = walk(dir.path(), &policy(true)).expect("walk should terminate");
        assert!(
            entries.len() < 100,
            "cycle detection should bound the walk, got {} entries",
            entries.len()
        );
        assert!(entries
            .iter()
            .any(|entry| entry.path == sub.join("file.txt")));
    }

    #[cfg_attr(
        windows,
        ignore = "link creation may be denied on Windows; CI runs ignored tests"
    )]
    #[test]
    fn escaping_symlink_is_excluded_when_following() {
        let base = root_dir();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        create_dir(&root);
        create_dir(&outside);
        let secret = outside.join("secret.txt");
        write_file(&secret, b"secret");
        let link = root.join("escape");
        created(dir_symlink(&outside, &link), "escaping directory symlink");

        let entries = walk(&root, &policy(true)).expect("walk should succeed");
        assert_eq!(
            kind_of(&entries, &link),
            Some(WalkEntryKind::ExcludedReparsePoint)
        );
        assert!(
            !entries
                .iter()
                .any(|entry| entry.path == secret || entry.path.ends_with("secret.txt")),
            "a link escaping the root must not be traversed"
        );
    }

    #[test]
    fn depth_cap_stops_descent() {
        let dir = root_dir();
        let level1 = dir.path().join("level1");
        let level2 = level1.join("level2");
        create_dir(&level2);
        write_file(&level2.join("deep.txt"), b"data");

        let options = WalkOptions {
            follow_links: false,
            max_depth: 1,
        };
        let entries = walk(dir.path(), &options).expect("walk should succeed");
        assert_eq!(
            kind_of(&entries, dir.path()),
            Some(WalkEntryKind::Directory)
        );
        assert_eq!(kind_of(&entries, &level1), Some(WalkEntryKind::Directory));
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == level1 && entry.kind == WalkEntryKind::DepthLimit),
            "hitting the depth cap must be surfaced, not silently dropped"
        );
        assert!(
            !entries.iter().any(|entry| entry.path == level2),
            "entries below the depth cap must not be enumerated"
        );
    }

    #[test]
    fn root_file_yields_a_single_entry() {
        let dir = root_dir();
        let file = dir.path().join("single.txt");
        write_file(&file, b"data");

        let entries = walk(&file, &policy(false)).expect("walk should succeed");
        assert_eq!(
            entries,
            vec![WalkEntry {
                path: file,
                kind: WalkEntryKind::File
            }]
        );
    }

    #[test]
    fn missing_root_is_an_error() {
        let dir = root_dir();
        let missing = dir.path().join("missing");
        match walk(&missing, &policy(false)) {
            Err(WalkError::Io { path, .. }) => assert_eq!(path, missing),
            other => panic!("expected WalkError::Io, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[ignore = "requires a deny-read ACE; CI runs ignored tests"]
    #[test]
    fn unreadable_root_is_an_error() {
        let dir = root_dir();
        let locked = dir.path().join("locked");
        create_dir(&locked);
        let _denied = crate::test_support::DeniedRead::new(&locked)
            .expect("this test requires the ability to deny read access");
        assert!(
            std::fs::read_dir(&locked).is_err(),
            "the deny ACE must take effect"
        );

        match walk(&locked, &policy(false)) {
            Err(WalkError::Io { path, .. }) => assert_eq!(path, locked),
            other => panic!("expected WalkError::Io for an unreadable root, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[ignore = "requires a deny-read ACE; CI runs ignored tests"]
    #[test]
    fn unreadable_nested_directory_is_surfaced() {
        let dir = root_dir();
        let locked = dir.path().join("locked");
        create_dir(&locked);
        let visible = dir.path().join("visible.txt");
        write_file(&visible, b"data");
        let _denied = crate::test_support::DeniedRead::new(&locked)
            .expect("this test requires the ability to deny read access");
        assert!(
            std::fs::read_dir(&locked).is_err(),
            "the deny ACE must take effect"
        );

        let entries = walk(dir.path(), &policy(false)).expect("walk should succeed");
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == locked
                    && matches!(entry.kind, WalkEntryKind::Unreadable(_))),
            "an unreadable nested directory must be surfaced, got {entries:?}"
        );
        assert_eq!(kind_of(&entries, &visible), Some(WalkEntryKind::File));
    }

    #[cfg(unix)]
    #[test]
    fn non_regular_root_is_surfaced() {
        // `/dev/null` is a character device: not a file, directory or link.
        let entries = walk(Path::new("/dev/null"), &policy(false)).expect("walk should succeed");
        assert_eq!(entries.len(), 1);
        assert!(
            matches!(entries[0].kind, WalkEntryKind::Unreadable(_)),
            "a non-regular root must be surfaced, got {:?}",
            entries[0].kind
        );
    }

    #[cfg(windows)]
    #[test]
    fn junction_is_excluded_by_default_and_followed_when_enabled() {
        let dir = root_dir();
        let target = dir.path().join("target");
        create_dir(&target);
        write_file(&target.join("inside.txt"), b"data");
        let link = dir.path().join("junction");
        created(junction(&link, &target), "junction");

        let excluded = walk(dir.path(), &policy(false)).expect("walk should succeed");
        assert_eq!(
            kind_of(&excluded, &link),
            Some(WalkEntryKind::ExcludedReparsePoint)
        );
        assert!(!excluded
            .iter()
            .any(|entry| entry.path == link.join("inside.txt")));

        let followed = walk(dir.path(), &policy(true)).expect("walk should succeed");
        let inside: Vec<&WalkEntry> = followed
            .iter()
            .filter(|entry| entry.path.file_name() == Some("inside.txt".as_ref()))
            .collect();
        assert_eq!(inside.len(), 1, "the junction target must be walked once");
        assert_eq!(inside[0].kind, WalkEntryKind::File);
    }

    #[test]
    fn entry_cap_is_surfaced() {
        let dir = root_dir();
        for index in 0..10 {
            write_file(&dir.path().join(format!("file-{index}.txt")), b"x");
        }

        let capped = walk_with_limit(dir.path(), &policy(false), 5).expect("walk should succeed");
        assert!(
            capped.len() <= 5,
            "the entry cap must bound the result, got {} entries",
            capped.len()
        );
        assert!(
            capped.iter().any(|entry| matches!(
                &entry.kind,
                WalkEntryKind::Unreadable(reason) if reason.contains("entry limit")
            )),
            "hitting the cap must be surfaced: {capped:?}"
        );

        let uncapped =
            walk_with_limit(dir.path(), &policy(false), 1000).expect("walk should succeed");
        assert!(
            !uncapped.iter().any(|entry| matches!(
                &entry.kind,
                WalkEntryKind::Unreadable(reason) if reason.contains("entry limit")
            )),
            "a generous cap must not truncate: {uncapped:?}"
        );
    }
}
