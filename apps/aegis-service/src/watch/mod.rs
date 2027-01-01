//! File watcher (M3).
//!
//! The real `ReadDirectoryChangesW` backend lives in `aegis-common::win32`
//! (unsafe). This module holds the pure, testable logic: debounce/coalesce,
//! bounded queue with dirty-root overflow, and self-path guarding.

pub mod debounce;
pub mod source;
#[cfg(windows)]
pub mod windows_source;

pub use debounce::{DebouncedWatcher, DirtyRoot, WatchEvent, WatcherConfig, WatcherOutcome};
pub use source::{FakeFileEventSource, FileEventSource};
#[cfg(windows)]
pub use windows_source::ReadDirectoryChangesSource;

use std::path::{Path, PathBuf};

/// Convert a path to extended-length verbatim form for event-derived paths (slice 2 wiring).
/// This prevents Win32 trailing-dot/space normalization from opening a different file than named.
#[must_use]
pub fn to_verbatim_event_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut comps = path.components();
        match comps.next() {
            Some(Component::Prefix(p)) => match p.kind() {
                Prefix::Verbatim(_)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::VerbatimDisk(_)
                | Prefix::DeviceNS(_) => path.to_path_buf(),
                Prefix::Disk(d) => {
                    let mut s = format!(r"\\?\{}:", char::from(d).to_ascii_uppercase());
                    for c in comps {
                        s.push('\\');
                        s.push_str(&c.as_os_str().to_string_lossy());
                    }
                    PathBuf::from(s)
                }
                Prefix::UNC(server, share) => {
                    let mut s = format!(
                        r"\\?\UNC\{}\{}",
                        server.to_string_lossy(),
                        share.to_string_lossy()
                    );
                    for c in comps {
                        s.push('\\');
                        s.push_str(&c.as_os_str().to_string_lossy());
                    }
                    PathBuf::from(s)
                }
            },
            _ => path.to_path_buf(),
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_event_path_preserves_existing_verbatim() {
        let p = PathBuf::from(r"\\?\C:\ProgramData\Aegis.\config.json");
        assert_eq!(to_verbatim_event_path(&p), p);
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_event_path_converts_disk_path() {
        let p = PathBuf::from(r"C:\ProgramData\Aegis.\config.json");
        assert_eq!(
            to_verbatim_event_path(&p),
            PathBuf::from(r"\\?\C:\ProgramData\Aegis.\config.json")
        );
    }
}
