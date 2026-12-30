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
