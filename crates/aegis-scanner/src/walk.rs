//! Deterministic, bounded directory walking.
//!
//! The scanner workstream owns this module; Phase 0 fixes the interface.

use std::path::{Path, PathBuf};

use thiserror::Error;

/// One entry produced by the walker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Path of the entry.
    pub path: PathBuf,
    /// What the entry is.
    pub kind: WalkEntryKind,
}

/// Classification of a walked entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkEntryKind {
    /// A regular file.
    File,
    /// A directory that was descended into.
    Directory,
    /// A symbolic link, junction or other reparse point excluded by policy.
    ExcludedReparsePoint,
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
            max_depth: 64,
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
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Walk `root`, returning entries in deterministic order.
///
/// # Errors
/// Returns [`WalkError`] if the root cannot be read.
pub fn walk(root: &Path, options: &WalkOptions) -> Result<Vec<WalkEntry>, WalkError> {
    let _ = (root, options);
    Err(WalkError::NotImplemented("walker workstream"))
}
