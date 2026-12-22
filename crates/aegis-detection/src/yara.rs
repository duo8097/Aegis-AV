//! YARA-X integration.
//!
//! The YARA workstream owns this module; Phase 0 fixes the interface.

use std::path::Path;
use std::time::Duration;

use thiserror::Error;

/// Resource limits for rule compilation and scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraLimits {
    /// Maximum time spent scanning one file.
    pub timeout: Duration,
    /// Maximum number of matches kept per file.
    pub max_matches: usize,
}

impl Default for YaraLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_matches: 1024,
        }
    }
}

/// Errors from rule loading or scanning.
#[derive(Debug, Error)]
pub enum YaraError {
    /// Filesystem failure while loading rules.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// YARA compilation or scan failure.
    #[error("yara error: {0}")]
    Yara(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Compiled YARA rules.
pub struct YaraDetector {
    _rules: Option<yara_x::Rules>,
    /// Limits applied to every scan.
    pub limits: YaraLimits,
}

impl YaraDetector {
    /// Compile every rule under `dir`.
    ///
    /// # Errors
    /// Returns [`YaraError`] if rules cannot be read or compiled.
    pub fn load(dir: &Path, limits: YaraLimits) -> Result<Self, YaraError> {
        let _ = (dir, limits);
        Err(YaraError::NotImplemented("YARA workstream"))
    }
}
