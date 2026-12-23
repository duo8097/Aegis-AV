//! Quick and full scan target resolution.
//!
//! The targets workstream owns this module. Registry-derived paths are
//! untrusted strings and are parsed strictly before use.

use std::path::PathBuf;

use aegis_common::Config;
use thiserror::Error;

/// Where a scan target came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOrigin {
    /// A default or configured quick-scan location.
    QuickDefault,
    /// A `Run`/`RunOnce` registry value.
    RegistryRun,
    /// A service `ImagePath` registry value.
    RegistryService,
    /// A fixed drive for a full scan.
    FullDrive,
    /// An explicitly configured root.
    Configured,
}

/// One resolved scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    /// Absolute path to scan.
    pub path: PathBuf,
    /// Why it is scanned.
    pub origin: TargetOrigin,
}

/// Errors from target resolution.
#[derive(Debug, Error)]
pub enum TargetError {
    /// Filesystem failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Expand `%VAR%` references in a path.
///
/// Returns `None` when a referenced variable is unset or the expansion is empty.
#[must_use]
pub fn expand_environment(path: &std::path::Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    if !text.contains('%') {
        return Some(path.to_path_buf());
    }
    None // Implemented by the targets workstream.
}

/// Resolve quick-scan targets, including registry-derived executables.
///
/// # Errors
/// Returns [`TargetError`] if targets cannot be resolved.
pub fn quick_targets(config: &Config) -> Result<Vec<ScanTarget>, TargetError> {
    let _ = config;
    Err(TargetError::NotImplemented("quick scan targets"))
}

/// Resolve full-scan roots (fixed drives unless configured).
///
/// # Errors
/// Returns [`TargetError`] if drives cannot be enumerated.
pub fn full_targets(config: &Config) -> Result<Vec<ScanTarget>, TargetError> {
    let _ = config;
    Err(TargetError::NotImplemented("full scan targets"))
}

/// Parse a registry command line (`Run` value or service `ImagePath`) into
/// candidate executable paths.
///
/// Handles quotes, trailing arguments, `\??\` prefixes and `%VAR%` expansion;
/// the result is untrusted and must still pass protected-path and exclusion
/// checks.
#[must_use]
pub fn parse_registry_command(command: &str) -> Vec<PathBuf> {
    let _ = command;
    Vec::new()
}
