//! Composition root for the default detection engine.
//!
//! Owned by the integration phase: it wires the signature, heuristic and YARA
//! detectors together. Until then it fails closed instead of reporting files
//! as clean.

use aegis_common::Config;
use thiserror::Error;

use crate::engine::DetectionEngine;

/// Errors from building the default engine.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// A detector could not be initialized.
    #[error("detector initialization failed: {0}")]
    Detector(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Build the engine used by `aegis scan`.
///
/// # Errors
/// Returns [`BootstrapError`] if a detector cannot be initialized. Callers must
/// treat this as a runtime error, never as a clean scan.
pub fn default_engine(config: &Config) -> Result<DetectionEngine, BootstrapError> {
    let _ = config;
    Err(BootstrapError::NotImplemented("detection bootstrap"))
}
