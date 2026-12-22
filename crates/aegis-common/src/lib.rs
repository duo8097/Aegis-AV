//! Shared foundation types for Aegis AV: errors, configuration, detection
//! vocabulary and logging.

pub mod config;
pub mod detection;
pub mod error;
pub mod logging;

pub use config::{Config, LogLevel};
pub use detection::{
    Confidence, Detection, DetectionSource, FileReport, ScanStatus, Severity, Sha256Digest, Verdict,
};
pub use error::{AegisError, ConfigError, Result};
