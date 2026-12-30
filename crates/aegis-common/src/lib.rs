//! Shared foundation types for Aegis AV: errors, configuration, detection
//! vocabulary, exclusions, audit logging, Windows wrappers and logging.

pub mod audit;
pub mod config;
pub mod detection;
pub mod error;
pub mod exclusions;
pub mod logging;
#[allow(unsafe_code)] // ADR-016: the only module allowed to contain unsafe code.
pub mod win32;

pub use config::{Config, LogLevel, ServiceConfig};
pub use detection::{
    Confidence, Detection, DetectionSource, FileReport, ScanStatus, Severity, Sha256Digest, Verdict,
};
pub use error::{AegisError, ConfigError, Result};
