//! Error types shared across Aegis crates.

use std::path::PathBuf;

use thiserror::Error;

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, AegisError>;

/// Errors produced by Aegis components.
#[derive(Debug, Error)]
pub enum AegisError {
    /// Invalid or unreadable configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Operating-system or file-system failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Logging could not be initialized.
    #[error("logging error: {0}")]
    Logging(String),

    /// Feature scheduled for a later milestone.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Errors produced while loading or validating [`crate::Config`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("failed to read configuration file {path}: {source}")]
    Read {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The configuration file is not valid JSON.
    #[error("failed to parse configuration file {path}: {source}")]
    Parse {
        /// Path that could not be parsed.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// The configuration is syntactically valid but semantically wrong.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}
